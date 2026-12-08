use std::process::ExitCode;

use xodus::models::live::{DAProperty, ExchangeUserTokenOutcome};
use xodus::models::secrets::{LegacyToken, Token, User};
use xodus::models::soap;
use xodus::tokens::{PASSPORT_STS, TokenManager};

use crate::webview;

const CLIENT_ID: &str = "000000004424da1f";
const LOGIN_MARKET: &str = "en-US";
const USER_AUTH_SCOPE: &str = "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0";

pub async fn run(client: &reqwest::Client, tokens: &TokenManager) -> ExitCode {
    let Ok(Token::Legacy(token)) = tokens.get_device_sts_token() else {
        eprintln!("Invalid STS token");
        return ExitCode::FAILURE;
    };
    let handler = LoginHandler::new(client.clone(), token);
    let output = match webview::run_sessions(handler) {
        Ok(output) => output.flatten(),
        Err(_) => {
            eprintln!("Sign-in did not complete. Check the account window, network and keychain.");
            return ExitCode::FAILURE;
        }
    };
    let Some(account) = output else {
        eprintln!("Didn't log in");
        return ExitCode::FAILURE;
    };
    if let Err(message) = save_sign_in(tokens, account) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[derive(Debug)]
struct SignedInAccount {
    user: User,
    sts_token: LegacyToken,
}

fn legacy_token_from_da(prop: &DAProperty) -> LegacyToken {
    LegacyToken {
        key_name: Some(PASSPORT_STS.to_string()),
        token: prop.da_token.clone(),
        binary_secret: None,
        tpm_key: None,
        lifetime: soap::Timestamp {
            id: None,
            created: prop.da_start_time.clone(),
            expires: prop.da_expires.clone(),
        },
    }
}

fn save_sign_in(tokens: &TokenManager, account: SignedInAccount) -> Result<(), &'static str> {
    if account.sts_token.token.is_empty() {
        return Err("Microsoft did not return the Xbox sign-in credential; sign in again");
    }
    tokens
        .save_user_token(PASSPORT_STS.to_string(), Token::Legacy(account.sts_token))
        .map_err(|_| "Could not save the new sign-in to your keychain")?;
    tokens
        .save_user(&account.user)
        .map_err(|_| "Could not save the new sign-in to your keychain")
}

struct LoginHandler {
    client: reqwest::Client,
    device: LegacyToken,
    client_id: String,
}

impl LoginHandler {
    fn new(client: reqwest::Client, device: LegacyToken) -> Self {
        Self {
            client,
            device,
            client_id: CLIENT_ID.to_string(),
        }
    }

    fn exchange_user_token(
        &self,
        prop: &DAProperty,
        user_token: LegacyToken,
    ) -> Result<ExchangeUserTokenOutcome, Box<dyn std::error::Error>> {
        let client = self.client.clone();
        let device_token = self.device.clone();
        let client_id = self.client_id.clone();
        let username = prop.username.clone();
        let inline_ft = prop.sts_inline_flow_token.clone();

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let scopes = [(
                    USER_AUTH_SCOPE.to_string(),
                    Some(soap::PolicyReference::token_broker()),
                )];

                xodus::api::live::exchange_user_token(
                    &client,
                    user_token,
                    username,
                    device_token,
                    Some(inline_ft),
                    None,
                    client_id,
                    &scopes,
                )
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
            })
        })
    }
}

impl webview::SessionHandler for LoginHandler {
    type Output = Option<SignedInAccount>;

    fn bootstrap(
        &mut self,
        runtime: &mut webview::RuntimeCommands,
    ) -> Result<(), Box<dyn std::error::Error>> {
        runtime.open_session(webview::login_request(
            self.client_id.clone(),
            LOGIN_MARKET.to_string(),
        ));
        Ok(())
    }

    fn on_token(
        &mut self,
        session_id: webview::SessionId,
        data: DAProperty,
        runtime: &mut webview::RuntimeCommands,
    ) -> Result<webview::HandlerControl<Self::Output>, Box<dyn std::error::Error>> {
        let user_token = legacy_token_from_da(&data);
        match self.exchange_user_token(&data, user_token.clone())? {
            ExchangeUserTokenOutcome::Fault(pp) => {
                runtime.close_session(session_id);
                if let Some(auth_url) = pp.and_then(|pp| pp.inline_auth_url) {
                    runtime.open_session(webview::finalize_request(auth_url));
                    return Ok(webview::HandlerControl::Continue);
                }

                println!("User token exchange returned a fault without inline auth");
                Ok(webview::HandlerControl::Complete(None))
            }
            ExchangeUserTokenOutcome::Issued(_) => {
                runtime.close_session(session_id);
                Ok(webview::HandlerControl::Complete(Some(SignedInAccount {
                    user: User {
                        puid: data.puid,
                        username: data.username,
                    },
                    sts_token: user_token,
                })))
            }
        }
    }

    fn on_closed(
        &mut self,
        _session_id: webview::SessionId,
        _runtime: &mut webview::RuntimeCommands,
    ) -> Result<webview::HandlerControl<Self::Output>, Box<dyn std::error::Error>> {
        Ok(webview::HandlerControl::Complete(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_da(da_token: &str, puid: &str) -> DAProperty {
        DAProperty {
            da_token: da_token.into(),
            da_session_key: "session-key".into(),
            da_start_time: "2026-12-08T00:00:00Z".into(),
            da_expires: "2027-03-08T00:00:00Z".into(),
            sts_inline_flow_token: "flow-token".into(),
            username: "fixture@example.com".into(),
            puid: puid.into(),
        }
    }

    #[test]
    fn da_property_maps_directly_to_passport_sts_legacy_token() {
        let da = sample_da("<EncryptedData/>", "puid-1");
        let token = legacy_token_from_da(&da);

        assert_eq!(token.key_name.as_deref(), Some(PASSPORT_STS));
        assert_eq!(token.token, "<EncryptedData/>");
        assert_eq!(token.lifetime.created, "2026-12-08T00:00:00Z");
        assert_eq!(token.lifetime.expires, "2027-03-08T00:00:00Z");
        assert!(token.binary_secret.is_none());
        assert!(token.tpm_key.is_none());
    }

    #[test]
    fn save_sign_in_persists_da_token_and_user_without_compact_tokens() {
        let tokens = TokenManager::with_memory();
        let da = sample_da("<EncryptedData/>", "puid-1");
        save_sign_in(
            &tokens,
            SignedInAccount {
                user: User {
                    puid: da.puid.clone(),
                    username: da.username.clone(),
                },
                sts_token: legacy_token_from_da(&da),
            },
        )
        .unwrap();

        assert_eq!(tokens.get_user().unwrap().puid, "puid-1");
        assert!(
            matches!(tokens.get_user_sts_token(), Ok(Token::Legacy(t)) if t.token == "<EncryptedData/>")
        );
        assert!(
            tokens
                .get_user_token_for(USER_AUTH_SCOPE)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn empty_da_token_preserves_existing_sign_in() {
        let tokens = TokenManager::with_memory();
        let existing = sample_da("<EncryptedData>prev</EncryptedData>", "previous");
        save_sign_in(
            &tokens,
            SignedInAccount {
                user: User {
                    puid: existing.puid.clone(),
                    username: existing.username.clone(),
                },
                sts_token: legacy_token_from_da(&existing),
            },
        )
        .unwrap();

        let empty = sample_da("", "new");
        assert!(
            save_sign_in(
                &tokens,
                SignedInAccount {
                    user: User {
                        puid: empty.puid.clone(),
                        username: empty.username.clone(),
                    },
                    sts_token: legacy_token_from_da(&empty),
                },
            )
            .is_err()
        );
        assert_eq!(tokens.get_user().unwrap().puid, "previous");
        assert!(
            matches!(tokens.get_user_sts_token(), Ok(Token::Legacy(t)) if t.token == "<EncryptedData>prev</EncryptedData>")
        );
    }
}
