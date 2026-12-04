use std::collections::HashMap;
use std::process::ExitCode;

use xodus::models::live::{DAProperty, ExchangeUserTokenOutcome};
use xodus::models::secrets::{LegacyToken, Token, User};
use xodus::models::soap;
use xodus::tokens::{PASSPORT_STS, TokenManager};

use crate::webview;

const CLIENT_ID: &str = "000000004424da1f";
const LOGIN_MARKET: &str = "en-US";
const USER_AUTH_SCOPE: &str = "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0";
const STS_SCOPE: &str = "http://Passport.NET/tb";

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
    let Some((user, issued)) = output else {
        eprintln!("Didn't log in");
        return ExitCode::FAILURE;
    };
    if let Err(message) = save_sign_in(tokens, &user, issued) {
        eprintln!("{message}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

fn issued_tokens(response: soap::BodyContent) -> HashMap<String, Token> {
    let issued_tokens = match response {
        soap::BodyContent::RequestSecurityTokenResponseCollection(collection) => {
            collection.security_tokens
        }
        soap::BodyContent::RequestSecurityTokenResponse(token) => vec![*token],
        _ => Vec::new(),
    };
    issued_tokens
        .into_iter()
        .map(|token| {
            let address = token.applies_to.endpoint_reference.address.clone();
            let token = Token::from(token);
            let address = if let Token::Legacy(legacy) = &token {
                legacy.key_name.clone().unwrap_or(address)
            } else {
                address
            };
            (address, token)
        })
        .collect()
}

fn has_sts_credential(issued: &HashMap<String, Token>) -> bool {
    matches!(issued.get(PASSPORT_STS), Some(Token::Legacy(_)))
}

fn save_sign_in(
    tokens: &TokenManager,
    user: &User,
    issued: HashMap<String, Token>,
) -> Result<(), &'static str> {
    // The compact Xbox token cannot renew a sign-in. Validate this response
    // before touching the keyring, even if an older STS token is still saved.
    if !has_sts_credential(&issued) {
        return Err("Microsoft did not return the Xbox sign-in credential. Try signing in again.");
    }
    let error = "Could not save the new sign-in to your keychain";
    tokens.save_user_tokens(issued).map_err(|_| error)?;
    tokens.save_user(user).map_err(|_| error)
}

struct LoginHandler {
    client: reqwest::Client,
    device: LegacyToken,
    client_id: String,
    finish: bool,
}

impl LoginHandler {
    fn new(client: reqwest::Client, device: LegacyToken) -> Self {
        Self {
            client,
            device,
            client_id: CLIENT_ID.to_string(),
            finish: false,
        }
    }

    fn exchange_user_token(
        &self,
        prop: &DAProperty,
        request_sts: bool,
    ) -> Result<ExchangeUserTokenOutcome, Box<dyn std::error::Error>> {
        let client = self.client.clone();
        let device_token = self.device.clone();
        let client_id = self.client_id.clone();
        let username = prop.username.clone();
        let inline_ft = prop.sts_inline_flow_token.clone();
        let user_token = LegacyToken {
            key_name: None,
            token: prop.da_token.clone(),
            binary_secret: None,
            tpm_key: None,
            lifetime: soap::Timestamp {
                id: None,
                created: prop.da_start_time.clone(),
                expires: prop.da_expires.clone(),
            },
        };

        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let mut scopes = vec![(
                    USER_AUTH_SCOPE.to_string(),
                    Some(soap::PolicyReference::token_broker()),
                )];
                if request_sts {
                    scopes.push((STS_SCOPE.to_string(), None));
                }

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
    type Output = Option<(User, HashMap<String, Token>)>;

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
        let mut request_sts = self.finish;
        loop {
            match self.exchange_user_token(&data, request_sts)? {
                ExchangeUserTokenOutcome::Fault(pp) => {
                    runtime.close_session(session_id);
                    if let Some(auth_url) = pp.and_then(|pp| pp.inline_auth_url) {
                        self.finish = true;
                        runtime.open_session(webview::finalize_request(auth_url));
                        return Ok(webview::HandlerControl::Continue);
                    }

                    println!("User token exchange returned a fault without inline auth");
                    return Ok(webview::HandlerControl::Complete(None));
                }
                ExchangeUserTokenOutcome::Issued(response) => {
                    let issued = issued_tokens(response);
                    // Sign-in can skip the extra authentication page and
                    // return only the compact token. Request STS once here.
                    if !request_sts && !has_sts_credential(&issued) {
                        request_sts = true;
                        continue;
                    }
                    runtime.close_session(session_id);
                    let user = User {
                        puid: data.puid,
                        username: data.username,
                    };
                    return Ok(webview::HandlerControl::Complete(Some((user, issued))));
                }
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

    fn user(puid: &str) -> User {
        User {
            puid: puid.into(),
            username: "fixture".into(),
        }
    }

    fn legacy_token(value: &str) -> Token {
        Token::Legacy(LegacyToken {
            key_name: Some(PASSPORT_STS.into()),
            token: value.into(),
            binary_secret: None,
            tpm_key: None,
            lifetime: soap::Timestamp {
                id: None,
                created: String::new(),
                expires: String::new(),
            },
        })
    }

    #[test]
    fn compact_only_sign_in_keeps_the_previous_identity_and_token() {
        let tokens = TokenManager::with_memory();
        save_sign_in(
            &tokens,
            &user("previous"),
            HashMap::from([(PASSPORT_STS.into(), legacy_token("previous"))]),
        )
        .unwrap();

        assert!(
            save_sign_in(
                &tokens,
                &user("new"),
                HashMap::from([(USER_AUTH_SCOPE.into(), Token::Compact("new".into()))]),
            )
            .is_err()
        );
        assert_eq!(tokens.get_user().unwrap().puid, "previous");
        assert!(
            matches!(tokens.get_user_sts_token(), Ok(Token::Legacy(t)) if t.token == "previous")
        );
        assert!(
            tokens
                .get_user_token_for(USER_AUTH_SCOPE)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn complete_sign_in_saves_both_credentials() {
        let tokens = TokenManager::with_memory();
        save_sign_in(
            &tokens,
            &user("fixture"),
            HashMap::from([
                (USER_AUTH_SCOPE.into(), Token::Compact("compact".into())),
                (PASSPORT_STS.into(), legacy_token("legacy")),
            ]),
        )
        .unwrap();

        assert_eq!(tokens.get_user().unwrap().puid, "fixture");
        assert!(matches!(tokens.get_user_sts_token(), Ok(Token::Legacy(t)) if t.token == "legacy"));
        assert!(
            matches!(tokens.get_user_token_for(USER_AUTH_SCOPE), Ok(Some(Token::Compact(t))) if t == "compact")
        );
    }
}
