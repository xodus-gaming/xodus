use xodus::licensing::splicense::{DeviceKey, SPLicense};
use xodus::models::live::ExchangeUserTokenOutcome;
use xodus::models::secrets::Token;
use xodus::models::soap;
use xodus::tokens::TokenManager;

const LICENSING_HOSTING_APP: &str = "{d6d5a677-0872-4ab0-9442-bb792fce85c5}";
fn licensing_scope() -> String {
    // Behavior difference LICENSING_HOSTING_APP has { and } url encoded in traces of field scope, here it is not
    format!(
        "scope=service::www.microsoft.com::mbi_ssl&uaid={}&clientid={}",
        uuid::Uuid::new_v4().to_string().to_uppercase(),
        LICENSING_HOSTING_APP
    )
}

pub async fn get_license(
    client: &reqwest::Client,
    tokens: &TokenManager,
    content_id: String,
    market: String,
) -> std::result::Result<(DeviceKey, SPLicense), String> {
    let dev_token = tokens.get_device_sts_token().unwrap();
    let Token::Legacy(dev_token) = dev_token else {
        return Err("Invalid STS token".to_string());
    };
    let user = tokens
        .get_user()
        .map_err(|_| "Not logged in - run `xodus-cli login` first".to_string())?;
    let user_token = tokens
        .get_user_sts_token()
        .map_err(|_| "Not logged in - run `xodus-cli login` first".to_string())?;
    let Token::Legacy(legacy) = user_token else {
        return Err("Unspported user token".to_string());
    };

    let ms_device_token = xodus::api::live::exchange_device_token(
        client,
        dev_token.clone(),
        LICENSING_HOSTING_APP.to_owned(),
        licensing_scope(),
        Some(soap::PolicyReference::token_broker()),
    )
    .await
    .unwrap();

    let user_token = xodus::api::live::exchange_user_token(
        client,
        legacy,
        user.username,
        dev_token,
        None,
        Some("Silent".to_string()),
        LICENSING_HOSTING_APP.to_owned(),
        &[(
            licensing_scope(),
            Some(soap::PolicyReference::token_broker()),
        )],
    )
    .await
    .expect("Failed to get ms user token");

    let ms_device_token: Token = ms_device_token.into();
    let ms_device_token = match ms_device_token {
        Token::Compact(c) => c,
        Token::DelegatedCompact(d) => d, // intentionally no prefix, d= tokens are declined via http 400
        Token::Legacy(_) => return Err("Unsupported token".to_string()),
    };

    let user_token: Token = match user_token {
        ExchangeUserTokenOutcome::Fault(_) => {
            return Err("Failed to get exchange MS token".to_string());
        }
        ExchangeUserTokenOutcome::Issued(
            soap::BodyContent::RequestSecurityTokenResponseCollection(mut collection),
        ) => {
            let token = collection.security_tokens.remove(0);
            token.into()
        }
        ExchangeUserTokenOutcome::Issued(soap::BodyContent::RequestSecurityTokenResponse(
            token,
        )) => (*token).into(),
        _ => unreachable!("Only responses are handled"),
    };
    let user_token = match user_token {
        Token::Compact(t) => t,
        Token::DelegatedCompact(t) => t, // intentionally no prefix, d= tokens are declined via http 400
        Token::Legacy(_) => return Err("Unsupported token".to_string()),
    };

    let (_content, game_license) = xodus::licensing::content::get_license_content(
        client,
        ms_device_token,
        user_token,
        user.puid,
        content_id,
        market,
    )
    .await
    .map_err(|err| err.to_string())?;

    let game_splicense = SPLicense::parse_base64(&game_license.splicense_block)
        .expect("could not parse base64 game SPLicense");

    let dev_license = tokens.get_device_license().unwrap();
    let device_license = SPLicense::parse_base64(&dev_license.splicense)
        .expect("could not parse base64 device SPLicense");
    let key = device_license
        .encrypted_device_key
        .unwrap()
        .derive_device_key();
    Ok((key, game_splicense))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xodus::models::secrets::LegacyToken;
    use xodus::tokens::PASSPORT_STS;

    fn dummy_legacy_token() -> Token {
        Token::Legacy(LegacyToken {
            key_name: None,
            token: "dummy".to_string(),
            binary_secret: None,
            tpm_key: None,
            lifetime: soap::Timestamp {
                id: None,
                created: "2026-01-01T00:00:00Z".to_string(),
                expires: "2099-01-01T00:00:00Z".to_string(),
            },
        })
    }

    #[tokio::test]
    async fn get_license_gives_a_clean_error_when_not_logged_in() {
        let tokens = TokenManager::with_memory();
        // A device token is always present in real usage (ensure_device_credentials
        // runs at binary startup), but deliberately no user/user-token here -
        // this simulates a session that has never run `xodus-cli login`.
        tokens
            .save_device_token(PASSPORT_STS.to_string(), dummy_legacy_token())
            .unwrap();

        let client = reqwest::Client::new();
        let result = get_license(
            &client,
            &tokens,
            "unused-content-id".to_string(),
            "US".to_string(),
        )
        .await;

        let Err(err) = result else {
            panic!("expected a clean error, not a panic, when not logged in");
        };
        assert!(
            err.contains("run `xodus-cli login` first"),
            "unexpected error message: {err}"
        );
    }
}
