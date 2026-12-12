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
    let user = tokens.get_user().unwrap();
    let user_token = tokens.get_user_sts_token().unwrap();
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
