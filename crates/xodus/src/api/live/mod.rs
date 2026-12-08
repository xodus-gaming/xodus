use base64::prelude::*;
use zerocopy::transmute;

use crate::licensing::splicense::ClepHmacState;
use crate::models::devicecredential::{DeviceAddRequest, DeviceAddResponse};
use crate::models::live::ExchangeUserTokenOutcome;
use crate::models::secrets::{LegacyToken, Token};
use crate::models::soap;

mod rst;
mod utils;

pub const XML_HEADER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;

pub async fn login_device_credential(
    client: &reqwest::Client,
    data: DeviceAddRequest,
) -> reqwest::Result<DeviceAddResponse> {
    let data = quick_xml::se::to_string(&data).unwrap();

    let response = client
        .post("https://login.live.com/ppsecure/deviceaddcredential.srf")
        .header("User-Agent", "MSAWindows/55 (OS 10.0.26100.0.0 ge_release; IDK 10.0.26100.5074 ge_release; Cfg 16.000.29325.00; Test 0)")
        .header("Content-Type", "application/soap+xml")
        .header("Host", "login.live.com")
        .body(data)
        .send()
        .await?;
    let text = response.text().await?;
    let resp: DeviceAddResponse = quick_xml::de::from_str(&text).expect("Failed to de xml");
    Ok(resp)
}

pub async fn authenticate_device(
    client: &reqwest::Client,
    username: String,
    private_key: rsa::PrivateKey,
) -> Result<soap::Envelope, rst::RSTError> {
    let request = rst::RSTRequestBuilder::new()
        .username(soap::UsernameToken::devicetoken(username))
        .signature(rst::RSTSignature::Rsa(Box::new(private_key)))
        .scope_policy("http://Passport.NET/tb", None)
        .build()?;

    request.request(client).await
}

pub async fn exchange_device_token(
    client: &reqwest::Client,
    token: LegacyToken,
    hosting_app: String,
    scope: String,
    policy: Option<soap::PolicyReference>,
) -> Result<soap::RequestSecurityTokenResponse, rst::RSTError> {
    let secret = BASE64_STANDARD.decode(token.binary_secret.as_ref().unwrap())?;
    let secret: [u8; 4096] = secret.try_into().unwrap();
    let secret: ClepHmacState = transmute!(secret);
    let hmac_secret = secret.get_hmac_state();

    let request = rst::RSTRequestBuilder::new()
        .sso_flags("SsoRestr")
        .hosting_app(&hosting_app)
        .device_token(token)
        .signature(rst::RSTSignature::Hmac {
            clep_secret: &*hmac_secret,
            tpm_secret: &[],
        })
        .scope_policy(&scope, policy)
        .build()?;

    let envelope = request.request(client).await?;

    match envelope.body.body {
        soap::BodyContent::RequestSecurityTokenResponse(res) => Ok(*res),
        soap::BodyContent::RequestSecurityTokenResponseCollection(mut collection) => {
            let token = collection.security_tokens.remove(0);
            Ok(token)
        }
        b => unimplemented!("Exchange token supports only singular token right now {b:?}"),
    }
}

// Each parameter maps directly to a distinct SOAP request field; grouping them
// into a params struct would just move the sprawl rather than reduce it.
#[allow(clippy::too_many_arguments)]
pub async fn exchange_user_token(
    client: &reqwest::Client,
    user_token: LegacyToken,
    username: String,
    device_token: LegacyToken,
    inline_token: Option<String>,
    inline_ux: Option<String>,
    hosting_app: String,
    scope_policies: &[(String, Option<soap::PolicyReference>)],
) -> Result<ExchangeUserTokenOutcome, rst::RSTError> {
    let secret = BASE64_STANDARD.decode(device_token.binary_secret.as_ref().unwrap())?;
    let secret: [u8; 4096] = secret.try_into().unwrap();
    let secret: ClepHmacState = transmute!(secret);
    let hmac_secret = secret.get_hmac_state();

    let mut builder = rst::RSTRequestBuilder::new()
        .username(soap::UsernameToken::user_hint(username))
        .device_token(device_token)
        .user_token(Token::Legacy(user_token))
        .hosting_app(&hosting_app)
        .sso_flags("SsoRestr")
        .license_signature_key_version(None)
        .signature(rst::RSTSignature::Hmac {
            clep_secret: &*hmac_secret,
            tpm_secret: &[],
        });

    if let Some(ux) = inline_ux.as_deref() {
        builder = builder.inline_ux(ux);
    }
    if let Some(ft) = inline_token.as_deref() {
        builder = builder.inline_ft(ft);
    }
    for (scope, policy) in scope_policies {
        builder = builder.scope_policy(scope, policy.clone());
    }

    let request = builder.build()?;
    let envelope = request.request(client).await?;

    Ok(match envelope.body.body {
        soap::BodyContent::Fault(_) => ExchangeUserTokenOutcome::Fault(envelope.header.pp),
        body => ExchangeUserTokenOutcome::Issued(body),
    })
}

#[derive(Debug)]
pub struct IssuedUserTokens {
    pub compact: String,
    pub compact_expires: String,
    pub refreshed_sts: Option<LegacyToken>,
}

pub fn extract_user_exchange_tokens(body: soap::BodyContent) -> Option<IssuedUserTokens> {
    let responses = match body {
        soap::BodyContent::RequestSecurityTokenResponseCollection(collection) => {
            collection.security_tokens
        }
        soap::BodyContent::RequestSecurityTokenResponse(response) => vec![*response],
        _ => return None,
    };

    let mut compact: Option<(String, String)> = None;
    let mut refreshed_sts: Option<LegacyToken> = None;

    for response in responses {
        let address = response.applies_to.endpoint_reference.address.clone();
        let expires = response.lifetime.expires.clone();
        match response.token_type.as_str() {
            "urn:passport:legacy" if response.requested_security_token.encrypted_data.is_some() => {
                if let Token::Legacy(legacy) = Token::from(response) {
                    let key_name = legacy.key_name.as_deref().unwrap_or(&address);
                    if key_name == crate::tokens::PASSPORT_STS && !legacy.token.is_empty() {
                        refreshed_sts = Some(legacy);
                    }
                }
            }
            "urn:passport:compact"
                if compact.is_none()
                    && response
                        .requested_security_token
                        .binary_security_token
                        .is_some() =>
            {
                if let Token::Compact(value) = Token::from(response) {
                    compact = Some((value, expires));
                }
            }
            _ => {}
        }
    }

    let (compact, compact_expires) = compact?;
    Some(IssuedUserTokens {
        compact,
        compact_expires,
        refreshed_sts,
    })
}

#[cfg(test)]
mod test {
    use crate::api::live::exchange_device_token;
    use crate::models::secrets::Token;
    use crate::models::soap;
    use crate::tokens::TokenManager;
    use crate::tokens::device::ensure_device_credentials;

    #[tokio::test]
    async fn test_get_xbox_live_dev_token() {
        let client = reqwest::Client::new();

        let mgr = TokenManager::with_memory();
        ensure_device_credentials(&client, &mgr).await;

        let token: Token = mgr.get_device_sts_token().unwrap();
        let Token::Legacy(token) = token else {
            todo!("no a LegacyToken");
        };
        let resp = exchange_device_token(
            &client,
            token,
            "{28C08266-F973-4AE6-FFE4-409B249F138F}".to_string(),
            "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0".to_owned(),
            Some(soap::PolicyReference::token_broker()),
        )
        .await
        .unwrap();

        let ms_device_token: Token = resp.into();
        let Token::Compact(ms_device_token) = ms_device_token else {
            todo!("Unsupported token");
        };

        println!("{}", ms_device_token);
    }

    fn compact_response(
        address: &str,
        value: &str,
        expires: &str,
    ) -> soap::RequestSecurityTokenResponse {
        soap::RequestSecurityTokenResponse {
            token_type: "urn:passport:compact".to_string(),
            applies_to: soap::AppliesTo {
                endpoint_reference: soap::EndpointReference {
                    address: address.to_string(),
                },
            },
            lifetime: soap::Timestamp {
                id: None,
                created: "2026-12-08T00:00:00Z".to_string(),
                expires: expires.to_string(),
            },
            requested_security_token: soap::RequestedSecurityToken {
                encrypted_data: None,
                binary_security_token: Some(soap::BinarySecurityTokenRes {
                    id: "Compact0".to_string(),
                    value: value.to_string(),
                    value_type: None,
                }),
            },
            requested_proof_token: None,
        }
    }

    fn legacy_response(
        address: &str,
        key_name: Option<&str>,
        cipher_value: &str,
    ) -> soap::RequestSecurityTokenResponse {
        let mut encrypted_data = soap::EncryptedData::binary_da_token(cipher_value.to_string());
        encrypted_data.key_info.key_name = key_name.map(str::to_string);
        soap::RequestSecurityTokenResponse {
            token_type: "urn:passport:legacy".to_string(),
            applies_to: soap::AppliesTo {
                endpoint_reference: soap::EndpointReference {
                    address: address.to_string(),
                },
            },
            lifetime: soap::Timestamp {
                id: None,
                created: "2026-12-08T00:00:00Z".to_string(),
                expires: "2027-03-08T00:00:00Z".to_string(),
            },
            requested_security_token: soap::RequestedSecurityToken {
                encrypted_data: Some(encrypted_data),
                binary_security_token: None,
            },
            requested_proof_token: None,
        }
    }

    #[test]
    fn extract_user_exchange_tokens_handles_any_order_and_single_compact() {
        use super::extract_user_exchange_tokens;
        use crate::tokens::PASSPORT_STS;

        let reversed = soap::BodyContent::RequestSecurityTokenResponseCollection(
            soap::RequestSecurityTokenResponseCollection {
                security_tokens: vec![
                    legacy_response("http://Passport.NET/tb", Some(PASSPORT_STS), "sts-1"),
                    compact_response("xboxlive.signin", "compact-1", "2026-12-09T00:00:00Z"),
                ],
            },
        );
        let issued = extract_user_exchange_tokens(reversed).unwrap();
        assert_eq!(issued.compact, "compact-1");
        assert_eq!(issued.compact_expires, "2026-12-09T00:00:00Z");
        assert!(
            issued
                .refreshed_sts
                .as_ref()
                .is_some_and(|t| t.token.contains("sts-1"))
        );

        let compact_only_collection = soap::BodyContent::RequestSecurityTokenResponseCollection(
            soap::RequestSecurityTokenResponseCollection {
                security_tokens: vec![compact_response(
                    "xboxlive.signin",
                    "compact-only",
                    "2026-12-09T00:00:00Z",
                )],
            },
        );
        let issued = extract_user_exchange_tokens(compact_only_collection).unwrap();
        assert_eq!(issued.compact, "compact-only");
        assert!(issued.refreshed_sts.is_none());

        let single = soap::BodyContent::RequestSecurityTokenResponse(Box::new(compact_response(
            "xboxlive.signin",
            "compact-single",
            "2026-12-09T00:00:00Z",
        )));
        let issued = extract_user_exchange_tokens(single).unwrap();
        assert_eq!(issued.compact, "compact-single");
        assert!(issued.refreshed_sts.is_none());
    }

    #[test]
    fn extract_user_exchange_tokens_ignores_non_sts_legacy_tokens() {
        use super::extract_user_exchange_tokens;

        let collection = soap::BodyContent::RequestSecurityTokenResponseCollection(
            soap::RequestSecurityTokenResponseCollection {
                security_tokens: vec![
                    compact_response("xboxlive.signin", "compact-1", "2026-12-09T00:00:00Z"),
                    legacy_response("https://other.example.com", None, "other-legacy"),
                ],
            },
        );
        let issued = extract_user_exchange_tokens(collection).unwrap();
        assert_eq!(issued.compact, "compact-1");
        assert!(issued.refreshed_sts.is_none());
    }
}
