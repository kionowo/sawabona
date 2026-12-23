//! Verifying a pawaPay callback.
//!
//! **What is signed is the REQUEST, not the body.** pawaPay follows RFC-9421
//! (HTTP Message Signatures): the signature covers the method, the authority,
//! the path, a timestamp, a digest of the body and the content type. That is
//! stronger than the shared-secret HMAC every other provider here uses — a
//! forged callback needs pawaPay's private key, not a secret we also hold and
//! could leak — and it is why `pawapay_config` stores no webhook secret.
//!
//! The public key comes from pawaPay's own API, keyed by the `keyid` the header
//! carries, so a rotation on their side needs nothing from us.

use base64::Engine as _;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use p256::PublicKey;
use sawabona_core::error::{Error, Result};
use sha2::{Digest, Sha256, Sha512};

/// What the intake handler packed for us, because one header could not carry it.
#[derive(Debug, Clone)]
pub struct CallbackRequest {
    pub method: String,
    pub authority: String,
    pub path: String,
    pub signature: String,
    pub signature_input: String,
    pub signature_date: String,
    pub content_digest: String,
    pub content_type: String,
}

impl CallbackRequest {
    /// Unpack the envelope the intake handler built.
    pub fn parse(envelope: &str) -> Result<Self> {
        let v: serde_json::Value = serde_json::from_str(envelope).map_err(|e| {
            Error::ValidationError(format!("pawaPay signature envelope is not JSON: {e}"))
        })?;
        let get = |key: &str| v[key].as_str().unwrap_or("").to_string();
        Ok(Self {
            method: get("method"),
            authority: get("authority"),
            path: get("path"),
            signature: get("signature"),
            signature_input: get("signature-input"),
            signature_date: get("signature-date"),
            content_digest: get("content-digest"),
            content_type: get("content-type"),
        })
    }
}

/// The parts of `Signature-Input` this verification needs.
#[derive(Debug, Clone)]
pub struct SignatureInput {
    /// The label, e.g. `sig-pp`. The `Signature` header uses the same one.
    pub label: String,
    /// The covered components, in the order they were signed. Order is part of
    /// the signature: rebuilding them alphabetically verifies nothing.
    pub components: Vec<String>,
    /// Everything after the component list, verbatim — `;alg="…";keyid="…"`.
    /// Re-serialising it from parsed pieces would risk a different spelling,
    /// and the signature covers the exact bytes.
    pub params: String,
    pub keyid: String,
    pub alg: String,
    pub expires: Option<i64>,
}

/// Parse `sig-pp=("@method" "@authority");alg="…";keyid="…";created=…;expires=…`
pub fn parse_signature_input(raw: &str) -> Result<SignatureInput> {
    let raw = raw.trim();
    let (label, rest) = raw.split_once('=').ok_or_else(|| {
        Error::ValidationError("pawaPay Signature-Input has no label".to_string())
    })?;
    let open = rest.find('(').ok_or_else(|| {
        Error::ValidationError("pawaPay Signature-Input has no component list".to_string())
    })?;
    let close = rest.find(')').ok_or_else(|| {
        Error::ValidationError("pawaPay Signature-Input component list is unterminated".to_string())
    })?;
    if close < open {
        return Err(Error::ValidationError(
            "pawaPay Signature-Input component list is malformed".to_string(),
        ));
    }
    let components: Vec<String> = rest[open + 1..close]
        .split_whitespace()
        .map(|c| c.trim_matches('"').to_string())
        .filter(|c| !c.is_empty())
        .collect();
    let params = rest[close + 1..].to_string();

    let param = |name: &str| -> Option<String> {
        params.as_str().split(';').find_map(|p| {
            let (k, v) = p.split_once('=')?;
            if k.trim() == name {
                Some(v.trim().trim_matches('"').to_string())
            } else {
                None
            }
        })
    };

    let keyid = param("keyid").unwrap_or_default();
    let alg = param("alg").unwrap_or_default();
    let expires = param("expires").and_then(|e| e.parse::<i64>().ok());

    Ok(SignatureInput {
        label: label.trim().to_string(),
        components,
        params,
        keyid,
        alg,
        expires,
    })
}

/// Rebuild the exact bytes pawaPay signed.
///
/// RFC-9421 §2.5: one line per covered component, `"name": value`, then a final
/// `"@signature-params"` line carrying the component list and the parameters
/// exactly as they arrived. Derived components (`@method`, `@authority`,
/// `@path`) come from the request line rather than from a header.
pub fn signature_base(req: &CallbackRequest, input: &SignatureInput) -> Result<String> {
    let mut lines = Vec::with_capacity(input.components.len() + 1);
    for component in &input.components {
        let value = match component.as_str() {
            "@method" => req.method.to_uppercase(),
            "@authority" => req.authority.to_lowercase(),
            "@path" => req.path.clone(),
            "signature-date" => req.signature_date.clone(),
            "content-digest" => req.content_digest.clone(),
            "content-type" => req.content_type.clone(),
            other => {
                // Refuse rather than sign an empty line for it. A component we
                // do not know how to reproduce means the base is wrong, and a
                // wrong base fails verification anyway — but silently, looking
                // like a forged callback instead of an unimplemented one.
                return Err(Error::ValidationError(format!(
                    "pawaPay signed a component this verifier does not know: {other}"
                )));
            }
        };
        lines.push(format!("\"{component}\": {value}"));
    }
    let list = input
        .components
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(" ");
    lines.push(format!("\"@signature-params\": ({list}){}", input.params));
    Ok(lines.join("\n"))
}

/// Check the body against the digest that was signed.
///
/// Without this the signature proves only that pawaPay signed *a* digest; the
/// body could be replaced with anything as long as the header stayed.
pub fn verify_content_digest(header: &str, body: &[u8]) -> Result<()> {
    let header = header.trim();
    if header.is_empty() {
        return Err(Error::ValidationError(
            "pawaPay callback carries no Content-Digest".to_string(),
        ));
    }
    // `sha-512=:BASE64:` — possibly several, comma-separated.
    for entry in header.split(',') {
        let entry = entry.trim();
        let Some((algorithm, value)) = entry.split_once('=') else {
            continue;
        };
        let encoded = value.trim().trim_matches(':');
        let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            continue;
        };
        let actual = match algorithm.trim().to_ascii_lowercase().as_str() {
            "sha-256" => Sha256::digest(body).to_vec(),
            "sha-512" => Sha512::digest(body).to_vec(),
            _ => continue,
        };
        if actual == expected {
            return Ok(());
        }
        return Err(Error::ValidationError(
            "pawaPay callback body does not match its Content-Digest".to_string(),
        ));
    }
    Err(Error::ValidationError(
        "pawaPay Content-Digest names no algorithm this verifier can check".to_string(),
    ))
}

/// The raw signature bytes for `label` out of the `Signature` header.
pub fn signature_bytes(header: &str, label: &str) -> Result<Vec<u8>> {
    let wanted = format!("{label}=");
    let encoded = header
        .split(',')
        .map(str::trim)
        .find_map(|entry| entry.strip_prefix(&wanted))
        .ok_or_else(|| {
            Error::ValidationError(format!(
                "pawaPay Signature header carries no value labelled {label}"
            ))
        })?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded.trim().trim_matches(':'))
        .map_err(|e| Error::ValidationError(format!("pawaPay signature is not base64: {e}")))
}

/// Verify one callback against a PEM public key pawaPay published.
pub fn verify(req: &CallbackRequest, body: &[u8], public_key_pem: &str) -> Result<bool> {
    let input = parse_signature_input(&req.signature_input)?;

    // The only algorithm pawaPay signs callbacks with today. Named rather than
    // inferred: accepting whatever the header claims would let a caller pick a
    // weaker one.
    if !input.alg.is_empty() && input.alg != "ecdsa-p256-sha256" {
        return Err(Error::ValidationError(format!(
            "pawaPay signed with {}, which this verifier does not accept",
            input.alg
        )));
    }

    // A signature that has expired is refused even if it verifies. This is the
    // replay bound: without it a callback captured once stays valid for ever.
    if let Some(expires) = input.expires {
        let now = chrono::Utc::now().timestamp();
        if now > expires + EXPIRY_TOLERANCE_SECONDS {
            return Err(Error::ValidationError(
                "pawaPay callback signature has expired".to_string(),
            ));
        }
    }

    verify_content_digest(&req.content_digest, body)?;

    let key: VerifyingKey = PublicKey::from_public_key_pem(public_key_pem.trim())
        .map_err(|e| Error::InternalError(format!("pawaPay public key could not be read: {e}")))?
        .into();
    let signature = Signature::from_der(&signature_bytes(&req.signature, &input.label)?)
        .map_err(|e| Error::ValidationError(format!("pawaPay signature is not valid DER: {e}")))?;
    let base = signature_base(req, &input)?;

    Ok(key.verify(base.as_bytes(), &signature).is_ok())
}

/// How far past its stated expiry a signature is still accepted.
///
/// pawaPay signs a sixty-second window. Clocks drift, and a delivery that took
/// a moment longer than that window is not an attack — but a wide tolerance
/// gives a captured callback a long life. A minute is the smallest value that
/// does not reject honest traffic on a slightly slow clock.
const EXPIRY_TOLERANCE_SECONDS: i64 = 60;

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> SignatureInput {
        parse_signature_input(
            r#"sig-pp=("@method" "@authority" "@path" "signature-date" "content-digest" "content-type");alg="ecdsa-p256-sha256";keyid="HTTP_EC_P256_KEY:1";created=1714657551;expires=1714657611"#,
        )
        .unwrap()
    }

    #[test]
    fn the_component_list_keeps_its_order() {
        // Order is part of what was signed. Sorting it verifies nothing and
        // fails in a way that looks like a forgery.
        assert_eq!(
            input().components,
            vec![
                "@method",
                "@authority",
                "@path",
                "signature-date",
                "content-digest",
                "content-type"
            ]
        );
    }

    #[test]
    fn the_key_id_is_what_names_the_public_key() {
        assert_eq!(input().keyid, "HTTP_EC_P256_KEY:1");
        assert_eq!(input().alg, "ecdsa-p256-sha256");
        assert_eq!(input().expires, Some(1714657611));
    }

    #[test]
    fn the_parameters_are_kept_verbatim() {
        // Re-serialising these from parsed pieces would risk a different
        // spelling, and the signature covers the exact bytes.
        assert!(input()
            .params
            .starts_with(";alg=\"ecdsa-p256-sha256\";keyid="));
    }

    #[test]
    fn the_signature_base_is_one_line_per_component_then_the_parameters() {
        let req = CallbackRequest {
            method: "post".to_string(),
            authority: "API.sawabona.dev".to_string(),
            path: "/api/v1/webhooks/pawapay".to_string(),
            signature: String::new(),
            signature_input: String::new(),
            signature_date: "2024-05-02T16:45:51.131905Z".to_string(),
            content_digest: "sha-512=:abc:".to_string(),
            content_type: "application/json; charset=UTF-8".to_string(),
        };
        let base = signature_base(&req, &input()).unwrap();
        let lines: Vec<&str> = base.split('\n').collect();
        // The method is upper-cased and the authority lower-cased, per RFC-9421.
        assert_eq!(lines[0], "\"@method\": POST");
        assert_eq!(lines[1], "\"@authority\": api.sawabona.dev");
        assert_eq!(lines[2], "\"@path\": /api/v1/webhooks/pawapay");
        assert!(lines[6].starts_with("\"@signature-params\": (\"@method\""));
    }

    #[test]
    fn a_component_we_cannot_rebuild_is_refused_not_skipped() {
        let mut i = input();
        i.components.push("@query".to_string());
        let req = CallbackRequest {
            method: "POST".to_string(),
            authority: "h".to_string(),
            path: "/p".to_string(),
            signature: String::new(),
            signature_input: String::new(),
            signature_date: String::new(),
            content_digest: String::new(),
            content_type: String::new(),
        };
        assert!(signature_base(&req, &i).is_err());
    }

    #[test]
    fn a_body_that_does_not_match_its_digest_is_refused() {
        let body = b"{\"depositId\":\"a\"}";
        let digest = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body));
        let header = format!("sha-256=:{digest}:");
        assert!(verify_content_digest(&header, body).is_ok());
        assert!(verify_content_digest(&header, b"{\"depositId\":\"b\"}").is_err());
    }

    #[test]
    fn a_missing_digest_is_refused_rather_than_ignored() {
        assert!(verify_content_digest("", b"{}").is_err());
    }

    #[test]
    fn the_signature_value_is_found_by_its_label() {
        let raw = "sig-pp=:YWJj:";
        assert_eq!(signature_bytes(raw, "sig-pp").unwrap(), b"abc");
        assert!(signature_bytes(raw, "sig-other").is_err());
    }

    /// A callback signed the way pawaPay signs one, end to end: the base, an
    /// ECDSA P-256 signature over it, the public key as PEM. Every other test
    /// here stops short of the curve, so a `p256` upgrade that changed what
    /// verifies would have passed them all.
    #[test]
    fn a_callback_signed_with_the_published_key_verifies_and_a_tampered_one_does_not() {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::SigningKey;
        use p256::pkcs8::{EncodePublicKey, LineEnding};

        let signing_key = SigningKey::from_slice(&[7u8; 32]).expect("a valid scalar");
        let pem = signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("PEM");

        let body = br#"{"depositId":"a","status":"COMPLETED"}"#;
        let digest = base64::engine::general_purpose::STANDARD.encode(Sha512::digest(body));
        let expires = chrono::Utc::now().timestamp() + 30;
        let signature_input = format!(
            r#"sig-pp=("@method" "@authority" "@path" "signature-date" "content-digest" "content-type");alg="ecdsa-p256-sha256";keyid="HTTP_EC_P256_KEY:1";created={};expires={expires}"#,
            expires - 60
        );
        let mut req = CallbackRequest {
            method: "POST".to_string(),
            authority: "api.sawabona.dev".to_string(),
            path: "/api/v1/webhooks/pawapay".to_string(),
            signature: String::new(),
            signature_input: signature_input.clone(),
            signature_date: "2026-11-05T21:00:00Z".to_string(),
            content_digest: format!("sha-512=:{digest}:"),
            content_type: "application/json; charset=UTF-8".to_string(),
        };
        let base = signature_base(&req, &parse_signature_input(&signature_input).unwrap()).unwrap();
        let signature: Signature = signing_key.sign(base.as_bytes());
        req.signature = format!(
            "sig-pp=:{}:",
            base64::engine::general_purpose::STANDARD.encode(signature.to_der().as_bytes())
        );

        assert!(
            verify(&req, body, &pem).unwrap(),
            "pawaPay's own signature verifies"
        );

        let mut moved = req.clone();
        moved.path = "/api/v1/webhooks/stripe".to_string();
        assert!(
            !verify(&moved, body, &pem).unwrap(),
            "a signed callback replayed to another path does not"
        );
        assert!(
            verify(&req, br#"{"depositId":"b","status":"COMPLETED"}"#, &pem).is_err(),
            "nor does a different body under the same signature"
        );
    }
}
