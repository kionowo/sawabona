//! What makes a store's word evidence.
//!
//! Three shapes, one posture: a payload nobody can authenticate is a payload
//! that did not arrive. The decoding next door reads what a store SAYS; this
//! decides whether the store said it.
//!
//! * **Apple** signs a JWS whose header carries the certificate chain that
//!   issued it (`x5c`). Verifying it means walking that chain to a root we
//!   trust, checking each link and each validity window, and only then
//!   checking the signature over the payload.
//! * **Huawei** signs the purchase blob with the application's key: a plain
//!   RSA-SHA256 signature over the bytes, against a public key from AppGallery
//!   Connect.
//! * **Google** does not sign the purchase at all — it signs the PUSH, with an
//!   OIDC token, and the purchase itself is read back from its API. So what is
//!   authenticated here is "Google sent this", which is the only thing that
//!   token can prove.
//!
//! Everything below runs offline, against keys the caller supplies. That is
//! what makes it testable before anybody owns a developer account: the fixtures
//! beside this file are a three-certificate chain and a transaction signed with
//! it, generated once, and the production difference is one root certificate.

use base64::Engine;
use chrono::{DateTime, Utc};
use ring::signature;
use x509_parser::prelude::*;

use crate::error::{Error, Result};

/// The roots a chain must reach, as DER.
///
/// Apple's production root in production; the fixture root in a test. Nothing
/// else about the verification changes between the two, which is the point.
#[derive(Debug, Clone, Default)]
pub struct TrustedRoots(pub Vec<Vec<u8>>);

impl TrustedRoots {
    /// Read roots from base64 DER, one per entry.
    pub fn from_base64(roots: &[String]) -> Result<Self> {
        let mut out = Vec::with_capacity(roots.len());
        for r in roots {
            out.push(
                base64::engine::general_purpose::STANDARD
                    .decode(r.trim())
                    .map_err(|e| Error::ValidationError(format!("root is not base64 DER: {e}")))?,
            );
        }
        Ok(TrustedRoots(out))
    }

    fn trusts(&self, der: &[u8]) -> bool {
        self.0.iter().any(|r| r.as_slice() == der)
    }
}

/// Verify a JWS signed by a certificate chain, and return its payload.
///
/// The order is deliberate. The chain is walked FIRST — root, links, validity —
/// and the payload is only read once the leaf has been shown to descend from a
/// root we trust. Checking the signature first would mean trusting a key that
/// arrived in the same envelope as the thing it signs, which proves nothing.
pub fn verify_jws_with_chain(
    jws: &str,
    roots: &TrustedRoots,
    now: DateTime<Utc>,
) -> Result<serde_json::Value> {
    let mut parts = jws.split('.');
    let (header_b64, payload_b64, signature_b64) =
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s), None) => (h, p, s),
            _ => {
                return Err(Error::ValidationError(
                    "not a JWS: expected exactly three dot-separated segments".into(),
                ))
            }
        };

    let header: serde_json::Value = serde_json::from_slice(&b64url(header_b64)?)
        .map_err(|e| Error::ValidationError(format!("JWS header is not JSON: {e}")))?;
    if header["alg"].as_str() != Some("ES256") {
        return Err(Error::ValidationError(format!(
            "unsupported JWS algorithm {:?} — a store signs with ES256",
            header["alg"].as_str().unwrap_or("(none)")
        )));
    }
    let x5c = header["x5c"]
        .as_array()
        .ok_or_else(|| Error::ValidationError("JWS header carries no x5c chain".into()))?;
    if x5c.len() != 3 {
        return Err(Error::ValidationError(
            "x5c holds fewer than two certificates: a leaf alone proves nothing".into(),
        ));
    }

    let chain: Vec<Vec<u8>> = x5c
        .iter()
        .map(|c| {
            c.as_str()
                .ok_or_else(|| Error::ValidationError("x5c entry is not a string".into()))
                .and_then(|s| {
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .map_err(|e| {
                            Error::ValidationError(format!("x5c entry is not base64 DER: {e}"))
                        })
                })
        })
        .collect::<Result<_>>()?;

    // The root the chain ends on must be one of ours. Anyone can build a chain;
    // only this makes it Apple's.
    let root = chain.last().expect("length checked above");
    if !roots.trusts(root) {
        return Err(Error::ValidationError(
            "the chain does not end on a trusted root — the signature may be perfectly valid \
             and still be somebody else's"
                .into(),
        ));
    }

    // Validate the path with rustls-webpki, independently of the JWS algorithm.
    let certificates: Vec<_> = chain
        .iter()
        .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
        .collect();
    let anchor = webpki::anchor_from_trusted_cert(certificates.last().unwrap())
        .map_err(|e| Error::ValidationError(format!("Invalid trust anchor: {e}")))?;
    let anchors = [anchor];
    let leaf_cert = webpki::EndEntityCert::try_from(&certificates[0])
        .map_err(|e| Error::ValidationError(format!("Invalid leaf certificate: {e}")))?;
    let unix = u64::try_from(now.timestamp())
        .map_err(|_| Error::ValidationError("Invalid certificate verification time".into()))?;
    // id-kp-codeSigning (1.3.6.1.5.5.7.3.3). Absent EKU is unrestricted;
    // Apple's required proprietary extensions are checked separately below.
    leaf_cert
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &certificates[1..certificates.len() - 1],
            rustls::pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(unix)),
            webpki::KeyUsage::required_if_present(&[0x2b, 6, 1, 5, 5, 7, 3, 3]),
            None,
            None,
        )
        .map_err(|e| {
            Error::ValidationError(format!("Certificate path is not valid at {now}: {e}"))
        })?;

    for (index, der) in chain.iter().enumerate() {
        let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
            Error::ValidationError(format!("certificate {index} in x5c is not X.509: {e}"))
        })?;
        let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0);
        let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0);
        match (not_before, not_after) {
            (Some(from), Some(to)) if now >= from && now <= to => {}
            _ => {
                return Err(Error::ValidationError(format!(
                    "certificate {index} in x5c is not valid at {now}"
                )))
            }
        }

        let usage = cert
            .key_usage()
            .map_err(|e| Error::ValidationError(format!("Invalid key usage: {e}")))?;
        if usage.as_ref().is_some_and(|ku| {
            if index == 0 {
                !ku.value.digital_signature()
            } else {
                !ku.value.key_cert_sign()
            }
        }) {
            return Err(Error::ValidationError(
                "Certificate key usage does not permit its role".into(),
            ));
        }
        if index > 0 {
            let constraints = cert
                .basic_constraints()
                .map_err(|e| Error::ValidationError(format!("Invalid CA constraints: {e}")))?
                .ok_or_else(|| Error::ValidationError("Issuer has no CA constraints".into()))?;
            if !constraints.value.ca
                || constraints
                    .value
                    .path_len_constraint
                    .is_some_and(|limit| index - 1 > limit as usize)
            {
                return Err(Error::ValidationError(
                    "Issuer CA or path-length constraint refused".into(),
                ));
            }
        }
        let required = match index {
            0 => Some("1.2.840.113635.100.6.11.1"),
            1 => Some("1.2.840.113635.100.6.2.1"),
            _ => None,
        };
        if required.is_some_and(|oid| {
            !cert
                .extensions()
                .iter()
                .any(|ext| ext.oid.to_id_string() == oid)
        }) {
            return Err(Error::ValidationError(
                "Certificate is not authorized for App Store signing".into(),
            ));
        }
    }

    // And finally the payload itself, with the leaf's key.
    let (_, leaf) = X509Certificate::from_der(&chain[0])
        .map_err(|e| Error::ValidationError(format!("leaf is not X.509: {e}")))?;
    let leaf_key = leaf.public_key().subject_public_key.data.as_ref();
    let signature = b64url(signature_b64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, leaf_key)
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            Error::ValidationError(
                "the JWS signature does not match its payload — it was altered in flight, or \
                 signed by another key"
                    .into(),
            )
        })?;

    serde_json::from_slice(&b64url(payload_b64)?)
        .map_err(|e| Error::ValidationError(format!("JWS payload is not JSON: {e}")))
}

/// Verify the OIDC token Google signs its Pub/Sub push with.
///
/// Google does not sign the purchase — it signs the DELIVERY, and the purchase
/// itself is read back from the Play API. So this proves one thing, which is
/// the only thing that token can prove: Google sent this, to us. Without it a
/// notification is a JSON body anybody can post, and posting one could cancel
/// a paying customer's right or extend a lapsed subscription.
///
/// `jwks` is Google's published key set. It is a parameter rather than a fetch
/// so this can be tested offline and so a caller may cache it — the keys
/// rotate, and fetching them on every notification is a dependency on Google
/// being reachable at the moment somebody's subscription renews.
pub fn verify_google_push_token(
    jwt: &str,
    jwks: &serde_json::Value,
    audience: &str,
) -> Result<serde_json::Value> {
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};

    let header = decode_header(jwt)
        .map_err(|e| Error::ValidationError(format!("push token has no readable header: {e}")))?;
    if header.alg != Algorithm::RS256 {
        return Err(Error::ValidationError(format!(
            "unsupported push-token algorithm {:?} — Google signs with RS256",
            header.alg
        )));
    }
    let kid = header
        .kid
        .ok_or_else(|| Error::ValidationError("push token names no key id".into()))?;

    let key = jwks["keys"]
        .as_array()
        .ok_or_else(|| Error::ValidationError("key set has no keys".into()))?
        .iter()
        .find(|k| k["kid"].as_str() == Some(kid.as_str()))
        .ok_or_else(|| {
            Error::ValidationError(format!(
                "push token was signed with key '{kid}', which is not in the key set — a stale \
                 cache looks exactly like this, and so does a forgery"
            ))
        })?;
    let (n, e) = match (key["n"].as_str(), key["e"].as_str()) {
        (Some(n), Some(e)) => (n, e),
        _ => {
            return Err(Error::ValidationError(
                "key set entry is not an RSA key".into(),
            ))
        }
    };

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[audience]);
    // Google states one or the other, and has for years.
    validation.set_issuer(&["accounts.google.com", "https://accounts.google.com"]);

    let decoded = decode::<serde_json::Value>(
        jwt,
        &DecodingKey::from_rsa_components(n, e)
            .map_err(|e| Error::ValidationError(format!("key set entry is unusable: {e}")))?,
        &validation,
    )
    .map_err(|e| {
        Error::ValidationError(format!(
            "push token does not verify: {e} — wrong audience, expired, or not Google's"
        ))
    })?;
    Ok(decoded.claims)
}

/// Require the authenticated Pub/Sub push identity, independently of audience.
pub fn require_google_push_identity(claims: &serde_json::Value, expected: &str) -> Result<()> {
    if expected.trim().is_empty()
        || claims["email"].as_str() != Some(expected)
        || claims["email_verified"].as_bool() != Some(true)
    {
        return Err(Error::ValidationError(
            "Push token does not identify the authorized verified service account".into(),
        ));
    }
    Ok(())
}

/// Verify Huawei's `dataSignature` over `purchaseData`.
///
/// The public key comes from AppGallery Connect as base64 of an X.509
/// SubjectPublicKeyInfo; the signature is RSA-SHA256 over the purchase blob's
/// bytes, exactly as they were sent — re-serialising the JSON first is the
/// classic way to produce a signature that will never verify again.
pub fn verify_rsa_sha256(data: &[u8], signature_b64: &str, public_key_b64: &str) -> Result<()> {
    let spki_der = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .map_err(|e| Error::ValidationError(format!("public key is not base64: {e}")))?;
    let (_, spki) = SubjectPublicKeyInfo::from_der(&spki_der)
        .map_err(|e| Error::ValidationError(format!("public key is not an X.509 SPKI: {e}")))?;
    let sig = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|e| Error::ValidationError(format!("signature is not base64: {e}")))?;

    signature::UnparsedPublicKey::new(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        spki.subject_public_key.data.as_ref(),
    )
    .verify(data, &sig)
    .map_err(|_| {
        Error::ValidationError(
            "the purchase signature does not match the purchase data — altered in flight, or \
             signed by another application's key"
                .into(),
        )
    })
}

fn b64url(segment: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| Error::ValidationError(format!("JWS segment is not base64url: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A transaction signed by a three-certificate chain, generated once with
    /// OpenSSL. The production difference is one root certificate — which is
    /// exactly why this can be tested before anybody owns a developer account.
    const JWS: &str = include_str!("testdata/signed_transaction.jws");
    const ROOT: &str = include_str!("testdata/test_root.der.b64");
    const OTHER_ROOT: &str = include_str!("testdata/other_root.der.b64");

    fn roots(b64: &str) -> TrustedRoots {
        TrustedRoots::from_base64(&[b64.trim().to_string()]).expect("root")
    }

    fn now() -> DateTime<Utc> {
        Utc::now()
    }

    const JWKS: &str = include_str!("testdata/test_jwks.json");
    const RSA_KEY_PEM: &str = include_str!("testdata/test_rsa_key.pem");

    fn google_push_token(audience: &str, issuer: &str, kid: &str) -> String {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_string());
        let claims = serde_json::json!({
            "aud": audience,
            "iss": issuer,
            "exp": (Utc::now() + chrono::Duration::hours(1)).timestamp(),
            "email": "play-notifications@system.gserviceaccount.com",
            "email_verified": true,
        });
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(RSA_KEY_PEM.as_bytes()).expect("key"),
        )
        .expect("sign")
    }

    #[test]
    fn a_push_google_signed_for_us_is_accepted() {
        let jwt = google_push_token(
            "https://sawabona.example/store-notifications",
            "accounts.google.com",
            "test-key",
        );
        let claims = verify_google_push_token(
            &jwt,
            &serde_json::from_str(JWKS).unwrap(),
            "https://sawabona.example/store-notifications",
        )
        .expect("verify");
        assert_eq!(
            claims["email"],
            "play-notifications@system.gserviceaccount.com"
        );
    }

    #[test]
    fn a_push_signed_for_somebody_else_is_refused() {
        // The token is genuinely Google's. It is simply not addressed to us —
        // which is what stops one engine replaying another's notifications.
        let jwt = google_push_token(
            "https://someone-else.example/hook",
            "accounts.google.com",
            "test-key",
        );
        assert!(verify_google_push_token(
            &jwt,
            &serde_json::from_str(JWKS).unwrap(),
            "https://sawabona.example/store-notifications",
        )
        .is_err());
    }

    #[test]
    fn a_push_naming_a_key_we_do_not_have_says_which() {
        let jwt = google_push_token(
            "https://sawabona.example/store-notifications",
            "accounts.google.com",
            "rotated-away",
        );
        let err = verify_google_push_token(
            &jwt,
            &serde_json::from_str(JWKS).unwrap(),
            "https://sawabona.example/store-notifications",
        )
        .expect_err("an unknown key id must be refused");
        assert!(err.to_string().contains("rotated-away"), "{err}");
    }

    const HUAWEI_PURCHASE: &str = include_str!("testdata/huawei_purchase.json");
    const HUAWEI_SIGNATURE: &str = include_str!("testdata/huawei_signature.b64");
    const HUAWEI_PUBLIC_KEY: &str = include_str!("testdata/huawei_public_key.b64");

    #[test]
    fn a_purchase_signed_by_the_application_key_verifies() {
        verify_rsa_sha256(
            HUAWEI_PURCHASE.as_bytes(),
            HUAWEI_SIGNATURE.trim(),
            HUAWEI_PUBLIC_KEY.trim(),
        )
        .expect("verify");
    }

    #[test]
    fn one_byte_of_the_purchase_changed_and_it_no_longer_verifies() {
        // Including a byte nobody would notice: the expiry, moved by one day.
        let altered = HUAWEI_PURCHASE.replace("1893456000000", "1893542400000");
        let err = verify_rsa_sha256(
            altered.as_bytes(),
            HUAWEI_SIGNATURE.trim(),
            HUAWEI_PUBLIC_KEY.trim(),
        )
        .expect_err("an altered purchase must be refused");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn a_signature_from_another_key_is_refused() {
        // The same bytes, signed by nobody we know: a well-formed signature is
        // not evidence, a signature by THIS application's key is.
        let other_sig = base64::engine::general_purpose::STANDARD.encode([0u8; 256]);
        assert!(verify_rsa_sha256(
            HUAWEI_PURCHASE.as_bytes(),
            &other_sig,
            HUAWEI_PUBLIC_KEY.trim(),
        )
        .is_err());
    }

    #[test]
    fn a_transaction_signed_by_a_trusted_chain_is_read() {
        let payload = verify_jws_with_chain(JWS.trim(), &roots(ROOT), now()).expect("verify");
        assert_eq!(payload["productId"], "com.acme.premium.monthly");
        assert_eq!(payload["originalTransactionId"], "2000000900000001");
    }

    #[test]
    fn invalid_issuer_purpose_and_path_constraints_are_refused() {
        for fixture in [
            include_str!("testdata/non_ca_intermediate.jws"),
            include_str!("testdata/wrong_leaf_purpose.jws"),
            include_str!("testdata/missing_apple_policy.jws"),
            include_str!("testdata/unknown_critical.jws"),
        ] {
            assert!(verify_jws_with_chain(fixture.trim(), &roots(ROOT), now()).is_err());
        }
        assert!(verify_jws_with_chain(
            include_str!("testdata/exceeded_path_length.jws").trim(),
            &roots(include_str!("testdata/path_length_root.der.b64")),
            now()
        )
        .is_err());
    }

    #[test]
    fn signed_google_tokens_must_name_the_verified_push_account() {
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
        let audience = "https://sawabona.example/notifications";
        let expected = "play-notifications@system.gserviceaccount.com";
        for (email, verified, accepted) in [
            (Some(expected), Some(true), true),
            (Some("other@system.gserviceaccount.com"), Some(true), false),
            (None, Some(true), false),
            (Some(expected), Some(false), false),
            (Some(expected), None, false),
        ] {
            let mut claims = serde_json::json!({"aud":audience,"iss":"accounts.google.com",
                "exp":(Utc::now()+chrono::Duration::hours(1)).timestamp()});
            if let Some(email) = email {
                claims["email"] = email.into();
            }
            if let Some(verified) = verified {
                claims["email_verified"] = verified.into();
            }
            let mut header = Header::new(Algorithm::RS256);
            header.kid = Some("test-key".into());
            let token = encode(
                &header,
                &claims,
                &EncodingKey::from_rsa_pem(RSA_KEY_PEM.as_bytes()).unwrap(),
            )
            .unwrap();
            let decoded =
                verify_google_push_token(&token, &serde_json::from_str(JWKS).unwrap(), audience)
                    .unwrap();
            assert_eq!(
                require_google_push_identity(&decoded, expected).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn a_chain_that_ends_on_another_root_is_refused() {
        // The signature is perfectly valid. It is simply not ours — which is
        // the whole reason the root is checked and not just the maths.
        let err = verify_jws_with_chain(JWS.trim(), &roots(OTHER_ROOT), now())
            .expect_err("an untrusted root must be refused");
        assert!(err.to_string().contains("trusted root"), "{err}");
    }

    #[test]
    fn an_altered_payload_is_refused() {
        let mut parts: Vec<&str> = JWS.trim().split('.').collect();
        let tampered = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "productId": "com.acme.premium.monthly",
                "originalTransactionId": "2000000900000001",
                "expiresDate": 4_102_444_800_000i64,
                "environment": "Production",
            }))
            .unwrap(),
        );
        parts[1] = &tampered;
        let err = verify_jws_with_chain(&parts.join("."), &roots(ROOT), now())
            .expect_err("a rewritten payload must be refused");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[test]
    fn a_chain_of_one_proves_nothing_and_says_so() {
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({"alg": "ES256", "x5c": ["AAAA"]})).unwrap(),
        );
        let err = verify_jws_with_chain(&format!("{header}.e30.AA"), &roots(ROOT), now())
            .expect_err("a leaf alone must be refused");
        assert!(err.to_string().contains("fewer than two"), "{err}");
    }

    #[test]
    fn an_algorithm_we_do_not_expect_is_refused_before_anything_else() {
        // `alg: none` is the oldest JWT attack there is, and it is refused
        // before the payload is looked at rather than after.
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&serde_json::json!({"alg": "none"})).unwrap());
        let err = verify_jws_with_chain(&format!("{header}.e30.AA"), &roots(ROOT), now())
            .expect_err("alg none must be refused");
        assert!(
            err.to_string().contains("unsupported JWS algorithm"),
            "{err}"
        );
    }

    #[test]
    fn a_certificate_outside_its_validity_window_is_refused() {
        // The fixture chain is valid for years, so the clock is moved instead.
        let long_ago = DateTime::from_timestamp(0, 0).unwrap();
        let err = verify_jws_with_chain(JWS.trim(), &roots(ROOT), long_ago)
            .expect_err("a certificate not yet valid must be refused");
        assert!(err.to_string().contains("not valid at"), "{err}");
    }
}
