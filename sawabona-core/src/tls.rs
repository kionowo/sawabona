//! The TLS configuration of every connection the engine opens to someone else.
//!
//! rustls on aws-lc-rs, for two reasons. OpenSSL is linked nowhere: reqwest's
//! default was native-tls, which is OpenSSL on Linux, and its version and
//! settings were whatever the image's Debian shipped. And aws-lc-rs is the
//! rustls provider with a post-quantum key exchange, X25519MLKEM768, which it
//! offers first: a payment call recorded today cannot be decrypted later by
//! whoever breaks X25519 alone.
//!
//! The lowest version accepted depends on who is at the other end:
//!
//! - **[`MinTls::Tls13`] — the payment providers.** Every one the engine calls
//!   (Paddle, Stripe, PayPal, Mollie, pawaPay, Flutterwave) answers in TLS 1.3,
//!   so nothing older is offered: a server, or a middlebox, that can only do
//!   1.2 fails the handshake instead of getting it.
//! - **[`MinTls::Tls12`] — webhook deliveries.** The destination is a
//!   customer's server, chosen by them; one still on TLS 1.2 keeps receiving
//!   its events. 1.3 is still offered first and negotiated whenever it can be.
//!
//! Roots are the Mozilla store compiled in ([`webpki_roots`]), not the image's
//! CA bundle, so the same binary trusts the same authorities everywhere.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

/// The lowest TLS version a connection may settle on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinTls {
    /// TLS 1.2 or 1.3; 1.3 whenever the server can.
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// The client configuration for connections that must reach at least `min`,
/// trusting the Mozilla root store. ALPN offers HTTP/2, then HTTP/1.1.
pub fn client_config(min: MinTls) -> ClientConfig {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    client_config_with_roots(min, roots)
}

/// [`client_config`], trusting `roots` instead: a test's own authority.
pub fn client_config_with_roots(min: MinTls, roots: RootCertStore) -> ClientConfig {
    let versions: &[&'static rustls::SupportedProtocolVersion] = match min {
        MinTls::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        MinTls::Tls13 => &[&rustls::version::TLS13],
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    // A configuration passed to reqwest is used as it is: without this, no
    // ALPN is sent and every connection stays on HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConnection, NamedGroup, ProtocolVersion, ServerConfig, ServerConnection};

    const HOST: &str = "provider.test";

    /// A test authority and a server certificate for [`HOST`] it signed.
    fn authority() -> (
        RootCertStore,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![HOST.to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        (roots, leaf.der().clone(), key)
    }

    /// A server speaking only `versions`, with the default aws-lc-rs groups.
    fn server(
        versions: &[&'static rustls::SupportedProtocolVersion],
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> ServerConnection {
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        ServerConnection::new(Arc::new(config)).unwrap()
    }

    /// Run a handshake in memory. `Err` carries whichever side gave up.
    fn handshake(
        client: ClientConfig,
        mut server: ServerConnection,
    ) -> Result<ClientConnection, rustls::Error> {
        let name = ServerName::try_from(HOST).unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        for _ in 0..16 {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            server.read_tls(&mut wire.as_slice()).unwrap();
            let server_result = server.process_new_packets();

            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets()?;
            server_result?;

            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(client);
            }
        }
        panic!("the handshake neither finished nor failed");
    }

    #[test]
    fn a_provider_connection_refuses_a_server_that_stops_at_tls_1_2() {
        let (roots, cert, key) = authority();
        let only_12 = server(&[&rustls::version::TLS12], cert, key);
        let err = handshake(client_config_with_roots(MinTls::Tls13, roots), only_12)
            .expect_err("a TLS 1.3 client must not settle for 1.2");
        assert!(
            matches!(
                err,
                rustls::Error::PeerIncompatible(_) | rustls::Error::AlertReceived(_)
            ),
            "refused for another reason: {err:?}"
        );
    }

    #[test]
    fn a_provider_connection_is_tls_1_3_with_the_post_quantum_exchange() {
        let (roots, cert, key) = authority();
        let both = server(
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            cert,
            key,
        );
        let conn = handshake(client_config_with_roots(MinTls::Tls13, roots), both).unwrap();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "the post-quantum hybrid exchange was not negotiated"
        );
    }

    #[test]
    fn a_webhook_delivery_still_reaches_a_tls_1_2_server_and_prefers_1_3() {
        let (roots, cert, key) = authority();
        let only_12 = server(&[&rustls::version::TLS12], cert.clone(), key.clone_key());
        let conn = handshake(
            client_config_with_roots(MinTls::Tls12, roots.clone()),
            only_12,
        )
        .expect("a customer's TLS 1.2 endpoint keeps receiving its events");
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_2));

        let both = server(
            &[&rustls::version::TLS13, &rustls::version::TLS12],
            cert,
            key,
        );
        let conn = handshake(client_config_with_roots(MinTls::Tls12, roots), both).unwrap();
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    }

    #[test]
    fn an_unknown_authority_is_refused() {
        let (_, cert, key) = authority();
        let (other_roots, _, _) = authority();
        let srv = server(&[&rustls::version::TLS13], cert, key);
        assert!(handshake(client_config_with_roots(MinTls::Tls13, other_roots), srv).is_err());
    }

    #[test]
    fn both_configurations_offer_http2_then_http1() {
        for min in [MinTls::Tls12, MinTls::Tls13] {
            assert_eq!(
                client_config(min).alpn_protocols,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            );
        }
    }
}
