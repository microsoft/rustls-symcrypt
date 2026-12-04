//! In-memory TLS negotiation with matching and mixed crypto providers.

use std::fs::File;
use std::io::{BufReader, Cursor};
use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, NamedGroup, RootCertStore,
    ServerConfig, ServerConnection,
};

use rustls_symcrypt::{
    custom_symcrypt_provider, default_symcrypt_provider, MLKEM1024, MLKEM512, MLKEM768, SECP256R1,
    SECP256R1MLKEM768, SECP384R1, SECP384R1MLKEM1024, SECP521R1, X25519MLKEM768,
};

const SERVER_NAME: &str = "localhost";

fn cert_path(file: &str) -> std::path::PathBuf {
    let mut path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("tests");
    path.push("certs");
    path.push(file);
    path
}

fn server_config(provider: CryptoProvider) -> ServerConfig {
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        File::open(cert_path("localhost.pem")).unwrap(),
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_file(cert_path("localhost.key")).unwrap();

    ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap()
}

fn client_config(provider: CryptoProvider) -> ClientConfig {
    let mut root_store = RootCertStore::empty();
    root_store.add_parsable_certificates(
        CertificateDer::pem_file_iter(cert_path("RootCA.pem"))
            .unwrap()
            .map(|cert| cert.unwrap()),
    );

    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

/// Moves every byte one side wants to write into the other side, then processes them.
fn transfer(from: &mut Connection, to: &mut Connection) -> Result<(), rustls::Error> {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    if buf.is_empty() {
        return Ok(());
    }

    let mut cursor = Cursor::new(buf);
    while cursor.position() < cursor.get_ref().len() as u64 {
        to.read_tls(&mut cursor).unwrap();
    }
    to.process_new_packets().map(|_| ())
}

/// Runs a complete handshake in memory and returns both sides for inspection.
fn try_handshake(
    client_provider: CryptoProvider,
    server_provider: CryptoProvider,
) -> Result<(Connection, Connection), rustls::Error> {
    let mut client = Connection::Client(
        ClientConnection::new(
            Arc::new(client_config(client_provider)),
            SERVER_NAME.try_into().unwrap(),
        )
        .unwrap(),
    );
    let mut server = Connection::Server(
        ServerConnection::new(Arc::new(server_config(server_provider))).unwrap(),
    );

    // Bounded so a stalled handshake fails the test instead of hanging CI.
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok((client, server));
        }
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
    }

    panic!("handshake did not complete within the flight budget");
}

fn with_groups(provider: &CryptoProvider, groups: &[NamedGroup]) -> CryptoProvider {
    let kx_groups = groups
        .iter()
        .map(|name| {
            *provider
                .kx_groups
                .iter()
                .find(|group| group.name() == *name)
                .unwrap()
        })
        .collect();
    CryptoProvider {
        kx_groups,
        ..provider.clone()
    }
}

fn check_handshake(
    offered: &[NamedGroup],
    accepted: &[NamedGroup],
    group: NamedGroup,
    kind: HandshakeKind,
) {
    let symcrypt = custom_symcrypt_provider(
        None,
        Some(vec![
            X25519MLKEM768,
            SECP256R1MLKEM768,
            #[cfg(feature = "x25519")]
            rustls_symcrypt::X25519,
            SECP256R1,
            SECP384R1,
            MLKEM768,
            MLKEM1024,
        ]),
    );
    let aws = CryptoProvider {
        kx_groups: aws_lc_rs::ALL_KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    for (peers, client, server) in [
        ("SymCrypt to SymCrypt", &symcrypt, &symcrypt),
        ("SymCrypt to aws-lc-rs", &symcrypt, &aws),
        ("aws-lc-rs to SymCrypt", &aws, &symcrypt),
    ] {
        let (client, server) =
            try_handshake(with_groups(client, offered), with_groups(server, accepted))
                .unwrap_or_else(|err| panic!("{peers}: {offered:?} to {accepted:?}: {err}"));
        for conn in [&client, &server] {
            assert_eq!(
                conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3),
                "{peers}"
            );
            assert_eq!(
                conn.negotiated_key_exchange_group().map(|g| g.name()),
                Some(group),
                "{peers}"
            );
            assert_eq!(conn.handshake_kind(), Some(kind), "{peers}");
        }
    }
}

#[test]
fn test_hybrid_handshakes() {
    for group in [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768] {
        check_handshake(&[group], &[group], group, HandshakeKind::Full);
    }
}

#[test]
fn standalone_interop() {
    for group in [NamedGroup::MLKEM768, NamedGroup::MLKEM1024] {
        check_handshake(&[group], &[group], group, HandshakeKind::Full);
    }
}

#[test]
fn groups_without_an_aws_lc_peer() {
    for (group, name) in [
        (SECP384R1MLKEM1024, SECP384R1MLKEM1024.name()),
        (MLKEM512, NamedGroup::MLKEM512),
        (SECP521R1, NamedGroup::secp521r1),
    ] {
        let provider = custom_symcrypt_provider(None, Some(vec![group]));
        let (client, server) = try_handshake(provider.clone(), provider).unwrap();
        for conn in [client, server] {
            assert_eq!(
                conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), name);
        }
    }
}

#[test]
fn p384_hybrid_retry_and_classical_fallback() {
    let p384 = NamedGroup::secp384r1;
    let hybrid = SECP384R1MLKEM1024.name();
    let provider = custom_symcrypt_provider(None, Some(vec![SECP384R1MLKEM1024, SECP384R1]));
    for (offered, selected, kind) in [
        (
            [p384, hybrid],
            hybrid,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
        ([hybrid, p384], p384, HandshakeKind::Full),
    ] {
        let (client, server) = try_handshake(
            with_groups(&provider, &offered),
            with_groups(&provider, &[selected]),
        )
        .unwrap();
        for conn in [client, server] {
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                selected
            );
            assert_eq!(conn.handshake_kind(), Some(kind));
        }
    }
}

#[test]
fn default_group_order_and_handshake() {
    let expected = [
        SECP384R1MLKEM1024.name(),
        NamedGroup::X25519MLKEM768,
        #[cfg(feature = "x25519")]
        NamedGroup::X25519,
        NamedGroup::MLKEM1024,
        NamedGroup::secp384r1,
        NamedGroup::secp256r1,
        NamedGroup::secp521r1,
    ];
    let provider = default_symcrypt_provider();
    assert_eq!(
        provider
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        expected
    );
    let (client, _) = try_handshake(provider, custom_symcrypt_provider(None, None)).unwrap();
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        expected[0]
    );
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn default_client_reuses_p384_and_retries_for_x25519_groups() {
    let server = aws_lc_rs::default_provider();
    for (selected, kind) in [
        (NamedGroup::secp384r1, HandshakeKind::Full),
        (
            NamedGroup::X25519MLKEM768,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
        #[cfg(feature = "x25519")]
        (NamedGroup::X25519, HandshakeKind::FullWithHelloRetryRequest),
    ] {
        let (client, _) = try_handshake(
            default_symcrypt_provider(),
            with_groups(&server, &[selected]),
        )
        .unwrap();
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            selected
        );
        assert_eq!(client.handshake_kind(), Some(kind));
    }
}

/// A server that only knows the classical half must be able to select it out of the client's
/// hybrid share, with no extra round trip. This is what `hybrid_component` buys.
///
/// The client must also enable the classical group separately for TLS 1.3.
#[test]
fn test_server_selects_classical_component_without_retry() {
    for (hybrid, classical) in [
        #[cfg(feature = "x25519")]
        (NamedGroup::X25519MLKEM768, NamedGroup::X25519),
        (NamedGroup::secp256r1MLKEM768, NamedGroup::secp256r1),
    ] {
        check_handshake(
            &[hybrid, classical],
            &[classical],
            classical,
            HandshakeKind::Full,
        );
    }
}

/// When the server supports none of the groups the client sent a share for, it asks for one it does
/// support. The client has to re-offer, and the hybrid group must survive that path.
#[test]
fn test_hello_retry_request() {
    let p384 = NamedGroup::secp384r1;
    for hybrid in [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768] {
        check_handshake(
            &[hybrid, p384],
            &[p384],
            p384,
            HandshakeKind::FullWithHelloRetryRequest,
        );
        check_handshake(
            &[p384, hybrid],
            &[hybrid],
            hybrid,
            HandshakeKind::FullWithHelloRetryRequest,
        );
    }
}
