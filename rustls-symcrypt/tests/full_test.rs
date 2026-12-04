use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{CipherSuite, SupportedCipherSuite};

use rustls_symcrypt::{
    custom_symcrypt_provider, default_symcrypt_provider, SECP256R1, SECP384R1,
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
};

#[cfg(feature = "x25519")]
use rustls_symcrypt::X25519;

#[cfg(feature = "chacha")]
use rustls_symcrypt::{
    TLS13_CHACHA20_POLY1305_SHA256, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
};

static TEST_CERT_PATH: once_cell::sync::Lazy<PathBuf> = once_cell::sync::Lazy::new(|| {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("tests");
    path.push("certs");
    path
});

struct OpenSslChild(Child);

fn openssl() -> Command {
    Command::new(env::var_os("OPENSSL_EXE").unwrap_or_else(|| "openssl".into()))
}

impl Drop for OpenSslChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        if let Err(err) = self.0.wait() {
            let _ = writeln!(io::stderr(), "failed to reap OpenSSL: {err}");
        }
    }
}

fn openssl_listen_address(output: impl BufRead) -> io::Result<String> {
    for line in output.lines() {
        let line = line?;
        if let Some(address) = line.strip_prefix("ACCEPT ") {
            return Ok(address.to_owned());
        }
        if line == "ACCEPT" {
            return Err(io::Error::other(
                "this OpenSSL did not print its bound port",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "OpenSSL exited before reporting its listening address",
    ))
}

fn connect_local_openssl(cert_stem: &str, args: &[&str]) -> (OpenSslChild, TcpStream) {
    let mut server = OpenSslChild(
        openssl()
            .args([
                "s_server",
                "-accept",
                "127.0.0.1:0",
                "-naccept",
                "1",
                "-www",
            ])
            .arg("-cert")
            .arg(TEST_CERT_PATH.join(format!("{cert_stem}.pem")))
            .arg("-key")
            .arg(TEST_CERT_PATH.join(format!("{cert_stem}.key")))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("failed to start openssl s_server"),
    );
    let mut stdout = server.0.stdout.take().unwrap();
    thread::scope(move |scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || {
            let address = openssl_listen_address(BufReader::new(&mut stdout));
            let _ = tx.send((address, stdout));
        });
        // The closure owns the child: on timeout it kills it before the scope joins the pipe reader.
        let (address, stdout) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("OpenSSL did not report a listening address within 10 seconds");
        server.0.stdout = Some(stdout);
        let sock =
            TcpStream::connect(address.expect("could not read OpenSSL listening address")).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        (server, sock)
    })
}

fn test_with_config(
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
) -> CipherSuite {
    test_local_provider(custom_symcrypt_provider(
        Some(vec![suite]),
        Some(vec![group]),
    ))
}

fn test_local_provider(provider: CryptoProvider) -> CipherSuite {
    handshake_with_openssl_server(provider, "localhost", &[])
        .negotiated_cipher_suite()
        .unwrap()
        .suite()
}

fn handshake_with_openssl_server(
    provider: CryptoProvider,
    cert_stem: &str,
    args: &[&str],
) -> rustls::ClientConnection {
    let mut root_store = rustls::RootCertStore::empty();
    let certs = rustls_pemfile::certs(&mut BufReader::new(
        File::open(TEST_CERT_PATH.join("RootCA.pem")).unwrap(),
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    for cert in certs {
        root_store.add(cert).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let server_name = "localhost".try_into().unwrap();

    let (_server, mut sock) = connect_local_openssl(cert_stem, args);
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut status = String::new();
    BufReader::new(tls).read_line(&mut status).unwrap();
    assert!(status.starts_with("HTTP/1.0 200"), "{status:?}");
    conn
}

fn handshake_with_openssl_client(
    provider: CryptoProvider,
    group: &str,
) -> rustls::ServerConnection {
    let certs = CertificateDer::pem_file_iter(TEST_CERT_PATH.join("localhost.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(TEST_CERT_PATH.join("localhost.key")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut client = OpenSslChild(
        openssl()
            .args([
                "s_client",
                "-connect",
                &listener.local_addr().unwrap().to_string(),
                "-tls1_3",
                "-groups",
                group,
                "-quiet",
                "-servername",
                "localhost",
                "-verify_return_error",
                "-verify_hostname",
                "localhost",
                "-CAfile",
            ])
            .arg(TEST_CERT_PATH.join("RootCA.pem"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    client
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"ping\n")
        .unwrap();
    let timeout = Duration::from_secs(10);
    let deadline = Instant::now() + timeout;
    let mut sock = loop {
        match listener.accept() {
            Ok((sock, _)) => break sock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = client.0.try_wait().unwrap() {
                    panic!("openssl s_client exited before connecting for {group}: {status}");
                }
                assert!(
                    Instant::now() < deadline,
                    "openssl s_client timed out connecting for {group}"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("failed to accept openssl s_client for {group}: {error}"),
        }
    };
    sock.set_nonblocking(false).unwrap();
    sock.set_read_timeout(Some(timeout)).unwrap();
    sock.set_write_timeout(Some(timeout)).unwrap();
    let mut data = [0; 4];
    rustls::Stream::new(&mut conn, &mut sock)
        .read_exact(&mut data)
        .unwrap();
    assert_eq!(&data, b"ping");
    conn.send_close_notify();
    while conn.wants_write() {
        conn.write_tls(&mut sock).unwrap();
    }
    drop(client.0.stdin.take());
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = client.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "openssl s_client failed for {group}: {status}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "openssl s_client did not exit for {group}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    conn
}

#[test]
#[ignore = "requires OpenSSL 3.5+ with TLS ML-KEM groups; run explicitly in CI"]
fn openssl_tls13_group_interop() {
    use rustls_symcrypt::{
        MLKEM1024, MLKEM512, MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024, SECP521R1,
        X25519MLKEM768,
    };
    for (group, openssl_name) in [
        (X25519MLKEM768, "X25519MLKEM768"),
        (SECP256R1MLKEM768, "SecP256r1MLKEM768"),
        (SECP384R1MLKEM1024, "SecP384r1MLKEM1024"),
        (MLKEM512, "MLKEM512"),
        (MLKEM768, "MLKEM768"),
        (MLKEM1024, "MLKEM1024"),
        (SECP521R1, "P-521"),
    ] {
        let provider = custom_symcrypt_provider(None, Some(vec![group]));
        let client = handshake_with_openssl_server(
            provider.clone(),
            "localhost",
            &["-tls1_3", "-groups", openssl_name],
        );
        let server = handshake_with_openssl_client(provider, openssl_name);
        for conn in [
            rustls::Connection::Client(client),
            rustls::Connection::Server(server),
        ] {
            assert_eq!(
                conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3),
                "{openssl_name}"
            );
            assert_eq!(
                conn.negotiated_key_exchange_group().unwrap().name(),
                group.name(),
                "{openssl_name}"
            );
        }
    }
}

fn test_with_custom_config_to_internet(
    suite: SupportedCipherSuite,
    group: &'static dyn SupportedKxGroup,
    host_name: String,
) -> CipherSuite {
    let cipher_suites = vec![suite];
    let kx_group = vec![group];

    // Add default webpki roots to the root store
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    let config = rustls::ClientConfig::builder_with_provider(Arc::new(custom_symcrypt_provider(
        Some(cipher_suites),
        Some(kx_group),
    )))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let server_name = host_name.clone().try_into().unwrap();
    let addr = format!("{}:443", host_name);
    let mut sock = TcpStream::connect(&addr).unwrap();

    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(
        format!(
            "GET / HTTP/1.1\r\n\
            Host: {}\r\n\
            Connection: close\r\n\
            Accept-Encoding: identity\r\n\
            \r\n",
            host_name
        )
        .as_bytes(),
    )
    .unwrap();

    let ciphersuite = tls.conn.negotiated_cipher_suite().unwrap();

    let mut exit_buffer: [u8; 1] = [0]; // Size 1 because "Q" is a single byte command
    exit_buffer[0] = b'Q'; // Assign the ASCII value of "Q" to the buffer

    // Write the "Q" command to the TLS connection stream
    tls.write_all(&exit_buffer).unwrap();
    ciphersuite.suite()
}

// Test TLS 1.3 Cipher Suites

#[test]
fn test_tls13_aes_128_256() {
    let expected_suite = test_with_config(TLS13_AES_128_GCM_SHA256, SECP384R1);
    assert_eq!(expected_suite, CipherSuite::TLS13_AES_128_GCM_SHA256);
}

#[test]
fn test_tls13_aes_256_384() {
    let expected_suite = test_with_config(TLS13_AES_256_GCM_SHA384, SECP256R1);
    assert_eq!(expected_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
}

#[cfg(feature = "chacha")]
#[test]
fn test_tls13_chacha_1305() {
    let expected_suite = test_with_config(TLS13_CHACHA20_POLY1305_SHA256, SECP256R1);
    assert_eq!(expected_suite, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
}

// Test TLS 1.2 Cipher Suites

#[test]
fn test_tls12_ecdsa_and_chacha_suites() {
    for (suite, cert_stem, openssl_cipher) in [
        (
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            "localhost-ecdsa",
            "ECDHE-ECDSA-AES128-GCM-SHA256",
        ),
        (
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            "localhost-ecdsa",
            "ECDHE-ECDSA-AES256-GCM-SHA384",
        ),
        #[cfg(feature = "chacha")]
        (
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            "localhost-ecdsa",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
        ),
        #[cfg(feature = "chacha")]
        (
            TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            "localhost",
            "ECDHE-RSA-CHACHA20-POLY1305",
        ),
    ] {
        let provider = custom_symcrypt_provider(Some(vec![suite]), Some(vec![SECP256R1]));
        let client = handshake_with_openssl_server(
            provider,
            cert_stem,
            &["-tls1_2", "-cipher", openssl_cipher],
        );
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_2),
            "{openssl_cipher}"
        );
        assert_eq!(
            client.negotiated_cipher_suite().unwrap().suite(),
            suite.suite(),
            "{openssl_cipher}"
        );
    }
}

#[test]
fn test_tls12_rsa_256_384() {
    let expected_suite = test_with_config(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, SECP256R1);
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    );
}

#[test]
fn test_tls12_rsa_128_256() {
    let expected_suite = test_with_config(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, SECP256R1);
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    );
}

#[cfg(feature = "x25519")]
#[test]
fn test_tls13_256_384_with_25519() {
    let expected_suite = test_with_config(TLS13_AES_256_GCM_SHA384, X25519);
    assert_eq!(expected_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
}

#[test]
fn test_tls13_256_384_with_nist384() {
    let expected_suite = test_with_config(TLS13_AES_256_GCM_SHA384, SECP384R1);
    assert_eq!(expected_suite, CipherSuite::TLS13_AES_256_GCM_SHA384);
}

// Test TLS connection to internet
#[cfg(feature = "chacha")]
#[test]
#[ignore = "requires public Internet access"]
fn test_chacha_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        SECP384R1,
        "www.rust-lang.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    );
}

#[test]
#[ignore = "requires public Internet access"]
fn test_tls12_rsa_128_256_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        SECP256R1,
        "www.rust-lang.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    );
}

#[test]
#[ignore = "requires public Internet access"]
fn test_tls12_rsa_256_384_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        SECP384R1,
        "rust-lang.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    );
}

#[test]
#[ignore = "requires public Internet access"]
fn test_tls12_ecdsa_128_256_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        SECP256R1,
        "www.ssl.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    );
}

#[test]
#[ignore = "requires public Internet access"]
fn test_tls12_ecdsa_256_384_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        SECP256R1,
        "www.ssl.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    );
}

#[test]
#[cfg(feature = "chacha")]
#[ignore = "requires public Internet access"]
fn test_tls12_ecdsa_poly_1305_to_internet() {
    let expected_suite = test_with_custom_config_to_internet(
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        SECP256R1,
        "www.ssl.org".to_string(),
    );
    assert_eq!(
        expected_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    );
}

#[test]
fn test_default_client() {
    assert_eq!(
        test_local_provider(default_symcrypt_provider()),
        CipherSuite::TLS13_AES_256_GCM_SHA384
    );
}
