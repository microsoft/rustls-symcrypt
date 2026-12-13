# SymCrypt Provider for Rustls

`rustls-symcrypt` is a [rustls](https://github.com/rustls/rustls) crypto provider backed by [SymCrypt's Rust bindings](https://github.com/microsoft/rust-symcrypt). The [examples](https://github.com/microsoft/rustls-symcrypt/tree/main/examples) show how to run a client and server with the provider.

### Supported Configurations

| Operating Environment | Architecture      | Dynamic Linking |
| --------------------- | ----------------- | ----------- |
| Windows user mode     | AMD64, ARM64      | ✅          | 
| Ubuntu (Tested via WSL)       | AMD64, ARM64      | ✅          | 
| Azure Linux 3         | AMD64, ARM64      | ✅          |
| Azure Linux 2         | AMD64, ARM64      | ❌          |


## Limitations

- QUIC Protocol: Not supported.
- The provider does not check whether an RSA or ECDSA private key matches its certificate at configuration time. The peer verifies the signature during the handshake.
- Integration Efforts: Ongoing integration with rustls-cng and rustls-platform-verifier.

## Dependencies

This provider uses the [`symcrypt` 0.6.0 Rust crate](https://crates.io/crates/symcrypt/0.6.0) and requires native SymCrypt **103.13.0 or a newer 103.x release** (`symcrypt.dll` on Windows). Upgrade the native library before upgrading the provider.
Refer to the [rust-symcrypt Quick Start Guide](https://github.com/microsoft/rust-symcrypt/tree/main/rust-symcrypt#quick-start-guide) to download the required binaries.


## Supported Ciphers

Supported cipher suites are listed below, ordered by preference. IE: The default configuration prioritizes `TLS13_AES_256_GCM_SHA384` over `TLS13_AES_128_GCM_SHA256`.

### TLS 1.3

```ignore
TLS13_AES_256_GCM_SHA384
TLS13_AES_128_GCM_SHA256
TLS13_CHACHA20_POLY1305_SHA256 // Enabled with the `chacha` feature
```

**Note:** `TLS13_CHACHA20_POLY1305_SHA256` is disabled by default. Enable the `chacha` feature in your `Cargo.toml` to use this cipher suite.

### TLS 1.2

```ignore
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 // Enabled with the `chacha` feature
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 // Enabled with the `chacha` feature
```

**Note:** `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` and `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` are disabled by default. Enable the `chacha` feature in your `Cargo.toml` to use this cipher suite.


## Supported Key Exchanges

The default provider prefers hybrid key exchange for TLS 1.3 but also allows non-hybrid groups.
Clients offer these groups in preference order; a rustls server selects the first group in the client's list that it supports:

```ignore
SECP384R1MLKEM1024
X25519MLKEM768
X25519
MLKEM1024
SECP384R1
SECP256R1
SECP521R1
```

Disabling default features removes only standalone `X25519` from this list. Both hybrids remain enabled and keep their order.
`SECP256R1MLKEM768`, `MLKEM512`, and `MLKEM768` are also available.
Use `custom_symcrypt_provider()` to change the order or restrict the allowed groups. For example, to use hybrids only:

```rust
use rustls_symcrypt::{custom_symcrypt_provider, SECP384R1MLKEM1024, X25519MLKEM768};

let provider = custom_symcrypt_provider(
    None,
    Some(vec![SECP384R1MLKEM1024, X25519MLKEM768]),
);
```

## Usage

```toml
[dependencies]
rustls = { version = "0.23.48", features = ["tls12", "std", "custom-provider"], default-features = false }
rustls-symcrypt = "0.3.0"
# To enable the chacha feature:
# rustls-symcrypt = {version = "0.3.0", features = ["chacha"]}
```

### Default Configuration

Use `default_symcrypt_provider()` for a `ClientConfig` that utilizes the default cipher suites and key exchange groups listed above:

```rust
use rustls::{ClientConfig, RootCertStore};
use rustls_symcrypt::default_symcrypt_provider;
use std::sync::Arc;
use webpki_roots;

let mut root_store = RootCertStore {
    roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
};
let mut config =
    ClientConfig::builder_with_provider(Arc::new(default_symcrypt_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

// Rest of the connection setup

```

### Custom Configuration

Use `custom_symcrypt_provider()` to set the cipher suites and key exchange groups for `ClientConfig` in preference order.

```rust
use rustls::{ClientConfig, RootCertStore};
use rustls_symcrypt::{custom_symcrypt_provider, TLS13_AES_128_GCM_SHA256, SECP256R1};
use std::sync::Arc;
use webpki_roots;

let mut root_store = RootCertStore {
    roots: webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
};

// Set custom config of cipher suites that have been imported from rustls_symcrypt.
let cipher_suites = vec![TLS13_AES_128_GCM_SHA256];
let kx_group = vec![SECP256R1];

let mut config =
    ClientConfig::builder_with_provider(Arc::new(custom_symcrypt_provider(
        Some(cipher_suites), Some(kx_group))))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();

// Rest of the connection setup

```
