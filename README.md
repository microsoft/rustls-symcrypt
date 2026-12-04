# SymCrypt Provider for Rustls

This crate provides integration for using [rust-symcrypt](https://github.com/microsoft/rust-symcrypt) cryptographic functionalities with  [rustls](https://github.com/rustls/rustls), by implementing the required traits specified by `rustls`.


### Supported Configurations

| Operating Environment | Architecture      | Dynamic Linking |
| --------------------- | ----------------- | ----------- |
| Windows user mode     | AMD64, ARM64      | ✅          | 
| Ubuntu (Tested via WSL)       | AMD64, ARM64      | ✅          | 
| Azure Linux 3         | AMD64, ARM64      | ✅          |
| Azure Linux 2         | AMD64, ARM64      | ❌          |

## Dependencies

This provider requires native SymCrypt **103.8.0 or newer** (`symcrypt.dll` on Windows).
Refer to the [rust-symcrypt Quick Start Guide](https://github.com/microsoft/rust-symcrypt/tree/main/rust-symcrypt#quick-start-guide) to download the required binaries.

## Usage

```toml
[dependencies]
rustls = { version = "0.23.48", features = ["tls12", "std", "custom-provider"], default-features = false }
rustls-symcrypt = "0.3.0"
# To enable the chacha feature:
# rustls-symcrypt = {version = "0.3.0", features = ["chacha"]}
```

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
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 // Enabled with the `chacha` feature
```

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

```rust,ignore
use rustls_symcrypt::{custom_symcrypt_provider, SECP384R1MLKEM1024, X25519MLKEM768};

let provider = custom_symcrypt_provider(
    None,
    Some(vec![SECP384R1MLKEM1024, X25519MLKEM768]),
);
```

## Example Code

The `examples` directory showcases how to use the `rustls-symcrypt` provider with `rustls` for both a client configuration and a server configuration by taking advantage of `rustls::ClientConfig::builder_with_provider()`.
