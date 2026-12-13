//! EcDh functions. For further documentation please refer to rust_symcrypt::ecdh
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup};

use symcrypt::ecc::{CurveType, EcKey, EcKeyUsage};
use symcrypt::errors::SymCryptError;

use crate::INVALID_KEY_SHARE;

const X25519_PUBLIC_KEY_LEN: usize = 32;

/// KxGroup is a struct that easily ties `rustls::NamedGroup` to the `symcrypt_sys::ecurve::CurveType`.
///
/// This outlines the supported key exchange groups that are exposed by Rustls and implemented by SymCrypt.
#[derive(Debug)]
pub struct KxGroup {
    name: NamedGroup,
    curve_type: CurveType,
}

/// KeyExchange is a struct that defines the state for EcDh operations
///
/// the `state` field is tied to the [`EcDh`] struct from symcrypt_sys.
///
/// the `name` and `curve_type` provide access to the `rustls::NamedGroup`
/// and `symcrypt_sys::ecurve::CurveType` respectively
///
/// `pub_key` is a `Vec<u8>` that represents the public key that is tied to the [`EcDh`] state.
/// The `private_key` is not exposed.
pub struct KeyExchange {
    state: EcKey,
    name: NamedGroup,
    curve_type: CurveType,
    pub_key: Vec<u8>,
}

// Since the type trait size cannot be determined at compile time, we must use trait objects, hence the `&dyn SupportedKxGroup`
// annotation. Similarly, `KxGroup` must then also be taken as a reference.
pub const X25519: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::X25519,
    curve_type: CurveType::Curve25519,
};

pub const SECP256R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp256r1,
    curve_type: CurveType::NistP256,
};

pub const SECP384R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp384r1,
    curve_type: CurveType::NistP384,
};

/// Classical ECDH on the NIST P-521 curve; available for explicit selection.
pub const SECP521R1: &dyn SupportedKxGroup = &KxGroup {
    name: NamedGroup::secp521r1,
    curve_type: CurveType::NistP521,
};

/// Impl for the trait SupportedKxGroup
///
/// `start()` creates a new `symcrypt::ecc::EcKey` struct and subsequently, a new [`KeyExchange`] struct.
///
/// `name()` returns the `NamedGroup` of the current [`KeyExchange`] group.
impl SupportedKxGroup for KxGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let ec_key = EcKey::generate_key_pair(self.curve_type, EcKeyUsage::EcDh)
            .map_err(|e| Error::General(format!("SymCrypt key generation failed: {:?}", e)))?;
        let mut pub_key = ec_key
            .export_public_key()
            .map_err(|e| Error::General(format!("SymCrypt public key export failed: {:?}", e)))?;

        // Based on RFC 8446 https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2.
        // struct {
        //     uint8 legacy_form = 4;
        //     opaque X[coordinate_length];
        //     opaque Y[coordinate_length];
        // } UncompressedPointRepresentation;

        // Have to pre-append 0x04 to the first element of the vec since SymCrypt expects the caller to do so,
        // and Rustls expects the crypto library to append the 0x04.
        // X25519 does not have the legacy form requirement.
        match ec_key.get_curve_type() {
            CurveType::NistP256 | CurveType::NistP384 | CurveType::NistP521 => {
                pub_key.insert(0, 0x04); // Prepend legacy byte to public key
            }

            CurveType::Curve25519 => {
                // Curve25519 curve does not require public key prepending
            }
        }

        Ok(Box::new(KeyExchange {
            state: ec_key,
            name: self.name,
            curve_type: self.curve_type,
            pub_key,
        }))
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

/// Impl for the trait for `ActiveKeyExchange` in order to do stateful operations on the [`EcDh`] state.
///
/// `complete()` takes in a `peer_pub_key` and creates a secondary [`EcDh`] struct in order to generate the secret agreement.
///
/// Malformed peer shares return `PeerMisbehaved::InvalidKeyShare`; local failures remain errors from SymCrypt.
///
/// `pub_key()` will return a ref to the `Vec<u8>` that holds the public key.
///
/// `group()` will return the [`NamedGroup`] of the [`KeyExchange`]
impl ActiveKeyExchange for KeyExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let normalized_x25519_key;
        let new_peer_pub_key = match self.curve_type {
            CurveType::NistP256 | CurveType::NistP384 | CurveType::NistP521 => {
                // If curve type is NistP256 or NistP384 or NistP521 remove the first byte
                // Based on RFC 8446 https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2.
                // struct {
                //     uint8 legacy_form = 4;
                //     opaque X[coordinate_length];
                //     opaque Y[coordinate_length];
                // } UncompressedPointRepresentation;

                // Have to remove the legacy_form 0x04. Rustls does not do this for us, and SymCrypt
                // only expects the X and Y coordinates.

                if peer_pub_key.len() == self.pub_key.len() && peer_pub_key.starts_with(&[0x04]) {
                    &peer_pub_key[1..] // Return a slice starting from the second byte
                } else {
                    return Err(INVALID_KEY_SHARE);
                }
            }

            CurveType::Curve25519 => {
                normalized_x25519_key = normalize_x25519_peer_key(
                    peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?,
                );
                &normalized_x25519_key[..]
            }
        };

        let peer_ecdh = EcKey::set_public_key(self.curve_type, new_peer_pub_key, EcKeyUsage::EcDh)
            .map_err(|error| match error {
                SymCryptError::InvalidArgument => INVALID_KEY_SHARE,
                error => Error::General(format!("SymCrypt public key import failed: {error}")),
            })?;
        self.state
            .ecdh_secret_agreement(peer_ecdh)
            .map(SharedSecret::from)
            .map_err(|error| match error {
                // SymCrypt rejects an identity result rather than returning a shared secret.
                SymCryptError::InvalidBlob => INVALID_KEY_SHARE,
                error => Error::General(format!("SymCrypt ECDH failed: {error}")),
            })
    }

    fn pub_key(&self) -> &[u8] {
        self.pub_key.as_ref()
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

fn normalize_x25519_peer_key(
    peer_key: &[u8; X25519_PUBLIC_KEY_LEN],
) -> [u8; X25519_PUBLIC_KEY_LEN] {
    let mut key = *peer_key;
    // RFC 7748 section 5 requires masking bit 255 and accepting the 19 noncanonical field
    // encodings by reducing them modulo 2^255 - 19 before passing them to SymCrypt.
    key[31] &= 0x7f;
    if key[31] == 0x7f && key[1..31].iter().all(|byte| *byte == 0xff) && key[0] >= 0xed {
        key[0] -= 0xed;
        key[1..].fill(0);
    }

    key
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn p521_rejects_non_uncompressed_point() {
        let mut share = SECP521R1.start().unwrap().pub_key().to_vec();
        assert_eq!(share.len(), 133);
        share[0] = 0x02;
        assert_eq!(
            SECP521R1.start_and_complete(&share).err().unwrap(),
            INVALID_KEY_SHARE
        );
    }

    #[test]
    fn test_x25519_masks_high_bit() {
        let client = X25519.start().unwrap();
        let client_pub_key = client.pub_key().to_vec();
        let server = X25519.start().unwrap();
        let mut server_pub_key = server.pub_key().to_vec();
        server_pub_key[31] |= 0x80;

        let client_secret = client.complete(&server_pub_key).unwrap();
        let server_secret = server.complete(&client_pub_key).unwrap();

        assert_eq!(client_secret.secret_bytes(), server_secret.secret_bytes());
    }

    #[test]
    fn test_x25519_reduces_noncanonical_coordinates() {
        for (low_byte, expected) in [(0xed, 0), (0xf6, 9), (0xff, 18)] {
            let mut noncanonical = [0xff; X25519_PUBLIC_KEY_LEN];
            noncanonical[0] = low_byte;
            noncanonical[31] = 0x7f;

            let normalized = normalize_x25519_peer_key(&noncanonical);
            assert_eq!(normalized[0], expected);
            assert!(normalized[1..].iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn test_x25519_noncanonical_peer_shares() {
        let mut share = [0xff; X25519_PUBLIC_KEY_LEN];
        share[31] = 0x7f;
        share[0] = 0xf6; // p + 9 encodes the base point, so agreement yields our own public key.
        let exchange = X25519.start_and_complete(&share).unwrap();
        assert_eq!(exchange.secret.secret_bytes(), exchange.pub_key.as_slice());

        share[0] = 0xee; // p + 1 encodes the low-order point with u = 1.
        assert_eq!(
            X25519.start_and_complete(&share).err().unwrap(),
            INVALID_KEY_SHARE
        );
    }

    #[test]
    fn test_x25519_rejects_wrong_length() {
        for len in [X25519_PUBLIC_KEY_LEN - 1, X25519_PUBLIC_KEY_LEN + 1] {
            assert_eq!(
                X25519.start_and_complete(&vec![9; len]).err().unwrap(),
                INVALID_KEY_SHARE
            );
        }
    }
}
