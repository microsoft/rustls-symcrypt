//! Hybrid post-quantum key exchange groups.
//!
//! A hybrid group runs a classical exchange and a post-quantum KEM in parallel and concatenates
//! both key shares and both secrets. TLS then derives from the concatenation, so the connection is
//! secure if *either* half is.
//!
//! Each group has a fixed component order for both its shares and its secret.
use crate::ecdh::{SECP256R1, SECP384R1, X25519};
use crate::mlkem::{MLKEM1024, MLKEM768};
use crate::INVALID_KEY_SHARE;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, ProtocolVersion};

/// Length of an X25519 public key.
const X25519_LEN: usize = 32;
/// Length of an uncompressed secp256r1 point, including the `0x04` legacy byte.
const SECP256R1_LEN: usize = 65;
/// Length of an ML-KEM-768 ciphertext, which is the server's post-quantum share.
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// Length of an ML-KEM-768 encapsulation key, which is the client's post-quantum share.
const MLKEM768_ENCAP_LEN: usize = 1184;

// Use the assigned TLS group ID until rustls exposes a named variant.
const SECP384R1MLKEM1024_GROUP: NamedGroup = NamedGroup::Unknown(0x11ed);

/// Hybrid key exchange using X25519 and ML-KEM-768.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: X25519,
    post_quantum: MLKEM768,
    name: NamedGroup::X25519MLKEM768,
    layout: Layout {
        classical_share_len: X25519_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: true,
    },
};

/// Hybrid key exchange using P-256 and ML-KEM-768.
pub static SECP256R1MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: SECP256R1,
    post_quantum: MLKEM768,
    name: NamedGroup::secp256r1MLKEM768,
    layout: Layout {
        classical_share_len: SECP256R1_LEN,
        post_quantum_client_share_len: MLKEM768_ENCAP_LEN,
        post_quantum_server_share_len: MLKEM768_CIPHERTEXT_LEN,
        post_quantum_first: false,
    },
};

/// Hybrid key exchange using P-384 and ML-KEM-1024.
pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &Hybrid {
    classical: SECP384R1,
    post_quantum: MLKEM1024,
    name: SECP384R1MLKEM1024_GROUP,
    layout: Layout {
        classical_share_len: 97,
        post_quantum_client_share_len: 1568,
        post_quantum_server_share_len: 1568,
        post_quantum_first: false,
    },
};

/// A generalization of hybrid key exchange, pairing a classical group with a post-quantum KEM.
#[derive(Debug)]
struct Hybrid {
    classical: &'static dyn SupportedKxGroup,
    post_quantum: &'static dyn SupportedKxGroup,
    name: NamedGroup,
    layout: Layout,
}

impl SupportedKxGroup for Hybrid {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = self.classical.start()?;
        let post_quantum = self.post_quantum.start()?;

        let combined_pub_key = self
            .layout
            .concat(post_quantum.pub_key(), classical.pub_key());

        Ok(Box::new(ActiveHybrid {
            classical,
            post_quantum,
            name: self.name(),
            layout: self.layout,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_client_share(client_share)
            .ok_or(INVALID_KEY_SHARE)?;

        let classical = self.classical.start_and_complete(classical_share)?;
        let post_quantum = self.post_quantum.start_and_complete(post_quantum_share)?;

        let combined_pub_key = self
            .layout
            .concat(&post_quantum.pub_key, &classical.pub_key);
        let secret = self.layout.concat(
            post_quantum.secret.secret_bytes(),
            classical.secret.secret_bytes(),
        );

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: combined_pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        match self.name {
            // Return the same variant the wire decoder uses if a later rustls names the group.
            NamedGroup::Unknown(id) => NamedGroup::from(id),
            name => name,
        }
    }

    fn fips(&self) -> bool {
        // Follow rustls's interpretation of SP 800-56C Rev. 2: in Z || T, Z must be an
        // approved shared secret. T is an additional contribution, so only the first group is checked.
        match self.layout.post_quantum_first {
            true => self.post_quantum.fips(),
            false => self.classical.fips(),
        }
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The state of an in-progress hybrid exchange, holding both halves.
struct ActiveHybrid {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    name: NamedGroup,
    layout: Layout,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveHybrid {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (post_quantum_share, classical_share) = self
            .layout
            .split_received_server_share(peer_pub_key)
            .ok_or(INVALID_KEY_SHARE)?;

        let classical = self.classical.complete(classical_share)?;
        let post_quantum = self.post_quantum.complete(post_quantum_share)?;

        let secret = self
            .layout
            .concat(post_quantum.secret_bytes(), classical.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    /// Lets the classical half be offered and selected on its own.
    ///
    /// If the server selects this component, it can use the existing share without a HelloRetryRequest.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    /// Called when the server selected the classical component alone, so only that half completes.
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

/// How a hybrid group lays its two components out on the wire and in the derived secret.
#[derive(Clone, Copy, Debug)]
struct Layout {
    /// Length of the classical key share.
    classical_share_len: usize,

    /// Length of the post-quantum key share sent by the client, an encapsulation key.
    post_quantum_client_share_len: usize,

    /// Length of the post-quantum key share sent by the server, a ciphertext.
    post_quantum_server_share_len: usize,

    /// Whether the post-quantum element comes first in shares and secrets.
    ///
    /// True for the X25519 hybrid, false for the NIST-curve hybrids.
    post_quantum_first: bool,
}

impl Layout {
    fn split_received_client_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_client_share_len)
    }

    fn split_received_server_share<'a>(&self, share: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
        self.split(share, self.post_quantum_server_share_len)
    }

    /// Returns the post-quantum and classical components of a key share, in that order,
    /// or `None` if the share is not exactly the expected length.
    fn split<'a>(
        &self,
        share: &'a [u8],
        post_quantum_share_len: usize,
    ) -> Option<(&'a [u8], &'a [u8])> {
        if share.len() != self.classical_share_len + post_quantum_share_len {
            return None;
        }

        Some(match self.post_quantum_first {
            true => share.split_at(post_quantum_share_len),
            false => {
                let (classical, post_quantum) = share.split_at(self.classical_share_len);
                (post_quantum, classical)
            }
        })
    }

    fn concat(&self, post_quantum: &[u8], classical: &[u8]) -> Vec<u8> {
        match self.post_quantum_first {
            true => [post_quantum, classical].concat(),
            false => [classical, post_quantum].concat(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use symcrypt::mlkem::SHARED_SECRET_LEN;

    /// Drives a full client/server hybrid exchange through the same calls rustls makes.
    fn round_trip(
        group: &'static dyn SupportedKxGroup,
        expected_classical: NamedGroup,
        ecdh_len: usize,
    ) {
        let client = group.start().unwrap();
        assert_eq!(client.group(), group.name());

        // The client offers the classical half separately so a classical-only server can pick it
        // without a HelloRetryRequest.
        let (classical_group, classical_share) = client.hybrid_component().unwrap();
        assert_eq!(classical_group, expected_classical);
        assert!(
            client.pub_key().ends_with(classical_share)
                || client.pub_key().starts_with(classical_share)
        );

        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, group.name());

        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(
            client_secret.secret_bytes(),
            server.secret.secret_bytes(),
            "client and server must agree on the hybrid secret"
        );
        assert_eq!(
            client_secret.secret_bytes().len(),
            SHARED_SECRET_LEN + ecdh_len,
            "the hybrid secret is the ML-KEM secret concatenated with the classical one"
        );
    }

    #[test]
    fn test_x25519_mlkem768_round_trip() {
        round_trip(X25519MLKEM768, NamedGroup::X25519, 32);
    }

    #[test]
    fn test_secp256r1_mlkem768_round_trip() {
        round_trip(SECP256R1MLKEM768, NamedGroup::secp256r1, 32);
    }

    #[test]
    fn test_secp384r1_mlkem1024_round_trip() {
        round_trip(SECP384R1MLKEM1024, NamedGroup::secp384r1, 48);
    }

    #[test]
    fn test_share_layouts_differ_between_groups() {
        let x25519 = X25519MLKEM768.start().unwrap();
        let (_, classical) = x25519.hybrid_component().unwrap();
        assert_eq!(x25519.pub_key().len(), MLKEM768_ENCAP_LEN + X25519_LEN);
        assert_eq!(
            &x25519.pub_key()[MLKEM768_ENCAP_LEN..],
            classical,
            "X25519MLKEM768 puts the post-quantum share first"
        );

        for (group, point_len, kem_key_len) in [
            (SECP256R1MLKEM768, SECP256R1_LEN, MLKEM768_ENCAP_LEN),
            (SECP384R1MLKEM1024, 97, 1568),
        ] {
            let client = group.start().unwrap();
            let (_, classical) = client.hybrid_component().unwrap();
            assert_eq!(client.pub_key().len(), point_len + kem_key_len);
            assert_eq!(&client.pub_key()[..point_len], classical);
            assert_eq!(client.pub_key()[0], 0x04);
        }
    }

    /// The server may select only the classical component, in which case the client must complete
    /// through `complete_hybrid_component` rather than `complete`.
    #[test]
    fn test_server_chooses_classical_component() {
        for (group, classical) in [
            (X25519MLKEM768, X25519),
            (SECP256R1MLKEM768, SECP256R1),
            (SECP384R1MLKEM1024, SECP384R1),
        ] {
            let client = group.start().unwrap();
            let (offered_group, offered_share) = client.hybrid_component().unwrap();
            assert_eq!(offered_group, classical.name());

            // A classical-only server sees just the hybrid_component share.
            let server = classical.start_and_complete(offered_share).unwrap();

            let client_secret = client.complete_hybrid_component(&server.pub_key).unwrap();
            assert_eq!(
                client_secret.secret_bytes(),
                server.secret.secret_bytes(),
                "the classical-only fallback must still agree"
            );
        }
    }

    #[test]
    fn test_malformed_client_share_is_peer_misbehavior() {
        for group in [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
            let valid_len = group.start().unwrap().pub_key().len();

            for bad in [
                vec![0u8; 0],
                vec![0u8; valid_len - 1],
                vec![0u8; valid_len + 1],
            ] {
                assert_eq!(
                    group.start_and_complete(&bad).err().unwrap(),
                    INVALID_KEY_SHARE
                );
            }
        }
    }

    #[test]
    fn test_invalid_p256_component_is_peer_misbehavior() {
        for prefix in [0x02, 0x04] {
            let client = SECP256R1MLKEM768.start().unwrap();
            let mut offer = client.pub_key().to_vec();
            let mut reply = SECP256R1MLKEM768
                .start_and_complete(&offer)
                .unwrap()
                .pub_key;
            // Exercise both the TLS point-prefix check and native rejection of the point (0, 0).
            for share in [&mut offer, &mut reply] {
                share[..SECP256R1_LEN].fill(0);
                share[0] = prefix;
            }
            assert_eq!(
                SECP256R1MLKEM768.start_and_complete(&offer).err().unwrap(),
                INVALID_KEY_SHARE
            );
            assert_eq!(client.complete(&reply).err().unwrap(), INVALID_KEY_SHARE);
        }
    }

    #[test]
    fn test_all_zero_x25519_component_is_peer_misbehavior() {
        let client = X25519MLKEM768.start().unwrap();
        let mut offer = client.pub_key().to_vec();
        let mut reply = X25519MLKEM768.start_and_complete(&offer).unwrap().pub_key;

        offer[MLKEM768_ENCAP_LEN..].fill(0);
        reply[MLKEM768_CIPHERTEXT_LEN..].fill(0);
        assert_eq!(
            X25519MLKEM768.start_and_complete(&offer).err().unwrap(),
            INVALID_KEY_SHARE
        );
        assert_eq!(client.complete(&reply).err().unwrap(), INVALID_KEY_SHARE);
    }

    #[test]
    fn test_malformed_server_share_is_peer_misbehavior() {
        for group in [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
            let client = group.start().unwrap();
            let valid_len = group
                .start_and_complete(client.pub_key())
                .unwrap()
                .pub_key
                .len();

            for bad in [
                vec![0u8; 0],
                vec![0u8; valid_len - 1],
                vec![0u8; valid_len + 1],
            ] {
                let client = group.start().unwrap();
                assert_eq!(client.complete(&bad).err().unwrap(), INVALID_KEY_SHARE);
            }
        }
    }

    #[test]
    fn test_hybrid_groups_are_tls13_only() {
        for group in [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));
            assert!(group.ffdhe_group().is_none());
        }
    }

    #[test]
    fn test_named_group_code_points() {
        // Guards against a group being wired to the wrong code point, which would look like a
        // peer that never offers PQ.
        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);
        assert_eq!(u16::from(SECP256R1MLKEM768.name()), 0x11eb);
        assert_eq!(SECP384R1MLKEM1024.name(), NamedGroup::from(0x11ed));
    }
}
