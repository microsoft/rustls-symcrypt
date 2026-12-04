use rustls::crypto::KeyProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::{Signer, SigningKey};
use rustls::Error;
use rustls::{SignatureAlgorithm, SignatureScheme};
use symcrypt::{
    ecc::{CurveType, EcKey, EcKeyUsage},
    hash::{sha256, sha384, sha512, HashAlgorithm},
    rsa::{RsaKey, RsaKeyUsage},
};

use const_oid::db::rfc5912;
use der::Decode;
use pkcs1::der::{Decode as _, Encode};
use pkcs1::RsaPrivateKey;
use pkcs1::RsaPublicKey as ECSignatureData;
use pkcs1::UintRef;
use pkcs8::{ObjectIdentifier, PrivateKeyInfo};
use sec1::{EcParameters, EcPrivateKey};
use std::fmt::Debug;
use std::sync::Arc;
use symcrypt::hash::{SHA256_RESULT_SIZE, SHA384_RESULT_SIZE, SHA512_RESULT_SIZE};

fn any_supported_type(der: &PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, Error> {
    match der {
        PrivateKeyDer::Pkcs1(key) => {
            Ok(Arc::new(RsaSigningKey::from_pkcs1(key.secret_pkcs1_der())?))
        }
        PrivateKeyDer::Sec1(key) => Ok(Arc::new(EcdsaSigningKey::from_sec1(
            key.secret_sec1_der(),
            None,
        )?)),
        PrivateKeyDer::Pkcs8(key) => {
            let info = PrivateKeyInfo::from_der(key.secret_pkcs8_der())
                .map_err(|e| Error::General(format!("Invalid PKCS#8 private key: {e}")))?;
            let alg = info.algorithm;
            if alg.oid == rfc5912::RSA_ENCRYPTION {
                if alg.parameters.is_some_and(|p| !p.is_null()) {
                    return Err(Error::General("Unexpected rsaEncryption parameters".into()));
                }
                Ok(Arc::new(RsaSigningKey::from_pkcs1(info.private_key)?))
            } else if alg.oid == rfc5912::ID_EC_PUBLIC_KEY {
                let curve = alg.parameters_oid().map_err(|_| {
                    Error::General("Expected a named curve for a PKCS#8 EC signing key".into())
                })?;
                Ok(Arc::new(EcdsaSigningKey::from_sec1(
                    info.private_key,
                    Some(curve),
                )?))
            } else {
                Err(Error::General(format!(
                    "Unsupported PKCS#8 signing algorithm: {}",
                    alg.oid
                )))
            }
        }
        _ => Err(Error::General("Unsupported signing key format".into())),
    }
}

#[derive(Debug)]
pub struct RsaSigningKey {
    key: Arc<RsaKey>,
}

static ALL_RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];

impl RsaSigningKey {
    fn from_pkcs1(der: &[u8]) -> Result<Self, Error> {
        let private_key = RsaPrivateKey::from_der(der)
            .map_err(|e| Error::General(format!("Invalid PKCS#1 RSA private key: {e}")))?;
        let key = RsaKey::set_key_pair(
            private_key.modulus.as_bytes(),
            private_key.public_exponent.as_bytes(),
            private_key.prime1.as_bytes(),
            private_key.prime2.as_bytes(),
            RsaKeyUsage::Sign,
        )
        .map_err(|e| Error::General(format!("Failed to import RSA private key: {e}")))?;

        Ok(Self { key: Arc::new(key) })
    }
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        ALL_RSA_SCHEMES
            .iter()
            .find(|scheme| offered.contains(scheme))
            .map(|&scheme| {
                Box::new(RsaSigner {
                    key: Arc::clone(&self.key),
                    scheme,
                }) as Box<dyn Signer>
            })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

#[derive(Debug)]
struct RsaSigner {
    key: Arc<RsaKey>,
    scheme: SignatureScheme,
}

impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        match self.scheme {
            SignatureScheme::RSA_PKCS1_SHA256 => {
                let hashed_message = sha256(message);
                match self.key.pkcs1_sign(&hashed_message, HashAlgorithm::Sha256) {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            SignatureScheme::RSA_PKCS1_SHA384 => {
                let hashed_message = sha384(message);
                match self.key.pkcs1_sign(&hashed_message, HashAlgorithm::Sha384) {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            SignatureScheme::RSA_PKCS1_SHA512 => {
                let hashed_message = sha512(message);
                match self.key.pkcs1_sign(&hashed_message, HashAlgorithm::Sha512) {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            SignatureScheme::RSA_PSS_SHA256 => {
                let hashed_message = sha256(message);
                match self
                    .key
                    .pss_sign(&hashed_message, HashAlgorithm::Sha256, SHA256_RESULT_SIZE)
                {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            SignatureScheme::RSA_PSS_SHA384 => {
                let hashed_message = sha384(message);
                match self
                    .key
                    .pss_sign(&hashed_message, HashAlgorithm::Sha384, SHA384_RESULT_SIZE)
                {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            SignatureScheme::RSA_PSS_SHA512 => {
                let hashed_message = sha512(message);
                match self
                    .key
                    .pss_sign(&hashed_message, HashAlgorithm::Sha512, SHA512_RESULT_SIZE)
                {
                    Ok(signature) => Ok(signature),
                    Err(e) => Err(Error::General(format!("failed to sign message: {}", e))),
                }
            }
            _ => Err(Error::General(
                "unsupported RSA-PKCS1 signature scheme".into(),
            )),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
pub struct EcdsaSigningKey {
    key: Arc<EcKey>,
    scheme: SignatureScheme,
}

impl EcdsaSigningKey {
    fn from_sec1(der: &[u8], pkcs8_curve: Option<ObjectIdentifier>) -> Result<Self, Error> {
        let private_key = EcPrivateKey::from_der(der)
            .map_err(|e| Error::General(format!("Invalid SEC1 EC private key: {e}")))?;
        // The supported curves have distinct scalar widths. Only standalone SEC1 keys
        // may omit the curve entirely; every supplied identifier must agree.
        let (oid, curve_type, scheme) = match private_key.private_key.len() {
            32 => (
                rfc5912::SECP_256_R_1,
                CurveType::NistP256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ),
            48 => (
                rfc5912::SECP_384_R_1,
                CurveType::NistP384,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ),
            66 => (
                rfc5912::SECP_521_R_1,
                CurveType::NistP521,
                SignatureScheme::ECDSA_NISTP521_SHA512,
            ),
            _ => return Err(Error::General("Unsupported EC private key length".into())),
        };
        if pkcs8_curve.is_some_and(|outer| outer != oid)
            || private_key
                .parameters
                .is_some_and(|EcParameters::NamedCurve(inner)| inner.as_bytes() != oid.as_bytes())
        {
            return Err(Error::General(
                "Unsupported or conflicting EC private key curve".into(),
            ));
        }
        let key = EcKey::set_key_pair(curve_type, private_key.private_key, None, EcKeyUsage::EcDsa)
            .map_err(|e| Error::General(format!("Failed to import EC private key: {e}")))?;

        Ok(Self {
            key: Arc::new(key),
            scheme,
        })
    }
}

impl SigningKey for EcdsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if offered.contains(&self.scheme) {
            Some(Box::new(EcdsaSigner {
                key: Arc::clone(&self.key),
                scheme: self.scheme,
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct EcdsaSigner {
    key: Arc<EcKey>,
    scheme: SignatureScheme,
}

impl Signer for EcdsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // Step 1: Hash the message based on the scheme
        let hash_value = match self.scheme {
            SignatureScheme::ECDSA_NISTP256_SHA256 => sha256(message).to_vec(),
            SignatureScheme::ECDSA_NISTP384_SHA384 => sha384(message).to_vec(),
            SignatureScheme::ECDSA_NISTP521_SHA512 => sha512(message).to_vec(),
            _ => return Err(Error::General("unsupported ECDSA signature scheme".into())),
        };

        // Step 2: Sign the hashed message
        let signature = self
            .key
            .ecdsa_sign(&hash_value)
            .map_err(|e| Error::General(format!("failed to sign message: {}", e)))?;

        // Step 3: Split the signature into r and s components
        let (r, s) = signature.split_at(signature.len() / 2);

        // Step 4: Create a ECSignature structure which is mapped to pkcs1::RsaPublicKey, which contains the signature r and s
        // ECSignatureData is encoded as sequence of two integers. RsaPublicKey is also encoded as sequence of two integers.
        // Will use RsaPublicKey to enode where modulus contains r and public_exponent contains s
        let modulus = match UintRef::new(r) {
            Ok(value) => value,
            Err(_) => {
                return Err(Error::General(
                    "Failed to create UintRef for modulus".into(),
                ))
            }
        };

        let public_exponent = match UintRef::new(s) {
            Ok(value) => value,
            Err(_) => {
                return Err(Error::General(
                    "Failed to create UintRef for public exponent".into(),
                ))
            }
        };

        let ec_sig_data = ECSignatureData {
            modulus,         // r
            public_exponent, // s
        };

        // Step 5: Encode the RsaPublicKey using the Encode trait
        let mut encoded_signature = Vec::new();
        ec_sig_data
            .encode_to_vec(&mut encoded_signature)
            .map_err(|e| Error::General(format!("failed to encode signature: {}", e)))?;

        Ok(encoded_signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
pub struct SymCryptProvider;

impl KeyProvider for SymCryptProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        any_supported_type(&key_der)
    }
}
