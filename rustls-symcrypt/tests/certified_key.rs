use der::Encode;
use pkcs8::der::{asn1::AnyRef, Decode as _, Encode as _};
use pkcs8::{AlgorithmIdentifierRef, ObjectIdentifier, PrivateKeyInfo};
use rustls::pki_types::{
    pem::PemObject, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use rustls_symcrypt::default_symcrypt_provider;
use sec1::{EcParameters, EcPrivateKey};

fn sec1_key(size: usize, curve: Option<&str>) -> Vec<u8> {
    let mut scalar = vec![0; size];
    scalar[size - 1] = 1;
    let key = EcPrivateKey {
        private_key: &scalar,
        parameters: curve.map(|oid| EcParameters::NamedCurve(oid.parse().unwrap())),
        public_key: None,
    };
    let mut buffer = [0; 128];
    key.encode_to_slice(&mut buffer).unwrap().to_vec()
}

fn pkcs8_key(oid: &str, parameters: Option<AnyRef<'_>>, key: &[u8]) -> PrivateKeyDer<'static> {
    let alg = AlgorithmIdentifierRef {
        oid: oid.parse().unwrap(),
        parameters,
    };
    PrivatePkcs8KeyDer::from(PrivateKeyInfo::new(alg, key).to_der().unwrap()).into()
}

#[test]
fn ec_import_honors_both_curve_declarations() {
    const EC: &str = "1.2.840.10045.2.1";
    const P256: &str = "1.2.840.10045.3.1.7";
    const P384: &str = "1.3.132.0.34";
    const K256: &str = "1.3.132.0.10";
    let provider = default_symcrypt_provider().key_provider;
    let outer: ObjectIdentifier = P256.parse().unwrap();
    let other: ObjectIdentifier = P384.parse().unwrap();
    let named = sec1_key(32, Some(P256));
    let supported = Some((&outer).into());
    for key in [
        PrivateSec1KeyDer::from(sec1_key(32, Some(K256))).into(),
        pkcs8_key(EC, Some((&other).into()), &named),
        pkcs8_key(EC, supported, &sec1_key(32, Some(K256))),
        pkcs8_key(EC, None, &named),
        pkcs8_key("1.3.132.1.12", supported, &named), // id-ecDH is not a signing algorithm.
    ] {
        assert!(provider.load_private_key(key).is_err());
    }
    provider
        .load_private_key(pkcs8_key(EC, supported, &named))
        .unwrap();
    for (size, oid) in [(32, P256), (48, P384), (66, "1.3.132.0.35")] {
        let scalar = sec1_key(size, None);
        let curve: ObjectIdentifier = oid.parse().unwrap();
        provider
            .load_private_key(pkcs8_key(EC, Some((&curve).into()), &scalar))
            .unwrap();
        provider
            .load_private_key(PrivateSec1KeyDer::from(scalar).into())
            .unwrap();
    }
}

#[test]
fn rsa_import_preserves_unrestricted_encodings_but_rejects_restrictions() {
    const RSA: &str = "1.2.840.113549.1.1.1";
    let provider = default_symcrypt_provider().key_provider;
    let fixture =
        PrivatePkcs8KeyDer::from_pem_slice(include_bytes!("certs/localhost.key")).unwrap();
    let key = PrivateKeyInfo::from_der(fixture.secret_pkcs8_der())
        .unwrap()
        .private_key;
    provider
        .load_private_key(PrivatePkcs1KeyDer::from(key.to_vec()).into())
        .unwrap();
    provider
        .load_private_key(pkcs8_key(RSA, None, key))
        .unwrap();
    let curve: ObjectIdentifier = "1.2.840.10045.3.1.7".parse().unwrap();
    for key in [
        pkcs8_key("1.2.840.113549.1.1.10", None, key), // RSASSA-PSS, not unrestricted RSA.
        pkcs8_key(RSA, Some((&curve).into()), key),
    ] {
        assert!(provider.load_private_key(key).is_err());
    }
}
