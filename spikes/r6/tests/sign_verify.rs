use serde_json::json;
use spike_r6_pq_signatures::{
    id_token,
    name_record::{self, NameRecord},
    AkpJwk, Error, PublicKey, Signer, RECORD_CONTEXT,
};

fn signer() -> Signer {
    Signer::from_seed(&[42u8; 32])
}

fn claims() -> serde_json::Value {
    json!({
        "iss": "https://nido.fyi",
        "sub": "pairwise-7f3a",
        "aud": "demo-notes",
        "nonce": "n-123",
        "iat": 1797480000u64,
        "exp": 1797480600u64
    })
}

fn record() -> NameRecord {
    NameRecord {
        name: "willem.nido.fyi".into(),
        sequence: 3,
        account: "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA".into(),
        identity_key: vec![9u8; 32],
        relays: vec!["iroh:relay-1".into(), "https://relay.example".into()],
        expires: 1797566400,
    }
}

#[test]
fn id_token_signs_and_verifies_through_the_jwk() {
    let s = signer();
    let token = id_token::sign(&s, &claims());
    // A relying party fetches the JWKS and builds the key from it.
    let jwk: AkpJwk =
        serde_json::from_str(&serde_json::to_string(&s.public_key().to_jwk()).unwrap()).unwrap();
    let key = PublicKey::from_jwk(&jwk).unwrap();
    assert_eq!(id_token::verify(&key, &token).unwrap(), claims());
}

#[test]
fn tampered_token_fails() {
    let s = signer();
    let token = id_token::sign(&s, &claims());
    let mut parts: Vec<String> = token.split('.').map(String::from).collect();
    let forged = id_token::sign(&s, &json!({"sub": "someone-else"}));
    parts[1] = forged.split('.').nth(1).unwrap().into();
    assert_eq!(
        id_token::verify(&s.public_key(), &parts.join(".")),
        Err(Error::BadSignature)
    );
}

#[test]
fn token_from_another_key_fails() {
    let token = id_token::sign(&Signer::from_seed(&[1u8; 32]), &claims());
    // Different kid: refused before the signature is checked.
    assert_eq!(
        id_token::verify(&signer().public_key(), &token),
        Err(Error::WrongAlg)
    );
}

#[test]
fn name_record_signs_and_verifies() {
    let s = signer();
    let sig = name_record::sign(&s, &record());
    assert!(name_record::verify(&s.public_key(), &record(), &sig).is_ok());

    let mut changed = record();
    changed.relays.push("https://evil.example".into());
    assert_eq!(
        name_record::verify(&s.public_key(), &changed, &sig),
        Err(Error::BadSignature)
    );
}

#[test]
fn record_and_token_signatures_do_not_cross() {
    // The same key signs both kinds; the FIPS 204 context string keeps them
    // apart. A signature over a record's bytes made in the JWS context
    // (empty) does not verify as a record signature, and the reverse.
    let s = signer();
    let k = s.public_key();
    let bytes = record().canonical();
    let jws_ctx_sig = s.sign(&bytes, b"");
    assert_eq!(
        name_record::verify(&k, &record(), &jws_ctx_sig),
        Err(Error::BadSignature)
    );
    let rec_sig = name_record::sign(&s, &record());
    assert_eq!(k.verify(&bytes, b"", &rec_sig), Err(Error::BadSignature));
    assert!(k.verify(&bytes, RECORD_CONTEXT, &rec_sig).is_ok());
}

#[test]
fn sizes() {
    let s = signer();
    assert_eq!(s.public_key().encoded_len(), 1952);
    let sig = name_record::sign(&s, &record());
    assert_eq!(sig.len(), 3309);
    let token = id_token::sign(&s, &claims());
    // 3309-byte signature is 4412 base64url characters.
    assert_eq!(token.rsplit('.').next().unwrap().len(), 4412);
}

/// What the most-used Rust JWT crate does with these tokens and keys.
mod jsonwebtoken_interop {
    use super::*;
    use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, KeyAlgorithm};

    /// `Algorithm` is a closed enum, so the header fails to parse before any
    /// key or crypto provider is consulted. A custom `CryptoProvider` cannot
    /// help.
    #[test]
    fn header_with_ml_dsa_alg_is_rejected() {
        let token = id_token::sign(&signer(), &claims());
        let err = jsonwebtoken::decode_header(&token).unwrap_err();
        assert!(
            format!("{err:?}").contains("unknown variant `ML-DSA-65`"),
            "{err:?}"
        );
    }

    /// The AKP JWK is accepted into a JWKS, but only as an opaque key with
    /// an unknown algorithm: it can be carried, not used.
    #[test]
    fn akp_jwk_parses_only_as_an_opaque_other_key() {
        let jwk = serde_json::to_value(signer().public_key().to_jwk()).unwrap();
        let parsed: Jwk = serde_json::from_value(jwk).unwrap();
        assert!(matches!(parsed.algorithm, AlgorithmParameters::Other(_)));
        assert!(matches!(
            parsed.common.key_algorithm,
            Some(KeyAlgorithm::UNKNOWN_ALGORITHM)
        ));
    }
}
