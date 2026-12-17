//! ML-DSA-65 sign and verify speed for an ID token and a name record.
//! Run: cargo run --release --bin measure

use std::time::Instant;

use serde_json::json;
use spike_r6_pq_signatures::{id_token, name_record, name_record::NameRecord, Signer};

fn main() {
    let n = 500u32;
    let t = Instant::now();
    for i in 0..n {
        std::hint::black_box(Signer::from_seed(&[i as u8; 32]));
    }
    let keygen = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);

    let s = Signer::from_seed(&[1u8; 32]);
    let k = s.public_key();
    let claims = json!({"iss": "https://nido.fyi", "sub": "pairwise-7f3a", "aud": "demo-notes",
        "nonce": "n-123", "iat": 1797480000u64, "exp": 1797480600u64});
    let t = Instant::now();
    let mut token = String::new();
    for _ in 0..n {
        token = id_token::sign(&s, &claims);
    }
    let sign = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);
    let t = Instant::now();
    for _ in 0..n {
        id_token::verify(&k, &token).unwrap();
    }
    let verify = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);

    let rec = NameRecord {
        name: "willem.nido.fyi".into(),
        sequence: 3,
        account: "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA".into(),
        identity_key: vec![9u8; 32],
        relays: vec!["iroh:relay-1".into()],
        expires: 1797566400,
    };
    let sig = name_record::sign(&s, &rec);
    let t = Instant::now();
    for _ in 0..n {
        name_record::verify(&k, &rec, &sig).unwrap();
    }
    let rverify = t.elapsed().as_secs_f64() * 1e6 / f64::from(n);

    println!(
        "ML-DSA-65: public key {} B, signature {} B",
        k.encoded_len(),
        sig.len()
    );
    println!("keygen from seed: {keygen:.0} us");
    println!(
        "ID token: {} chars; sign {sign:.0} us; verify {verify:.0} us",
        token.len()
    );
    println!(
        "name record: {} B canonical; verify {rverify:.0} us",
        rec.canonical().len()
    );
}
