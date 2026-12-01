//! 第六轮评审补丁中的 SSH 解析与签名的对照测试（docs/reviews/2026-12-01-model-review-round6.md）。
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]
use keevo_ssh::{
    PrivateKey, PublicKey, agent,
    wire::{Reader, Writer},
};

#[test]
fn review6_sa1_seeded_parser_and_frame_bounds() {
    let mut seed = 0x123456789abcdef0_u64;
    for size in 0..4096 {
        let bytes: Vec<u8> = (0..size)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        let _ = agent::parse_request(&bytes);
        let _ = PublicKey::from_blob(&bytes);
        let text = String::from_utf8_lossy(&bytes);
        let _ = PrivateKey::parse(&text);
    }
    for len in [0, (agent::MAX_MESSAGE + 1) as u32, u32::MAX] {
        assert!(agent::read_message(&mut len.to_be_bytes().as_slice()).is_err());
    }
    let mut stream = Vec::new();
    agent::write_message(&mut stream, &[11, 0]).unwrap();
    agent::write_message(&mut stream, &[11]).unwrap();
    let mut input = stream.as_slice();
    assert!(agent::parse_request(&agent::read_message(&mut input).unwrap().unwrap()).is_err());
    assert!(matches!(
        agent::parse_request(&agent::read_message(&mut input).unwrap().unwrap()).unwrap(),
        agent::Request::Identities
    ));
}

#[test]
fn review6_sa6_signing_algorithm_key_and_mpint_controls() {
    let ec = PrivateKey::parse(include_str!("../src/testdata/ecdsa-p256")).unwrap();
    let rsa = PrivateKey::parse(include_str!("../src/testdata/rsa-3072")).unwrap();
    let data = b"review6 non-secret fixture";
    let one = ec.sign(data, 0).unwrap();
    assert_eq!(one, ec.sign(data, 0).unwrap());
    assert!(ec.public_key().verify(data, &one));
    assert!(!rsa.public_key().verify(data, &one));
    assert!(rsa.sign(data, 0).is_none());
    for (flag, name) in [
        (2, "rsa-sha2-256"),
        (4, "rsa-sha2-512"),
        (6, "rsa-sha2-256"),
    ] {
        let sig = rsa.sign(data, flag).unwrap();
        assert_eq!(Reader::new(&sig).string().unwrap(), name.as_bytes());
        assert!(rsa.public_key().verify(data, &sig));
        assert!(!rsa.public_key().verify(b"other data", &sig));
    }
    for bytes in [vec![], vec![0], vec![0, 0, 1], vec![0, 0, 128]] {
        let mut w = Writer::new();
        w.string(&bytes);
        let raw = w.into_inner();
        let decoded = Reader::new(&raw).mpint().unwrap();
        let mut canonical = Writer::new();
        canonical.mpint(decoded);
        let out = canonical.into_inner();
        assert_eq!(Reader::new(&out).mpint().unwrap(), decoded);
    }
    let mut negative = Writer::new();
    negative.string(&[128]);
    assert!(Reader::new(&negative.into_inner()).mpint().is_err());
}
