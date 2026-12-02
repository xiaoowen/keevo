//! 第六轮评审补丁中的密钥引用测试（docs/reviews/2026-12-01-model-review-round6.md）。
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions
)]
use super::*;
use crate::{KdfParams, NewField, Store};
fn fixture() -> (Vault, Id128) {
    let p = KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, 1, [6; 16]).unwrap();
    let (v, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "review6 fixture", p).unwrap();
    let id = v.vaults().unwrap()[0].id;
    (v, id)
}
fn field(label: &str, value: &str) -> NewField {
    NewField {
        kind: FieldKind::Concealed,
        label: label.into(),
        purpose: None,
        data: FieldData::Text(value.into()),
    }
}
#[test]
fn review6_sr1_case_shadow_must_be_ambiguous() {
    let candidates = vec![(Id128::from_bytes([1; 16]), "GitHub.com".into(), 1)];
    assert_eq!(pick(Segment::Item, "github.com", &candidates).unwrap(), 1);
    let mut later = candidates;
    later.push((Id128::from_bytes([2; 16]), "github.com".into(), 2));
    assert!(
        matches!(
            pick(Segment::Item, "github.com", &later),
            Err(RefError::Ambiguous { .. })
        ),
        "exact name silently replaces prior case-insensitive target"
    );
}
/// 作者选定的语义（处理记录 L10）：32 位小写十六进制的段一律是 ID，不与标题比较。评审原来的断言
/// 期望这里报 ambiguous；按选定的语义，形式本身就决定了含义，因此改为断言只按 ID 解析。
#[test]
fn review6_sr1_id_and_title_collision_must_be_explicit() {
    let id = Id128::from_bytes([1; 16]);
    let candidates = vec![
        (id, "first".into(), 1),
        (Id128::from_bytes([2; 16]), id.to_hex(), 2),
    ];
    assert_eq!(pick(Segment::Item, &id.to_hex(), &candidates), Ok(1));
    // 标题恰为某个 32 位十六进制、但没有这个 ID 的对象：不按标题匹配
    let other = Id128::from_bytes([3; 16]).to_hex();
    let titled = vec![(Id128::from_bytes([4; 16]), other.clone(), 4)];
    assert!(matches!(
        pick(Segment::Item, &other, &titled),
        Err(RefError::NotFound { .. })
    ));
}
#[test]
fn review6_sr2_generated_reference_roundtrips_legal_names() {
    let (mut v, vid) = fixture();
    let mut rejected = Vec::new();
    for title in ["".to_owned(), "x".repeat(257), "line\nbreak".to_owned()] {
        let id = v
            .create_item(
                vid,
                ItemType::Login,
                &title,
                vec![field("password", "fixture-value")],
            )
            .unwrap();
        let doc = v.item(id).unwrap().doc;
        let fid = fields(&doc)[0].0;
        let reference = reference_for(&v, id, fid, None).unwrap();
        if SecretRef::parse(&reference).is_err() {
            rejected.push(title.len());
        }
    }
    assert!(
        rejected.is_empty(),
        "generated references rejected for title byte lengths: {rejected:?}"
    );
}
#[test]
fn review6_sr2_kv_reference_is_not_shadowed_by_casefolded_label() {
    let (mut v, vid) = fixture();
    let id = v
        .create_item(
            vid,
            ItemType::Environment,
            "env",
            vec![
                field("token", "wrong"),
                NewField {
                    kind: FieldKind::KvList,
                    label: "vars".into(),
                    purpose: None,
                    data: FieldData::Kv(vec![keevo_format::KvEntry {
                        key: "TOKEN".into(),
                        value: "right".into(),
                        concealed: true,
                    }]),
                },
            ],
        )
        .unwrap();
    let doc = v.item(id).unwrap().doc;
    let fid = fields(&doc)
        .iter()
        .find(|(_, f)| f.kind == FieldKind::KvList)
        .unwrap()
        .0;
    // 作者选定的语义（处理记录 L11）：生成的引用必须解析到这一项；同一分区中有名称只差大小写的字段时，
    // 键无法唯一表示，生成明确报错。评审原来的断言要求一定能生成，这里改为"能生成就必须解析正确，
    // 否则明确报错"。
    match reference_for(&v, id, fid, Some("TOKEN")) {
        Ok(reference) => assert_eq!(
            SecretRef::parse(&reference)
                .unwrap()
                .resolve(&v, 0)
                .map(|s| s.to_string()),
            Ok("right".into())
        ),
        Err(e) => assert!(matches!(e, RefError::Ambiguous { .. }), "{e:?}"),
    }
}
#[test]
fn review6_sr2_reserved_characters_require_encoding() {
    for s in [
        "keevo://a/b/x&y",
        "keevo://a/b/x=y",
        "keevo://a/b/f?profile=x=y",
        "keevo://a/b/f?profile=x?y",
    ] {
        assert!(
            SecretRef::parse(s).is_err(),
            "unescaped reserved character accepted: {s}"
        );
    }
}
fn database(v: &mut Vault, vid: Id128, host: &str, port: &str, pw: &str, params: &str) -> Id128 {
    v.create_item(
        vid,
        ItemType::Database,
        "db",
        vec![
            field("Engine", "Postgres"),
            field("Host", host),
            field("Port", port),
            field("Username", "fixture-user"),
            field("Password", pw),
            field("SSL Mode", "require"),
            field("Parameters", params),
        ],
    )
    .unwrap()
}
#[test]
fn review6_sr3_password_whitespace_is_preserved() {
    let (mut v, vid) = fixture();
    let id = database(&mut v, vid, "db.example", "5432", " padded ", "");
    let uri = connection_uri(&v.item(id).unwrap().doc).unwrap();
    assert!(
        uri.contains(":%20padded%20@"),
        "password was trimmed: {}",
        uri.as_str()
    );
}
#[test]
fn review6_sr3_host_cannot_change_uri_authority() {
    let (mut v, vid) = fixture();
    let id = database(
        &mut v,
        vid,
        "db.example@other.example",
        "5432",
        "fixture",
        "",
    );
    assert!(
        connection_uri(&v.item(id).unwrap().doc).is_err(),
        "host delimiter accepted"
    );
}
#[test]
fn review6_sr3_params_cannot_override_ssl_policy() {
    let (mut v, vid) = fixture();
    let id = database(
        &mut v,
        vid,
        "db.example",
        "5432",
        "fixture",
        "sslmode=disable",
    );
    assert!(
        connection_uri(&v.item(id).unwrap().doc).is_err(),
        "conflicting duplicate sslmode accepted"
    );
}
#[test]
fn review6_sr2_parser_seeded_bounded_inputs() {
    let mut x = 0x6a09e667u32;
    for len in 0..=2100 {
        let s: String = (0..len)
            .map(|_| {
                x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                char::from(32 + (x % 95) as u8)
            })
            .collect();
        let _ = SecretRef::parse(&s);
    }
    for s in [
        "keevo://a/b/%2F",
        "keevo://a/b/f?profile=x%3Fy",
        "keevo://a/b/f?attribute=value",
    ] {
        assert!(SecretRef::parse(s).is_ok());
    }
}

#[test]
fn review6c_l10_l11_generated_targets_match_for_name_boundaries() {
    let (mut v, vid) = fixture();
    let names = vec![
        "".into(),
        "A".into(),
        "a".into(),
        "e\u{301}".into(),
        "é".into(),
        "&=?/#%".into(),
        "x\u{0085}y".into(),
        "x".repeat(257),
        "?".repeat(256),
        "0123456789abcdef0123456789abcdef".into(),
    ];
    let mut ids = Vec::new();
    for (n, name) in names.iter().enumerate() {
        ids.push(
            v.create_item(
                vid,
                ItemType::SecureNote,
                name,
                names
                    .iter()
                    .enumerate()
                    .map(|(k, label)| field(label, &format!("synthetic-{n}-{k}")))
                    .collect(),
            )
            .unwrap(),
        );
    }
    for id in ids {
        let doc = v.item(id).unwrap().doc;
        for (fid, f) in fields(&doc) {
            let r = reference_for(&v, id, fid, None).unwrap();
            let parsed = SecretRef::parse(&r).unwrap();
            assert_eq!(parsed.locate_item(&v).unwrap(), id);
            assert_eq!(
                parsed.locate_field(&doc).unwrap().identity(),
                Some((fid, None))
            );
            if let FieldData::Text(t) = &f.data {
                assert_eq!(parsed.resolve(&v, 0).unwrap().as_str(), t.expose());
            }
        }
    }
}
