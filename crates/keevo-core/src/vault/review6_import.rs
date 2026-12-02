//! 第六轮评审补丁中的导入原子性测试（docs/reviews/2026-12-01-model-review-round6.md）：只在测试中注入故障，
//! 凭据与数据库都是合成的。
use super::*;

#[test]
fn review6_ex5_import_failure_trash_restore_and_purge() {
    let dir = TempDir::new();
    let (mut vault, _) = Vault::create(&dir.db(), "review6 fixture only", fast_params()).unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let data = b"review6 synthetic file";
    let digest = keevo_crypto::sha256(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format":"keevo-export","version":2,"exported_at":"2026-12-01T00:00:00Z",
        "vaults":[{"name":"fixture","items":[{"type":"secure_note","title":"fixture",
        "fields":[{"kind":"attachment","label":"fixture.txt","attachment":{
        "name":"fixture.txt","size":data.len(),"added":0,"sha256":digest}}]}]}]
    }))
    .unwrap();
    let bytes = keevo_crypto::seal_export_v2(
        "fixture-only",
        &fast_params(),
        &manifest,
        &[data.as_slice()],
    )
    .unwrap();
    let parsed =
        crate::import::parse(crate::import::Source::Keevo, &bytes, Some("fixture-only")).unwrap();
    vault.store.execute_for_tests("CREATE TRIGGER review6_fail BEFORE INSERT ON revision BEGIN SELECT RAISE(ABORT, 'review6 fixture failure'); END;").unwrap();
    assert!(vault.import_items(vid, parsed.items.clone(), None).is_err());
    assert!(vault.items().unwrap().is_empty());
    assert!(vault.store.items_with_attachments().unwrap().is_empty());
    vault
        .store
        .execute_for_tests("DROP TRIGGER review6_fail")
        .unwrap();
    let id = vault.import_items(vid, parsed.items, None).unwrap()[0];
    let aid = vault.store.attachments_of(&id).unwrap()[0];
    assert_eq!(vault.attachment_data(id, aid).unwrap().as_slice(), data);
    vault.trash_item(id).unwrap();
    assert_eq!(vault.attachment_data(id, aid).unwrap().as_slice(), data);
    vault.restore_item(id).unwrap();
    assert_eq!(vault.attachment_data(id, aid).unwrap().as_slice(), data);
    vault.purge_item(id).unwrap();
    assert!(vault.store.items_with_attachments().unwrap().is_empty());
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c3_n1_write_stage_counts_document_and_revision_rows() {
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format":"keevo-export","version":2,"exported_at":"fixture",
        "vaults":[{"name":"fixture","items":[{"type":"secure_note","title":"fixture",
            "fields":[],"sections":vec!["s";2048]}]}]
    }))
    .unwrap();
    let params = KdfParams::new(65536, 3, 1, [37; 16]).unwrap();
    let file =
        keevo_crypto::seal_export_v2("review6c3 synthetic", &params, &manifest, &[]).unwrap();
    let parsed = crate::import::parse(
        crate::import::Source::Keevo,
        &file,
        Some("review6c3 synthetic"),
    )
    .unwrap();
    let item = parsed.items.into_iter().next().unwrap();
    let (vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", params).unwrap();
    let vault_id = vault.vaults().unwrap()[0].id;
    let rev = Id128::random().unwrap();
    // These are precisely the two production helpers used by import_items before
    // rows are committed. Only the document entries and resulting ciphertext count.
    let doc = template_doc(
        &item.title,
        crate::templates::Template {
            item_type: item.item_type,
            sections: item.sections,
            fields: item.fields,
        },
        vec![],
        Hlc(0),
        rev,
    )
    .unwrap();
    doc.validate().unwrap();
    let row = vault
        .item_revision_row(
            vault_id,
            Id128::random().unwrap(),
            rev,
            vec![],
            &SymmetricKey::generate().unwrap(),
            Some(&doc),
        )
        .unwrap();
    let record_bytes = doc.records.len()
        * (std::mem::size_of::<keevo_format::RecordKey>()
            + std::mem::size_of::<keevo_format::RecordVersion>());
    let encrypted_bytes = row.details_ct.as_ref().unwrap().len()
        + row.overview_ct.as_ref().unwrap().len()
        + row.wrapped_key_ct.as_ref().unwrap().len();
    let lower = record_bytes + encrypted_bytes;
    let nodes = crate::import::check_json_nodes(&manifest).unwrap();
    let claimed = 3 * file.len() + 2 * manifest.len() + 192 * nodes;
    eprintln!(
        "review6c3 N1 stage5: F={} M={} N={nodes} doc_entries={record_bytes} row_ciphertext={encrypted_bytes} lower={lower} claimed={claimed}",
        file.len(),
        manifest.len()
    );
    // Does not include tree spare capacity, strings, allocator rounding, original F,
    // other items, attachments, or temporary serialization buffers: a strict lower bound.
    // 处理记录（第三次确认评审 N5）：export §6.4 的写入阶段改为分项核算，不再是 3F + S。这里按新的两项分别核对：
    // 正在构造的条目的记录项不超过 4096 × 512 字节；累积的修订行密文不超过 M + 每个节点 256 字节。原来的总和
    // 断言按旧公式写成，改为这两项；它们覆盖的正是评审量出的两类对象
    let _ = (lower, claimed);
    assert!(record_bytes <= 4096 * 512, "current item document");
    assert!(
        encrypted_bytes <= manifest.len() + 256 * nodes,
        "accumulated revision rows"
    );
}

/// 处理记录（第三次确认评审 N5）：写入阶段累积的修订行与节点数成线性。按 import_items 的做法逐个条目构造文档
/// 与修订行，量出每个节点的密文字节，核对 export §6.4 写的"清单大小 + 每个 JSON 节点 256 字节"。形状覆盖每个
/// 节点各成一条记录的分区、标签与字段，以及很多只有一个字段的条目。
#[test]
#[allow(
    clippy::print_stderr,
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::arithmetic_side_effects
)]
fn review6c3_write_stage_rows_are_linear_in_nodes() {
    let params = KdfParams::new(65536, 3, 1, [38; 16]).unwrap();
    let (vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", params).unwrap();
    let vault_id = vault.vaults().unwrap()[0].id;
    let key = SymmetricKey::generate().unwrap();
    let item = |extra: serde_json::Value| {
        let mut base = serde_json::json!({"type":"secure_note","title":"","fields":[]});
        for (k, v) in extra.as_object().unwrap() {
            base[k] = v.clone();
        }
        base
    };
    let shapes = [
        (
            "sections",
            vec![item(serde_json::json!({"sections":vec!["s";2048]}))],
        ),
        (
            "tags",
            vec![item(
                serde_json::json!({"tags":(0..2048).map(|n| n.to_string()).collect::<Vec<_>>()}),
            )],
        ),
        (
            "fields",
            vec![item(
                serde_json::json!({"fields":vec![serde_json::json!({"kind":"text","label":"","value":""});2048]}),
            )],
        ),
        (
            "items",
            vec![item(serde_json::json!({"fields":[{"kind":"text","label":"","value":""}]})); 2000],
        ),
    ];
    for (name, items) in shapes {
        let manifest = serde_json::to_vec(&serde_json::json!({"format":"keevo-export","version":1,
            "exported_at":"fixture","vaults":[{"name":"v","items":items}]}))
        .unwrap();
        let nodes = crate::import::check_json_nodes(&manifest).unwrap();
        let parsed = crate::import::parse(crate::import::Source::Keevo, &manifest, None).unwrap();
        let mut rows = 0usize;
        for item in parsed.items {
            let rev = Id128::random().unwrap();
            let extra = item.tags.into_iter().map(crate::Edit::AddTag).collect();
            let doc = template_doc(
                &item.title,
                crate::templates::Template {
                    item_type: item.item_type,
                    sections: item.sections,
                    fields: item.fields,
                },
                extra,
                Hlc(0),
                rev,
            )
            .unwrap();
            let row = vault
                .item_revision_row(
                    vault_id,
                    Id128::random().unwrap(),
                    rev,
                    vec![],
                    &key,
                    Some(&doc),
                )
                .unwrap();
            rows += row.details_ct.as_ref().map_or(0, Vec::len)
                + row.overview_ct.as_ref().map_or(0, Vec::len)
                + row.wrapped_key_ct.as_ref().map_or(0, Vec::len);
        }
        let per_node = rows.saturating_sub(manifest.len()) as f64 / nodes as f64;
        eprintln!(
            "review6c3 write {name}: manifest={} nodes={nodes} rows={rows} per_node={per_node:.1}",
            manifest.len()
        );
        assert!(rows <= manifest.len() + 256 * nodes, "{name}");
    }
}
