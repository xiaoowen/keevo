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
    // 第四次确认评审 N7 之后，R 的公式改为 2.125M + 384N
    let m = manifest.len();
    assert!(
        encrypted_bytes <= 2 * m + (2 * m).div_ceil(16) + 384 * nodes,
        "accumulated revision rows"
    );
}

/// 处理记录（第三次确认评审 N5、第四次 N7）：写入阶段累积的修订行与节点数成线性。按 import_items 的做法逐个条目
/// 构造文档与修订行，量出密文字节与行结构，核对 export §6.4 写的 R ≤ 2.125M + 384N。形状覆盖每个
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
                + row.wrapped_key_ct.as_ref().map_or(0, Vec::len)
                + std::mem::size_of::<keevo_store::RevisionRow>();
        }
        let per_node = rows.saturating_sub(manifest.len()) as f64 / nodes as f64;
        eprintln!(
            "review6c3 write {name}: manifest={} nodes={nodes} rows={rows} per_node={per_node:.1}",
            manifest.len()
        );
        // R ≤ 2.125M + 384N（export §6.4，第四次确认评审 N7 之后的公式）
        let m = manifest.len();
        assert!(rows <= 2 * m + (2 * m).div_ceil(16) + 384 * nodes, "{name}");
    }
}
// Fourth confirmation: authenticated, synthetic inputs; type-based lower bounds, not RSS.
fn review6c4_fixture(item: serde_json::Value) -> (Vec<u8>, crate::import::Parsed) {
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format":"keevo-export","version":2,"exported_at":"fixture",
        "vaults":[{"name":"fixture","items":[item]}]
    }))
    .unwrap();
    let params = KdfParams::new(65536, 3, 1, [44; 16]).unwrap();
    let file =
        keevo_crypto::seal_export_v2("review6c4 synthetic", &params, &manifest, &[]).unwrap();
    let parsed = crate::import::parse(
        crate::import::Source::Keevo,
        &file,
        Some("review6c4 synthetic"),
    )
    .unwrap();
    (manifest, parsed)
}

fn review6c4_document(item: crate::import::Imported) -> ItemDoc {
    let extra = item.tags.into_iter().map(crate::Edit::AddTag).collect();
    template_doc(
        &item.title,
        crate::templates::Template {
            item_type: item.item_type,
            sections: item.sections,
            fields: item.fields,
        },
        extra,
        Hlc(0),
        Id128::random().unwrap(),
    )
    .unwrap()
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c4_n5_revision_bound_includes_overview_content() {
    let params = KdfParams::new(65536, 3, 1, [45; 16]).unwrap();
    let (vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", params).unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let key = SymmetricKey::generate().unwrap();
    let shapes = [
        (
            "title",
            serde_json::json!({"type":"secure_note","title":"x".repeat(128*1024),"fields":[]}),
        ),
        (
            "urls",
            serde_json::json!({"type":"login","title":"fixture","fields":vec![serde_json::json!({"kind":"url","label":"u","value":format!("https://fixture.example/{}","x".repeat(100_000))});8]}),
        ),
    ];
    let mut violations = Vec::new();
    for (name, input) in shapes {
        let (manifest, parsed) = review6c4_fixture(input);
        let nodes = crate::import::check_json_nodes(&manifest).unwrap();
        let doc = review6c4_document(parsed.items.into_iter().next().unwrap());
        doc.validate().unwrap();
        let row = vault
            .item_revision_row(
                vid,
                Id128::random().unwrap(),
                Id128::random().unwrap(),
                vec![],
                &key,
                Some(&doc),
            )
            .unwrap();
        let details = row.details_ct.as_ref().unwrap().len();
        let overview = row.overview_ct.as_ref().unwrap().len();
        let wrapped = row.wrapped_key_ct.as_ref().unwrap().len();
        // Count only lengths, omitting row slots, spare capacity and rounding.
        let live_lower = details + overview + wrapped;
        // 处理记录（第四次确认评审 N7）：export §6.4 的 R 改为 2.125M + 384N：详情与概要各一份内容，信封按
        // Padmé 计（不超过内容 + 1/16 + 320 字节）。原来的 M + 256N 漏了概要中的内容；断言不变，上界换成新公式
        let m = manifest.len();
        let bound = 2 * m + (2 * m).div_ceil(16) + 384 * nodes;
        eprintln!(
            "review6c4 R {name}: M={} N={nodes} details={details} overview={overview} wrapped={wrapped} lower={live_lower} bound={bound}",
            manifest.len()
        );
        if live_lower > bound {
            violations.push(name);
        }
    }
    assert!(
        violations.is_empty(),
        "R=M+256N excludes duplicated overview content: {violations:?}"
    );
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c4_n5_current_item_includes_seal_work_buffer() {
    let (manifest, parsed) = review6c4_fixture(serde_json::json!({
        "type":"secure_note","title":"fixture",
        "fields":vec![serde_json::json!({"kind":"multiline","label":"text","value":"x".repeat(240*1024)});64]
    }));
    let doc = review6c4_document(parsed.items.into_iter().next().unwrap());
    let encoded = doc.encode_for_write().unwrap();
    let payload: usize = doc
        .records
        .values()
        .filter_map(|v| match &v.value {
            Some(keevo_format::RecordValue::Field(f)) => match &f.data {
                keevo_format::FieldData::Text(t) => Some(t.expose().len()),
                _ => None,
            },
            _ => None,
        })
        .sum();
    let params = KdfParams::new(65536, 3, 1, [46; 16]).unwrap();
    let (vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", params).unwrap();
    let row = vault
        .item_revision_row(
            vault.vaults().unwrap()[0].id,
            Id128::random().unwrap(),
            Id128::random().unwrap(),
            vec![],
            &SymmetricKey::generate().unwrap(),
            Some(&doc),
        )
        .unwrap();
    // In envelope::seal_with_nonce the encoded input borrows a live temporary; doc
    // still owns its strings, and pad() creates a separate buffer retained while out
    // is copied. The returned envelope is 42 header bytes followed by that buffer.
    // EXCLUDE the final output (it could be charged to R), B-tree, overview, etc.
    let seal_buffer_lower = row.details_ct.as_ref().unwrap().len() - keevo_crypto::HEADER_LEN;
    let live_lower = payload + encoded.len() + seal_buffer_lower;
    // 处理记录（第四次确认评审 N8）：export §6.4 的 T 改为 5.125M + 800N + 3 MiB：文档的内容、详情与概要的
    // 规范编码、各自的填充加密缓冲同时存活。原来的 2M + 6 MiB 漏了填充缓冲；断言不变，上界换成新公式
    let m = manifest.len();
    let nodes = crate::import::check_json_nodes(&manifest).unwrap();
    let bound = 5 * m + m.div_ceil(8) + 800 * nodes + 3 * 1024 * 1024;
    eprintln!(
        "review6c4 T: M={} keys={} payload={payload} encoded={} seal_buffer={seal_buffer_lower} lower={live_lower} bound={bound}",
        manifest.len(),
        doc.key_count(),
        encoded.len()
    );
    assert!(
        live_lower <= bound,
        "T=2M+6MiB omits a simultaneous content-sized allocation"
    );
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c4_n5_attachment_bound_includes_envelope_padding() {
    let data = vec![42u8; 64 * crate::attachment::CHUNK_LEN];
    let digest = keevo_crypto::sha256(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format":"keevo-export","version":2,"exported_at":"fixture",
        "vaults":[{"name":"fixture","items":[{"type":"secure_note","title":"fixture","fields":[{
            "kind":"attachment","label":"fixture","attachment":{"name":"fixture.bin","size":data.len(),"added":0,"sha256":digest}
        }]}]}]
    })).unwrap();
    let chunks: Vec<&[u8]> = data.chunks(crate::attachment::CHUNK_LEN).collect();
    let params = KdfParams::new(65536, 3, 1, [47; 16]).unwrap();
    let file =
        keevo_crypto::seal_export_v2("review6c4 synthetic", &params, &manifest, &chunks).unwrap();
    let parsed = crate::import::parse(
        crate::import::Source::Keevo,
        &file,
        Some("review6c4 synthetic"),
    )
    .unwrap();
    let f = file.len();
    drop(file);
    let (mut vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", params).unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let (_, sealed) = vault
        .seal_attachment(vid, Id128::random().unwrap(), "fixture.bin", &data)
        .unwrap();
    let live_lower: usize = sealed.iter().map(Vec::len).sum();
    // 处理记录（第四次确认评审 N9）：export §6.4 的已加密附件块改为 1.0625F + 344C + 512A（每块的信封按 Padmé
    // 计，再加块的容器；每个附件一个包裹密钥的信封与元数据）。原来的 F + 64C 漏了 Padmé；断言不变，上界换成新公式
    let bound = f + f.div_ceil(16) + 344 * chunks.len() + 512;
    // Prove the authenticated file reaches a successful real import transaction.
    let ids = vault.import_items(vid, parsed.items, None).unwrap();
    assert_eq!(ids.len(), 1);
    let aid = vault.store.attachments_of(&ids[0]).unwrap()[0];
    assert_eq!(&*vault.attachment_data(ids[0], aid).unwrap(), &data);
    eprintln!(
        "review6c4 attachment: F={f} C={} one_chunk={} ciphertext_lower={live_lower} bound={bound}",
        chunks.len(),
        sealed[0].len()
    );
    assert!(
        live_lower <= bound,
        "F+64C omits Padme expansion (even before vector slots and metadata)"
    );
}
#[test]
#[allow(clippy::print_stderr)]
fn review6c4_n5_document_key_limit_precedes_budgeted_allocation() {
    let (manifest, parsed) = review6c4_fixture(serde_json::json!({
        "type":"secure_note","title":"fixture","fields":[],"sections":vec!["s";65536]
    }));
    // 处理记录（第四次确认评审 N8）：template_doc 现在在分配任何记录之前按将生成的键数检查上限，超过 4096 个即
    // 返回 TooManyKeys，不再先构造 65537 个键再由 validate 拒绝。原来的测试先构造文档、再量它的记录项；改为断言
    // 构造本身就被拒绝（因而没有分配这些记录），性质不变
    let item = parsed.items.into_iter().next().unwrap();
    let extra = item.tags.into_iter().map(crate::Edit::AddTag).collect();
    let result = template_doc(
        &item.title,
        crate::templates::Template {
            item_type: item.item_type,
            sections: item.sections,
            fields: item.fields,
        },
        extra,
        Hlc(0),
        Id128::random().unwrap(),
    );
    eprintln!(
        "review6c4 T rejected item: M={} result={:?}",
        manifest.len(),
        result.as_ref().map(|d| d.key_count())
    );
    assert!(
        matches!(
            result,
            Err(CoreError::Format(keevo_format::FormatError::TooManyKeys))
        ),
        "MAX_KEYS is enforced after template_doc has already allocated the records"
    );
}
