//! 第六轮评审补丁中的导入原子性测试（docs/reviews/2026-12-01-model-review-round6.md）：只在测试中注入故障，
//! 凭据与数据库都是合成的。之后几轮确认评审的导入与写入阶段内存测试也在这里。
#![allow(
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::cloned_ref_to_slice_refs
)]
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
    // 第五次确认评审 N10 之后，R 的公式为 3.1875M + 384N
    let m = manifest.len();
    assert!(
        encrypted_bytes <= 3 * m + (3 * m).div_ceil(16) + 384 * nodes,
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
        // R ≤ 3.1875M + 384N（export §6.4，第五次确认评审 N10 之后的公式）
        let m = manifest.len();
        assert!(rows <= 3 * m + (3 * m).div_ceil(16) + 384 * nodes, "{name}");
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
        let bound = 3 * m + (3 * m).div_ceil(16) + 384 * nodes;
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
    let bound = f + f.div_ceil(16) + 384 * chunks.len() + 1024 + 512;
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

// Fifth confirmation: only synthetic inputs, actual production helpers, no RSS claims.
fn review6c5_round(n: usize) -> usize {
    n.div_ceil(16) * 16
}

fn review6c5_row_bytes(row: &keevo_store::RevisionRow) -> usize {
    review6c5_round(std::mem::size_of::<keevo_store::RevisionRow>())
        + [&row.wrapped_key_ct, &row.overview_ct, &row.details_ct]
            .into_iter()
            .flatten()
            .map(|v| review6c5_round(v.capacity()))
            .sum::<usize>()
}

#[test]
fn review6c5_key_limit_boundaries_and_duplicate_tags() {
    let mut cases = 0;
    for favorite in [false, true] {
        for field_count in [0usize, 3, 2048] {
            for total in [4095usize, 4096, 4097] {
                let tags = ["é", "e\u{301}", "A", "a"];
                let section_count = total - 1 - usize::from(favorite) - field_count - tags.len();
                let template = crate::templates::Template {
                    item_type: ItemType::SecureNote,
                    sections: vec!["s".into(); section_count],
                    fields: (0..field_count)
                        .map(|i| {
                            (
                                Some(i % section_count),
                                NewField {
                                    kind: FieldKind::Text,
                                    label: "f".into(),
                                    purpose: None,
                                    data: FieldData::Text("x".into()),
                                },
                            )
                        })
                        .collect(),
                };
                let mut extra: Vec<_> = tags
                    .iter()
                    .cycle()
                    .take(8192)
                    .map(|t| Edit::AddTag((*t).into()))
                    .collect();
                if favorite {
                    extra.push(Edit::SetFavorite(true));
                }
                let result =
                    template_doc("fixture", template, extra, Hlc(0), Id128::random().unwrap());
                if total <= 4096 {
                    let doc = result.unwrap();
                    assert_eq!(doc.key_count(), total);
                    doc.validate().unwrap();
                } else {
                    assert!(matches!(
                        result,
                        Err(CoreError::Format(keevo_format::FormatError::TooManyKeys))
                    ));
                }
                cases += 1;
            }
        }
    }
    eprintln!(
        "review6c5 key boundary cases={cases}; duplicate and byte-distinct UTF-8 tags covered"
    );
}

#[test]
fn review6c5_key_limit_precedes_first_record_validation() {
    // If the first record is constructed, its oversized value fails before any
    // section is allocated. TooManyKeys must instead take precedence.
    let result = template_doc(
        &"x".repeat(keevo_format::MAX_VALUE_LEN + 1),
        crate::templates::Template {
            item_type: ItemType::SecureNote,
            sections: vec!["s".into(); 4096],
            fields: vec![],
        },
        vec![],
        Hlc(0),
        Id128::random().unwrap(),
    );
    assert!(matches!(
        result,
        Err(CoreError::Format(keevo_format::FormatError::TooManyKeys))
    ));
}

#[test]
fn review6c5_revision_bound_covers_overlapping_overview_roles() {
    let (mut vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", fast_params())
            .unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let key = SymmetricKey::generate().unwrap();
    let value = format!("https://fixture.example/{}", "x".repeat(128 * 1024));
    let mut violations = Vec::new();
    for (name, kind, purpose) in [
        ("url-only", "url", None),
        ("username-only", "text", Some("username")),
        ("url-and-username", "url", Some("username")),
    ] {
        let mut field = serde_json::json!({"kind":kind,"label":"u","value":value});
        if let Some(purpose) = purpose {
            field["purpose"] = purpose.into();
        }
        let (manifest, parsed) = review6c4_fixture(serde_json::json!({
            "type":"login","title":"fixture","fields":[field]
        }));
        let m = manifest.len();
        let n = crate::import::check_json_nodes(&manifest).unwrap();
        let doc = review6c4_document(parsed.items[0].clone());
        doc.validate().unwrap();
        if name == "url-and-username" {
            let overview = doc.overview();
            assert_eq!(overview.subtitle, value);
            assert_eq!(overview.urls, [value.clone()]);
        }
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
        let lengths = [&row.wrapped_key_ct, &row.overview_ct, &row.details_ct]
            .into_iter()
            .flatten()
            .map(Vec::len)
            .sum::<usize>();
        let actual = review6c5_row_bytes(&row);
        // 处理记录（第五次确认评审 N10）：R 改为 3.1875M + 384N（概要中同一字段可以既是副标题又是网址，内容按三份计）
        let bound = 3 * m + (3 * m).div_ceil(16) + 384 * n;
        // Show the authenticated input also reaches a successful real transaction.
        let ids = vault.import_items(vid, parsed.items, None).unwrap();
        assert_eq!(ids.len(), 1);
        let saved = vault.item(ids[0]).unwrap();
        assert_eq!(saved.doc.overview().subtitle, doc.overview().subtitle);
        eprintln!(
            "review6c5 R {name}: M={m} N={n} lengths={lengths} row_retained={actual} bound={bound}"
        );
        if actual > bound {
            violations.push(name);
        }
    }
    assert!(
        violations.is_empty(),
        "R=2.125M+384N exceeded: {violations:?}"
    );
}

#[test]
fn review6c5_attachment_bound_covers_empty_files_and_capacity() {
    let (mut vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", fast_params())
            .unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let mut violations = Vec::new();
    for (size, count, name_len) in [
        (0usize, 1usize, 1usize),
        (0, 32, 1),
        (0, 257, 1),
        (0, 32, 255),
        (1, 17, 1),
        (65536, 1, 1),
        (65537, 3, 255),
    ] {
        let data = vec![42u8; size];
        let name = "x".repeat(name_len);
        let digest = keevo_crypto::sha256(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let fields = vec![
            serde_json::json!({"kind":"attachment","label":"","attachment":{
                "name":name,"size":size,"added":0,"sha256":digest
            }});
            count
        ];
        let manifest = serde_json::to_vec(&serde_json::json!({
            "format":"keevo-export","version":2,"exported_at":"fixture",
            "vaults":[{"name":"fixture","items":[{"type":"secure_note","title":"","fields":fields}]}]
        })).unwrap();
        let chunks: Vec<_> = (0..count)
            .flat_map(|_| data.chunks(crate::attachment::CHUNK_LEN))
            .collect();
        let file =
            keevo_crypto::seal_export_v2("review6c5 synthetic", &fast_params(), &manifest, &chunks)
                .unwrap();
        let f = file.len();
        let c = chunks.len();
        let n = crate::import::check_json_nodes(&manifest).unwrap();
        let parsed = crate::import::parse(
            crate::import::Source::Keevo,
            &file,
            Some("review6c5 synthetic"),
        )
        .unwrap();
        assert_eq!(parsed.items[0].files.len(), count);
        assert!(count <= n / 9);
        drop(file);
        // Exactly the same push growth and tuple type as import_items::sealed.
        let mut sealed = Vec::new();
        for _ in 0..count {
            sealed.push(
                vault
                    .seal_attachment(vid, Id128::random().unwrap(), &name, &data)
                    .unwrap(),
            );
        }
        let tuple_size = std::mem::size_of::<(keevo_store::AttachmentRow, Vec<Vec<u8>>)>();
        let slots = review6c5_round(sealed.capacity() * tuple_size);
        let bytes: usize = sealed
            .iter()
            .map(|(row, chunks)| {
                review6c5_round(row.wrapped_key_ct.capacity())
                    + review6c5_round(row.meta_ct.capacity())
                    + review6c5_round(chunks.capacity() * std::mem::size_of::<Vec<u8>>())
                    + chunks
                        .iter()
                        .map(|v| review6c5_round(v.capacity()))
                        .sum::<usize>()
            })
            .sum();
        let actual = slots + bytes;
        // 处理记录（第五次确认评审 N11）：B 改为 1.0625F + 384C + 1024A（每个附件两个信封、附件行与外层向量的容量；
        // 每块的信封与块向量的容量）
        let bound = f + f.div_ceil(16) + 384 * c + 1024 * count + 512;
        let lengths: usize = sealed
            .iter()
            .map(|(r, cs)| {
                r.wrapped_key_ct.len() + r.meta_ct.len() + cs.iter().map(Vec::len).sum::<usize>()
            })
            .sum();
        let ids = vault.import_items(vid, parsed.items, None).unwrap();
        let attachments = vault.store.attachments_of(&ids[0]).unwrap();
        assert_eq!(attachments.len(), count);
        assert_eq!(
            &*vault.attachment_data(ids[0], attachments[0]).unwrap(),
            &data
        );
        eprintln!(
            "review6c5 B size={size} A={count} name={name_len}: F={f} C={c} N={n} tuple={tuple_size} capacity={} lengths={lengths} slots={slots} heap={bytes} retained={actual} bound={bound}",
            sealed.capacity()
        );
        if actual > bound {
            violations.push((size, count, name_len));
        }
    }
    assert!(
        violations.is_empty(),
        "B=1.0625F+384C+1024A+512 exceeded: {violations:?}"
    );
}

#[test]
fn review6c5_import_key_limit_counts_derived_and_duplicate_source_tags() {
    let source = "Keevo · fixture";
    let manifest = serde_json::to_vec(&serde_json::json!({
        "format":"keevo-export","version":2,"exported_at":"fixture",
        "vaults":[{"name":"fixture","items":[{
            "type":"secure_note","title":"fixture","favorite":true,
            "fields":[],"sections":vec!["s";4093],"tags":[source,source]
        }]},{"name":"empty","items":[]}]
    }))
    .unwrap();
    let file = keevo_crypto::seal_export_v2("review6c5 synthetic", &fast_params(), &manifest, &[])
        .unwrap();
    let parsed = crate::import::parse(
        crate::import::Source::Keevo,
        &file,
        Some("review6c5 synthetic"),
    )
    .unwrap();
    assert_eq!(parsed.items[0].tags, [source]);
    let (mut vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", fast_params())
            .unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let ids = vault
        .import_items(vid, parsed.items.clone(), Some(source))
        .unwrap();
    assert_eq!(vault.item(ids[0]).unwrap().doc.key_count(), 4096);
    let rejected = vault.import_items(vid, parsed.items, Some("new tag"));
    assert!(matches!(
        rejected,
        Err(CoreError::Format(keevo_format::FormatError::TooManyKeys))
    ));
    assert_eq!(vault.items().unwrap().len(), 1);
}

#[test]
fn review6c5_current_item_live_components_fit_t() {
    let (vault, _) =
        Vault::create_with_store(Store::open_in_memory().unwrap(), "fixture", fast_params())
            .unwrap();
    let vid = vault.vaults().unwrap()[0].id;
    let key = SymmetricKey::generate().unwrap();
    let shapes = [
        (
            "large-fields",
            serde_json::json!({"type":"secure_note","title":"fixture","fields":vec![
            serde_json::json!({"kind":"multiline","label":"f","value":"x".repeat(240*1024)});64]}),
        ),
        (
            "overlapping-url",
            serde_json::json!({"type":"login","title":"fixture","fields":[
            {"kind":"url","label":"u","purpose":"username","value":"x".repeat(240*1024)}]}),
        ),
        (
            "max-sections",
            serde_json::json!({"type":"secure_note","title":"fixture","fields":[],"sections":vec!["s";4095]}),
        ),
        (
            "max-tags",
            serde_json::json!({"type":"secure_note","title":"fixture","fields":[],
            "tags":(0..4095).map(|i| format!("{i:04}{}", "x".repeat(240))).collect::<Vec<_>>()}),
        ),
    ];
    for (name, shape) in shapes {
        let (manifest, parsed) = review6c4_fixture(shape);
        let m = manifest.len();
        let n = crate::import::check_json_nodes(&manifest).unwrap();
        let doc = review6c4_document(parsed.items.into_iter().next().unwrap());
        let overview = doc.overview();
        let ed = doc.encode_for_write().unwrap();
        let eo = overview.encode().unwrap();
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
        // Payload lengths are a lower bound for opaque SecretString allocations;
        // tree entries exclude B-tree spare slots. This is a checkpoint regression,
        // not an allocation profiler or a proof for arbitrary input shapes.
        let mut document = doc.key_count()
            * (std::mem::size_of::<RecordKey>()
                + std::mem::size_of::<keevo_format::RecordVersion>());
        for (k, v) in &doc.records {
            if let RecordKey::Attr(s) | RecordKey::Tag(s) = k {
                document += review6c5_round(s.capacity());
            }
            match v.value.as_ref().unwrap() {
                RecordValue::Text(t) => document += review6c5_round(t.expose().len()),
                RecordValue::Section(s) => {
                    document +=
                        review6c5_round(s.label.capacity()) + review6c5_round(s.order.capacity())
                }
                RecordValue::Field(f) => {
                    document +=
                        review6c5_round(f.label.capacity()) + review6c5_round(f.order.capacity());
                    if let FieldData::Text(t) = &f.data {
                        document += review6c5_round(t.expose().len());
                    }
                }
                _ => {}
            }
        }
        let overview_heap = review6c5_round(overview.title.capacity())
            + review6c5_round(overview.subtitle.capacity())
            + review6c5_round(
                (overview.urls.capacity() + overview.tags.capacity())
                    * std::mem::size_of::<String>(),
            )
            + overview
                .urls
                .iter()
                .chain(&overview.tags)
                .map(|s| review6c5_round(s.capacity()))
                .sum::<usize>();
        // Encoding temporaries last through the enclosing tuple expression. Check
        // overview sealing and details sealing separately: their work buffers never
        // coexist. Final ciphertext belongs to R and is excluded from T here.
        let overview_work =
            review6c5_round(row.overview_ct.as_ref().unwrap().len() - keevo_crypto::HEADER_LEN);
        let details_work =
            review6c5_round(row.details_ct.as_ref().unwrap().len() - keevo_crypto::HEADER_LEN);
        let shared = document + overview_heap + review6c5_round(eo.capacity());
        let checkpoint =
            (shared + overview_work).max(shared + review6c5_round(ed.capacity()) + details_work);
        let bound = 5 * m + m.div_ceil(8) + 800 * n + 3 * 1024 * 1024;
        eprintln!(
            "review6c5 T {name}: M={m} N={n} keys={} document_lower={document} overview={overview_heap} details_capacity={} overview_capacity={} overview_work={overview_work} details_work={details_work} checkpoint={checkpoint} bound={bound}",
            doc.key_count(),
            ed.capacity(),
            eo.capacity()
        );
        assert!(checkpoint <= bound, "T checkpoint {name}");
    }
}
