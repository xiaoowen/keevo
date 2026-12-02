//! 第六轮评审补丁中的导出测试（docs/reviews/2026-12-01-model-review-round6.md），按处理记录调整过的断言另有注释。
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_precision_loss
)]
use super::*;
fn manifest(version: u32, field: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"format":"keevo-export","version":version,"exported_at":"2026-12-01T00:00:00Z","vaults":[{"name":"fixture","items":[{"type":"secure_note","title":"fixture","fields":[field]}]}]})).unwrap()
}
#[test]
fn review6_ex3_v1_rejects_attachment_member_even_if_null() {
    let data = manifest(
        1,
        serde_json::json!({"kind":"text","label":"f","value":"fixture","attachment":null}),
    );
    assert!(
        parse(&data, None).is_err(),
        "attachment:null was treated as absent"
    );
}
#[test]
fn review6_ex2_v2_attachment_without_metadata_is_rejected() {
    let data = manifest(
        2,
        serde_json::json!({"kind":"attachment","label":"file","attachment":null}),
    );
    let p = keevo_crypto::KdfParams::new(65536, 3, 1, [6; 16]).unwrap();
    let file = keevo_crypto::seal_export_v2("review6 fixture", &p, &data, &[]).unwrap();
    assert!(
        parse(&file, Some("review6 fixture")).is_err(),
        "attachment field silently lost"
    );
}
/// 作者选定的预算（处理记录 L9、确认处理记录 M1，`spec/export.md` §6.4）：清单的解析结构与导入结果合计（含字符串
/// 的内容），不超过 2 × 清单大小 + 每个 JSON 节点 [`PER_NODE`] 字节。
///
/// 第六轮确认评审指出原来的测试只加总了最外层的几个向量。这里改为遍历两边的全部嵌套结构：每个 `Vec` 按容量
/// 计，每个字符串按内容长度计（`SecretString` 只能取长度），每次分配按 16 字节取整（macOS 与 glibc 的最小
/// 粒度），空的容器与字符串不分配。这是按类型推算的保留字节，不是 RSS 测量；不含字节数据（文件、明文、附件
/// 内容），那部分另按文件大小计。
const PER_NODE: usize = 192;

fn alloc(bytes: usize) -> usize {
    if bytes == 0 {
        0
    } else {
        bytes.div_ceil(16) * 16
    }
}

fn vec_of<T>(capacity: usize) -> usize {
    alloc(capacity * std::mem::size_of::<T>())
}

fn strings(list: &[String], capacity: usize) -> usize {
    vec_of::<String>(capacity) + list.iter().map(|s| alloc(s.capacity())).sum::<usize>()
}

/// 清单解析后的结构保留的字节。
fn manifest_heap(file: &ExportFile) -> usize {
    let field = |f: &ExportField| {
        alloc(f.label.capacity())
            + f.value.as_ref().map_or(0, |v| alloc(v.expose().len()))
            + f.entries.as_ref().map_or(0, |e| {
                vec_of::<ExportKv>(e.capacity())
                    + e.iter()
                        .map(|k| alloc(k.key.capacity()) + alloc(k.value.expose().len()))
                        .sum::<usize>()
            })
            + f.codes.as_ref().map_or(0, |c| {
                vec_of::<ExportCode>(c.capacity())
                    + c.iter()
                        .map(|k| alloc(k.code.expose().len()))
                        .sum::<usize>()
            })
            + match &f.attachment {
                Some(Some(a)) => {
                    alloc(std::mem::size_of::<ExportAttachment>())
                        + alloc(a.name.capacity())
                        + alloc(a.sha256.capacity())
                }
                _ => 0,
            }
    };
    let item = |i: &ExportItem| {
        alloc(i.title.capacity())
            + strings(&i.tags, i.tags.capacity())
            + strings(&i.sections, i.sections.capacity())
            + vec_of::<ExportField>(i.fields.capacity())
            + i.fields.iter().map(field).sum::<usize>()
    };
    alloc(file.format.capacity())
        + alloc(file.exported_at.capacity())
        + vec_of::<ExportVault>(file.vaults.capacity())
        + file
            .vaults
            .iter()
            .map(|v| {
                alloc(v.name.capacity())
                    + vec_of::<ExportItem>(v.items.capacity())
                    + v.items.iter().map(item).sum::<usize>()
            })
            .sum::<usize>()
}

/// 导入结果保留的字节（不含附件内容）。
fn parsed_heap(parsed: &Parsed) -> usize {
    let data = |d: &FieldData| match d {
        FieldData::Text(t) => alloc(t.expose().len()),
        FieldData::Kv(e) => {
            vec_of::<KvEntry>(e.capacity())
                + e.iter()
                    .map(|k| alloc(k.key.capacity()) + alloc(k.value.expose().len()))
                    .sum::<usize>()
        }
        FieldData::Codes(c) => {
            vec_of::<CodeEntry>(c.capacity())
                + c.iter()
                    .map(|k| alloc(k.code.expose().len()))
                    .sum::<usize>()
        }
        FieldData::Attachment(a) => alloc(a.name.capacity()),
    };
    vec_of::<crate::import::Imported>(parsed.items.capacity())
        + parsed
            .items
            .iter()
            .map(|i| {
                alloc(i.title.capacity())
                    + strings(&i.sections, i.sections.capacity())
                    + strings(&i.tags, i.tags.capacity())
                    + vec_of::<(Option<usize>, NewField)>(i.fields.capacity())
                    + i.fields
                        .iter()
                        .map(|(_, f)| alloc(f.label.capacity()) + data(&f.data))
                        .sum::<usize>()
                    + vec_of::<crate::import::ImportedFile>(i.files.capacity())
            })
            .sum::<usize>()
}

/// 构造一个条目期间的临时空间，按最大的那个条目计（条目逐个构造，构造完即释放）。按**去重之前**的形状计算
/// （第三次确认评审 N6）：原样模式先把全部标签（含重复）各复制一份放进构建器，向量按倍数增长；`finish` 去重时
/// 每个标签一个下标与一个标记；原样模式的分区下标表（每个分区一个 `Option<usize>`）；字段排序的缓冲（按整个
/// 字段向量计，比标准库的稳定排序实际用的多）；说明（固定文字，至多 6 条）。
fn item_transient(file: &ExportFile) -> usize {
    file.vaults
        .iter()
        .flat_map(|v| &v.items)
        .map(|i| {
            let tags = i.tags.len();
            vec_of::<String>(2 * tags)
                + i.tags.iter().map(|t| alloc(t.len())).sum::<usize>()
                + alloc(tags * std::mem::size_of::<usize>())
                + alloc(tags)
                + vec_of::<Option<usize>>(i.sections.len())
                + vec_of::<(Option<usize>, NewField)>(i.fields.len())
                + 6 * 256
        })
        .max()
        .unwrap_or(0)
}

/// 按预算核对一份清单（`file` 为 `None` 时按明文 JSON 读入，否则读入这份第 2 版的加密文件）。返回每个节点
/// 平均的保留字节（扣除 2 × 清单之后），供输出。
fn check_budget(name: &str, manifest: &[u8], file: Option<(&[u8], &str)>) -> f64 {
    let nodes = super::super::check_json_nodes(manifest).unwrap();
    let typed: ExportFile = serde_json::from_slice(manifest).unwrap();
    let parsed = match file {
        Some((bytes, password)) => parse(bytes, Some(password)).unwrap(),
        None => parse(manifest, None).unwrap(),
    };
    let heap = manifest_heap(&typed) + parsed_heap(&parsed) + item_transient(&typed);
    let budget = 2 * manifest.len() + PER_NODE * nodes;
    let per_node = heap.saturating_sub(2 * manifest.len()) as f64 / nodes as f64;
    eprintln!(
        "review6c budget {name}: manifest={} nodes={nodes} heap={heap} budget={budget} per_node={per_node:.1}",
        manifest.len()
    );
    assert!(heap <= budget, "{name}: heap={heap} budget={budget}");
    per_node
}

fn export(version: u32, vaults: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(
        &serde_json::json!({"format":"keevo-export","version":version,
        "exported_at":"2026-12-02T00:00:00Z","vaults":vaults}),
    )
    .unwrap()
}

#[test]
fn review6_ex4_manifest_memory_lower_bound() {
    // 评审原来的两种字段形状：最密的（只有必需的成员）与评审测量的
    for (name, field) in [
        ("dense", serde_json::json!({"kind":"text","label":""})),
        (
            "review",
            serde_json::json!({"kind":"text","label":"f","value":""}),
        ),
    ] {
        let items = vec![
            serde_json::json!({"type":"secure_note","title":"t","fields":vec![field; 100]});
            1000
        ];
        check_budget(
            name,
            &export(1, serde_json::json!([{"name":"v","items":items}])),
            None,
        );
    }
}

/// 确认评审 M1 之后补齐的形状：多个保险库与很长的保险库名（来源标签）、分区与标签、键值对、恢复码、第 2 版的
/// 附件元数据，以及每个条目只有一个字段的最密条目。
#[test]
fn review6c_budget_covers_nested_structures() {
    let item = |fields: serde_json::Value| serde_json::json!({"type":"secure_note","title":"","fields":fields});
    // 多个保险库，第一个的名称 64 KiB：每个条目都带来源标签
    let long = export(
        1,
        serde_json::json!([
        {"name":"v".repeat(65536),"items":vec![item(serde_json::json!([])); 2000]},
        {"name":"second","items":[]}]),
    );
    check_budget("long-vault-name", &long, None);
    // 很多短保险库名、很多只有一个字段的条目
    let vaults: Vec<_> = (0..200)
        .map(|n| serde_json::json!({"name":format!("v{n}"),"items":vec![item(serde_json::json!([{"kind":"text","label":"","value":""}])); 50]}))
        .collect();
    check_budget("many-vaults", &export(1, serde_json::json!(vaults)), None);
    // 分区与标签
    let sections: Vec<String> = (0..50).map(|n| format!("s{n}")).collect();
    let tags: Vec<String> = (0..50).map(|n| format!("t{n}")).collect();
    let fields: Vec<_> = (0..50)
        .map(|n| serde_json::json!({"section":n,"kind":"text","label":"","value":""}))
        .collect();
    let items = vec![
        serde_json::json!({"type":"secure_note","title":"","sections":sections,"tags":tags,"fields":fields});
        500
    ];
    check_budget(
        "sections-tags",
        &export(1, serde_json::json!([{"name":"v","items":items}])),
        None,
    );
    // 键值对与恢复码
    let kv: Vec<_> = (0..200)
        .map(|_| serde_json::json!({"key":"","value":"","concealed":false}))
        .collect();
    let codes: Vec<_> = (0..200)
        .map(|_| serde_json::json!({"code":"","used":false}))
        .collect();
    let items = vec![
        item(serde_json::json!([
        {"kind":"kv_list","label":"","entries":kv},
        {"kind":"recovery_codes","label":"","codes":codes}]));
        200
    ];
    check_budget(
        "kv-codes",
        &export(1, serde_json::json!([{"name":"v","items":items}])),
        None,
    );
    // 第 2 版：附件元数据（空文件不占块），并带一个长名称的第二个保险库
    let attachment = serde_json::json!({"kind":"attachment","label":"","attachment":{"name":"e","size":0,"added":0,
        "sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}});
    let manifest = export(
        2,
        serde_json::json!([
        {"name":"a","items":vec![item(serde_json::json!(vec![attachment; 50])); 100]},
        {"name":"w".repeat(4096),"items":vec![item(serde_json::json!([])); 100]}]),
    );
    let p = keevo_crypto::KdfParams::new(65536, 3, 1, [6; 16]).unwrap();
    let sealed = keevo_crypto::seal_export_v2("review6c fixture", &p, &manifest, &[]).unwrap();
    check_budget(
        "v2-attachments",
        &manifest,
        Some((&sealed, "review6c fixture")),
    );
}

#[test]
fn review6c_m1_source_labels_obey_manifest_memory_budget() {
    // Small authenticated fixture: measure retained strings only, no RSS stress test.
    let mut items = vec![serde_json::json!({"type":"secure_note","title":"t","fields":[]}); 200];
    items[0]["fields"] = serde_json::json!([{"kind":"attachment","label":"empty.txt",
        "attachment":{"name":"empty.txt","size":0,"added":0,
        "sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}]);
    let json = serde_json::to_vec(&serde_json::json!({"format":"keevo-export","version":2,
        "exported_at":"2026-12-02T00:00:00Z","vaults":[
            {"name":"v".repeat(65536),"items":items},{"name":"second","items":[]}]}))
    .unwrap();
    let nodes = super::super::check_json_nodes(&json).unwrap();
    let p = keevo_crypto::KdfParams::new(65536, 3, 1, [9; 16]).unwrap();
    let file = keevo_crypto::seal_export_v2("synthetic review6c", &p, &json, &[]).unwrap();
    let parsed = parse(&file, Some("synthetic review6c")).unwrap();
    assert_eq!(parsed.items.len(), 200);
    let retained_tags: usize = parsed
        .items
        .iter()
        .flat_map(|i| &i.tags)
        .map(String::len)
        .sum();
    let budget = 3 * file.len() + 2 * json.len() + 192 * nodes;
    eprintln!(
        "review6c M1: file={} manifest={} nodes={nodes} retained_tags={retained_tags} budget={budget}",
        file.len(),
        json.len()
    );
    assert!(
        retained_tags <= budget,
        "source-label strings alone exceed the documented memory budget"
    );
}

// 第二次确认评审：只新增测试，不改产品实现。
#[test]
fn review6c2_m1_inflight_tag_copies_fit_structure_budget() {
    let tags: Vec<String> = (0..512)
        .map(|n| format!("{n:04}{}", "x".repeat(252)))
        .collect();
    assert!(tags.iter().all(|t| t.len() == 256));
    let bytes = export(
        2,
        serde_json::json!([{"name":"fixture","items":[{
        "type":"secure_note","title":"fixture","fields":[],"tags":tags}]}]),
    );
    let nodes = super::super::check_json_nodes(&bytes).unwrap();
    let typed: ExportFile = serde_json::from_slice(&bytes).unwrap();
    let item = &typed.vaults[0].items[0];
    let mut builder = Builder::exact(item.item_type, &item.title);
    for tag in &item.tags {
        builder.tag(tag);
    }
    // parse() 在 for t in &item.tags 之后、b.finish() 之前确实同时保留这三份。
    // 只算字符串内容，不计 Vec / HashSet 桶、分配取整与其余字段，是峰值下界。
    let originals: usize = item.tags.iter().map(String::len).sum();
    let output: usize = builder.item.tags.iter().map(String::len).sum();
    // 处理记录（第二次确认评审 N1）：构建器不再另存一份标签内容去重，原样模式在 finish 中按下标排序去重；
    // 这里改为计入去重时的临时空间（每个标签一个下标与一个标记），断言不变
    let dedup: usize = builder.item.tags.len() * (std::mem::size_of::<usize>() + 1);
    let lower = originals + output + dedup;
    let budget = 2 * bytes.len() + PER_NODE * nodes;
    let params = keevo_crypto::KdfParams::new(65536, 3, 1, [21; 16]).unwrap();
    // 合法的“只有清单”第 2 版，与现有跨实现向量中的形状相同。
    let sealed = keevo_crypto::seal_export_v2("review6c2 synthetic", &params, &bytes, &[]).unwrap();
    let parsed = parse(&sealed, Some("review6c2 synthetic")).unwrap();
    assert_eq!(parsed.items[0].tags.len(), 512);
    assert!(
        manifest_heap(&typed) + parsed_heap(&parsed) <= budget,
        "正面对照：现有的最终结构遍历可以通过"
    );
    eprintln!(
        "review6c2 M1: manifest={} nodes={nodes} original={originals} output={output} dedup={dedup} lower={lower} budget={budget}",
        bytes.len()
    );
    assert!(
        lower <= budget,
        "导入期间的三份标签内容已超过结构预算，未计入容器"
    );
}

#[test]
fn review6c2_m1_source_utf8_and_capacity_boundaries() {
    for count in [
        0, 1, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129,
    ] {
        let fields: Vec<_> = (0..count).map(|n| match n % 3 {
            0 => serde_json::json!({"kind":"text","label":"a","value":"b"}),
            1 => serde_json::json!({"kind":"kv_list","label":"k","entries":[{"key":"x","value":"y"}]}),
            _ => serde_json::json!({"kind":"text","label":"invalid","entries":[]}),
        }).collect();
        let bytes = export(
            1,
            serde_json::json!([
            {"name":"界".repeat(100),"items":[{"type":"secure_note","title":"","sections":["s"],"fields":fields}]},
            {"name":"empty","items":[]} ]),
        );
        check_budget("review6c2 growth-and-notes", &bytes, None);
        let parsed = parse(&bytes, None).unwrap();
        assert_eq!(parsed.items[0].tags[0].len(), 255);
        assert!(parsed.items[0].tags[0].starts_with("Keevo · "));
    }
}

/// 处理记录（第二次确认评审 N1）：原样模式的标签去重保留第一次出现的那一个，顺序不变。
#[test]
fn review6c2_exact_tags_dedup_keeps_first_in_order() {
    let mut b = Builder::exact(ItemType::SecureNote, "t");
    for t in ["b", "a", "b", "c", "a", "", "d", "c"] {
        b.tag(t);
    }
    assert_eq!(b.finish().tags, ["b", "a", "c", "d"]);
    let mut b = Builder::new(ItemType::SecureNote, "t");
    for t in ["b", "a", "b", " a "] {
        b.tag(t);
    }
    assert_eq!(b.finish().tags, ["b", "a"]);
}

// Third confirmation: deterministic differential cases against the old HashSet rule.
#[test]
fn review6c3_n1_tag_dedup_matches_previous_semantics() {
    use std::collections::HashSet;
    let pool: Vec<String> = (0..130)
        .map(|n| format!("tag-{n}"))
        .chain([
            String::new(),
            " ".into(),
            " tag-1 ".into(),
            "界".repeat(100),
            format!("{}a", "x".repeat(256)),
            format!("{}b", "x".repeat(256)),
        ])
        .collect();
    let mut seed = 0x6c3_u64;
    for exact in [false, true] {
        for case in 0..512 {
            let make = || {
                if exact {
                    Builder::exact(ItemType::SecureNote, "t")
                } else {
                    Builder::new(ItemType::SecureNote, "t")
                }
            };
            let mut actual = make();
            let mut old = make();
            let mut seen = HashSet::new();
            for i in 0..(case % 257) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let idx = if case % 3 == 0 {
                    i % pool.len()
                } else {
                    (seed as usize) % pool.len()
                };
                let raw = &pool[idx];
                actual.tag(raw);
                let tag = old.name(raw, crate::import::MAX_TAG);
                if tag.is_empty() || seen.contains(&tag) {
                    continue;
                }
                if !exact && old.item.tags.len() >= crate::import::MAX_TAGS {
                    old.dropped_tags = old.dropped_tags.saturating_add(1);
                    continue;
                }
                seen.insert(tag.clone());
                old.item.tags.push(tag);
            }
            assert_eq!(actual.clipped, old.clipped);
            assert_eq!(actual.dropped_tags, old.dropped_tags);
            let actual = actual.finish();
            let old = old.finish();
            assert_eq!(actual.tags, old.tags, "exact={exact} case={case}");
            assert_eq!(format!("{:?}", actual.fields), format!("{:?}", old.fields));
        }
    }
}

#[test]
fn review6c3_n1_transient_estimator_covers_pre_dedup_tags() {
    let bytes = export(
        2,
        serde_json::json!([{"name":"fixture","items":[{
            "type":"secure_note","title":"fixture","fields":[],"tags":vec!["x".repeat(256);4096]
        }]}]),
    );
    let typed: ExportFile = serde_json::from_slice(&bytes).unwrap();
    let item = &typed.vaults[0].items[0];
    let mut b = Builder::exact(item.item_type, &item.title);
    for t in &item.tags {
        b.tag(t);
    }
    // At entry to dedup_keep_first: every repeated string is still allocated.
    let tag_work = strings(&b.item.tags, b.item.tags.capacity())
        + alloc(b.item.tags.len() * std::mem::size_of::<usize>())
        + alloc(b.item.tags.len());
    let lower = manifest_heap(&typed) + tag_work;
    let params = keevo_crypto::KdfParams::new(65536, 3, 1, [33; 16]).unwrap();
    let file = keevo_crypto::seal_export_v2("review6c3 synthetic", &params, &bytes, &[]).unwrap();
    let parsed = parse(&file, Some("review6c3 synthetic")).unwrap();
    assert_eq!(parsed.items[0].tags.len(), 1);
    // 处理记录（第三次确认评审 N6）：估算改为按去重之前的形状计，参数随之改为清单的解析结构；断言不变
    let estimate = manifest_heap(&typed) + parsed_heap(&parsed) + item_transient(&typed);
    let budget = 2 * bytes.len() + PER_NODE * crate::import::check_json_nodes(&bytes).unwrap();
    assert!(
        estimate <= budget && lower <= budget,
        "This does not demonstrate exceeding S"
    );
    eprintln!(
        "review6c3 N1: before={} after={} estimate={estimate} live_lower={lower} S={budget}",
        b.item.tags.len(),
        parsed.items[0].tags.len()
    );
    assert!(
        estimate >= lower,
        "final traversal plus item_transient misses live repeated-tag allocations"
    );
}
#[test]
fn review6c4_n6_pre_dedup_estimate_covers_capacity_boundaries() {
    let mut cases = 0;
    for n in [
        0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 4095, 4096, 4097,
    ] {
        for duplicate in [false, true] {
            for several in [false, true] {
                let tags: Vec<String> = (0..n)
                    .map(|i| {
                        if duplicate {
                            "界".repeat(85)
                        } else {
                            format!("{i:04}{}", "x".repeat(240))
                        }
                    })
                    .collect();
                let mut vaults = vec![serde_json::json!({"name":"v".repeat(512),"items":[{
                    "type":"secure_note","title":"fixture","fields":[],"tags":tags,"sections":["a","b","c","d","e"]
                }]} )];
                if several {
                    vaults.push(serde_json::json!({"name":"empty","items":[]}));
                }
                let bytes = export(1, serde_json::json!(vaults));
                let typed: ExportFile = serde_json::from_slice(&bytes).unwrap();
                let item = &typed.vaults[0].items[0];
                let mut b = Builder::exact(item.item_type, &item.title);
                let indices: Vec<Option<usize>> =
                    item.sections.iter().map(|s| b.section(s)).collect();
                for tag in &item.tags {
                    b.tag(tag);
                }
                if several {
                    b.tag(&format!(
                        "Keevo · {}",
                        crate::import::clip(
                            &typed.vaults[0].name,
                            crate::import::MAX_TAG - "Keevo · ".len()
                        )
                    ));
                }
                let tag_work = strings(&b.item.tags, b.item.tags.capacity())
                    + alloc(b.item.tags.len() * std::mem::size_of::<usize>())
                    + alloc(b.item.tags.len());
                let lower = manifest_heap(&typed)
                    + tag_work
                    + strings(&b.item.sections, b.item.sections.capacity())
                    + vec_of::<Option<usize>>(indices.capacity())
                    + alloc(b.item.title.capacity());
                let parsed = parse(&bytes, None).unwrap();
                let estimate =
                    manifest_heap(&typed) + parsed_heap(&parsed) + item_transient(&typed);
                let budget =
                    2 * bytes.len() + PER_NODE * crate::import::check_json_nodes(&bytes).unwrap();
                assert!(
                    estimate >= lower,
                    "n={n} duplicate={duplicate} several={several}: {estimate} < {lower}"
                );
                assert!(lower <= budget, "actual pre-dedup lower bound exceeds S");
                cases += 1;
            }
        }
    }
    eprintln!("review6c4 N6: {cases} shape/capacity cases passed");
}
