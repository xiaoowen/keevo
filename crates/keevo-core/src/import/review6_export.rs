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
/// 作者选定的预算（处理记录 L9，`spec/export.md` §6.4）：清单的解析结构（不含字符串内容）与导入结果合计，
/// 每个 JSON 节点不超过 [`PER_NODE`] 字节；节点数有上限（`MAX_JSON_NODES`），因此这部分与文件大小无关。
/// 评审原来的断言是"字段向量加上清单不超过清单的三倍"，规范已不再这样估计；这里改为断言新的预算，
/// 并分别检查最密的形状（每个字段只有必需的成员）与评审的形状。
const PER_NODE: usize = 192;

fn typed_bytes(data: &[u8]) -> (usize, usize) {
    let nodes = super::super::check_json_nodes(data).unwrap();
    let file: ExportFile = serde_json::from_slice(data).unwrap();
    let manifest: usize = file
        .vaults
        .iter()
        .map(|v| {
            v.items.capacity() * std::mem::size_of::<ExportItem>()
                + v.items
                    .iter()
                    .map(|i| i.fields.capacity() * std::mem::size_of::<ExportField>())
                    .sum::<usize>()
        })
        .sum::<usize>()
        + file.vaults.capacity() * std::mem::size_of::<ExportVault>();
    drop(file);
    let parsed = parse(data, None).unwrap();
    let output: usize = parsed.items.capacity() * std::mem::size_of::<crate::import::Imported>()
        + parsed
            .items
            .iter()
            .map(|i| i.fields.capacity() * std::mem::size_of::<(Option<usize>, crate::NewField)>())
            .sum::<usize>();
    (nodes, manifest + output)
}

#[test]
fn review6_ex4_manifest_memory_lower_bound() {
    for field in [
        serde_json::json!({"kind":"text","label":""}),
        serde_json::json!({"kind":"text","label":"f","value":""}),
    ] {
        let fields = vec![field; 100];
        let mut items =
            vec![serde_json::json!({"type":"secure_note","title":"t","fields":fields}); 1000];
        items[0]["fields"].as_array_mut().unwrap().push(serde_json::json!({"kind":"attachment","label":"empty.txt","attachment":{"name":"empty.txt","size":0,"added":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}));
        // 明文 JSON 没有第 2 版：评审的形状去掉附件后按第 1 版测量
        items[0]["fields"].as_array_mut().unwrap().pop();
        let data=serde_json::to_vec(&serde_json::json!({"format":"keevo-export","version":1,"exported_at":"2026-12-01T00:00:00Z","vaults":[{"name":"v","items":items}]})).unwrap();
        let (nodes, typed) = typed_bytes(&data);
        eprintln!(
            "review6 EX4: manifest={} nodes={nodes} typed={typed} per_node={:.1}",
            data.len(),
            typed as f64 / nodes as f64
        );
        assert!(
            typed <= nodes * PER_NODE,
            "typed={typed} nodes={nodes} per_node={:.1}",
            typed as f64 / nodes as f64
        );
    }
}
