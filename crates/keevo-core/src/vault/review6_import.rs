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
