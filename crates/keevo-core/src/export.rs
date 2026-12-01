//! 导出（`spec/export.md`，设计稿"macOS · 导入与导出"）：Keevo 加密文件（推荐）、明文 JSON（全部条目与字段）、
//! 明文 CSV（只有登录）。不导出最近删除中的条目与历史版本。明文导出由界面先重新验证用户、提示风险。

use std::collections::BTreeMap;

use keevo_crypto::KdfParams;
use keevo_format::{FieldData, ItemDoc, ItemType, Purpose, RecordKey, RecordValue};
use zeroize::Zeroizing;

use crate::Id128;
use crate::error::{CoreError, Result};
use crate::import::keevo::{
    ExportAttachment, ExportCode, ExportField, ExportFile, ExportItem, ExportKv, ExportVault,
    FORMAT, VERSION, VERSION_2,
};
use crate::vault::Vault;

/// 导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Keevo 加密文件（`.keevo-export`）。
    Keevo,
    /// 明文 JSON。
    Json,
    /// 明文 CSV，只有登录。
    Csv,
}

impl Format {
    /// 由标识（`keevo`、`json`、`csv`）解析。
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "keevo" => Self::Keevo,
            "json" => Self::Json,
            "csv" => Self::Csv,
            _ => return None,
        })
    }
}

/// 导出的内容与条目数。
pub struct Exported {
    /// 文件内容。明文格式中有全部秘密，用完即清零。
    pub bytes: Zeroizing<Vec<u8>>,
    /// 条目数。
    pub count: usize,
}

/// 导出密码是否可用（`spec/export.md` §3）：NFKD 规范化之后至少 [`MIN_EXPORT_PASSWORD_CHARS`] 个字符、不全是空白，强度达到"很强"
/// （[`crate::strength::estimate`] 4 分）。导出文件只受这个密码保护，没有账户密钥这一层（第五轮预审 K4）。
#[must_use]
pub fn export_password_ok(password: &str) -> bool {
    // 按实际进入 KDF 的口令判断：NFKD 规范化之后（spec/crypto.md §6；第五轮评审 L1）
    let normalized = normalized(password);
    normalized.chars().count() >= MIN_EXPORT_PASSWORD_CHARS
        && !normalized.trim().is_empty()
        && crate::strength::estimate(&normalized).score >= 4
}

/// 导出密码的强度，按 NFKD 规范化之后的口令评估（界面的强度条用它）。
#[must_use]
pub fn export_password_strength(password: &str) -> crate::strength::Strength {
    crate::strength::estimate(&normalized(password))
}

fn normalized(password: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(password.nfkd().collect())
}

/// 导出密码的最少字符数。
pub const MIN_EXPORT_PASSWORD_CHARS: usize = 10;

/// 导出全部保险库，或 `only` 指定的一个。`password` 只用于 [`Format::Keevo`]，必须满足 [`export_password_ok`]。
/// 加密导出约需一秒（Argon2id），应在后台线程调用。
///
/// `attachments`：把附件一起导出。只对 [`Format::Keevo`] 有效（明文格式不含附件，`spec/export.md` §1）；有附件时
/// 写出第 2 版的加密文件（§6），没有附件时仍是第 1 版，旧版 Keevo 照常能读。
///
/// # Errors
/// 已锁定；保险库不存在；导出密码不满足要求、或带附件的文件会超过 [`MAX_EXPORT_FILE_LEN`]（[`CoreError::OutOfRange`]）；
/// 某个附件读不出来（损坏或缺失）；序列化或加密失败。
pub fn export(
    vault: &Vault,
    format: Format,
    only: Option<Id128>,
    password: Option<&str>,
    attachments: bool,
) -> Result<Exported> {
    let vaults = collect(vault, only)?;
    let mut count = vaults.iter().map(|(_, items)| items.len()).sum();
    let bytes = match format {
        Format::Csv => {
            count = vaults
                .iter()
                .flat_map(|(_, items)| items)
                .filter(|(_, d)| d.item_type == ItemType::Login)
                .count();
            csv(&vaults)
        }
        Format::Json => json(&vaults, VERSION, &mut None, &Hashes::new())?,
        Format::Keevo => {
            let password = password.ok_or(CoreError::OutOfRange)?;
            if !export_password_ok(password) {
                return Err(CoreError::OutOfRange);
            }
            // 先走一遍，得到附件在文件中的顺序
            let mut files = attachments.then(Vec::new);
            json(&vaults, VERSION_2, &mut files, &Hashes::new())?;
            match files {
                Some(files) if !files.is_empty() => {
                    seal_with_attachments(vault, password, &vaults, &files)?
                }
                // 没有附件：第 1 版，旧版 Keevo 也能读
                _ => {
                    let plain = json(&vaults, VERSION, &mut None, &Hashes::new())?;
                    let params = KdfParams::generate_default()?;
                    Zeroizing::new(keevo_crypto::seal_export(password, &params, &plain)?)
                }
            }
        }
    };
    Ok(Exported { bytes, count })
}

/// 带附件的导出文件的大小上限：与导入能读的文件一样大（[`crate::import::MAX_FILE_LEN`]）。
pub const MAX_EXPORT_FILE_LEN: usize = crate::import::MAX_FILE_LEN;

/// 一次导出会带上的附件。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttachmentTotals {
    /// 个数。
    pub count: usize,
    /// 内容的总字节数。
    pub bytes: u64,
}

impl AttachmentTotals {
    /// 连同条目，文件是否放得下（留出清单与各段开销的余量）。
    #[must_use]
    pub fn fits(&self) -> bool {
        // 每块 44 字节的开销（长度、nonce、标签），每个附件至多多出一块；清单按 256 MiB 的上限留不现实，
        // 这里留 16 MiB，真正写出时再按实际大小检查
        let u = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        let chunks = self
            .bytes
            .div_ceil(u(crate::attachment::CHUNK_LEN))
            .saturating_add(u(self.count));
        self.bytes
            .saturating_add(chunks.saturating_mul(44))
            .saturating_add(16 * 1024 * 1024)
            <= u(MAX_EXPORT_FILE_LEN)
            && chunks <= u(keevo_crypto::MAX_EXPORT_CHUNKS)
    }
}

/// 导出全部保险库（或 `only`）时会带上的附件的个数与总大小（界面在导出前显示）。
///
/// # Errors
/// 已锁定；保险库不存在。
pub fn attachment_totals(vault: &Vault, only: Option<Id128>) -> Result<AttachmentTotals> {
    let mut totals = AttachmentTotals::default();
    for (_, items) in collect(vault, only)? {
        for (_, doc) in items {
            for a in attachment_refs(&doc) {
                totals.count = totals.count.saturating_add(1);
                totals.bytes = totals
                    .bytes
                    .saturating_add(u64::try_from(a.size).unwrap_or(0));
            }
        }
    }
    Ok(totals)
}

fn attachment_refs(doc: &ItemDoc) -> impl Iterator<Item = &keevo_format::AttachmentRef> {
    doc.records.values().filter_map(|v| match &v.value {
        Some(RecordValue::Field(keevo_format::FieldValue {
            data: FieldData::Attachment(a),
            ..
        })) => Some(a),
        _ => None,
    })
}

/// 第 2 版的加密文件（`spec/export.md` §6）：清单之后依次是各个附件的内容，每个附件从新的一块开始。
fn seal_with_attachments(
    vault: &Vault,
    password: &str,
    vaults: &Collected,
    files: &[(Id128, Id128)],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut contents = Vec::with_capacity(files.len());
    let mut hashes = Hashes::new();
    let mut total = 0usize;
    for (item_id, attachment_id) in files {
        // 读出时已经按引用核对了大小、文件名与 SHA-256（有承诺时）
        let data = vault.attachment_data(*item_id, *attachment_id)?;
        total = total.saturating_add(data.len());
        if total > MAX_EXPORT_FILE_LEN {
            return Err(CoreError::OutOfRange);
        }
        hashes.insert(*attachment_id, keevo_crypto::sha256(&data));
        contents.push(data);
    }
    // 清单中每个附件都带内容的 SHA-256（引用里没有承诺的旧附件用刚算出的）
    let mut order = Some(Vec::new());
    let manifest = json(vaults, VERSION_2, &mut order, &hashes)?;
    if order.as_deref() != Some(files) {
        return Err(CoreError::Tampered);
    }
    let manifest = manifest.as_slice();
    let chunks: Vec<&[u8]> = contents
        .iter()
        .flat_map(|d| d.chunks(keevo_crypto::EXPORT_CHUNK_LEN))
        .collect();
    let params = KdfParams::generate_default()?;
    let sealed = Zeroizing::new(keevo_crypto::seal_export_v2(
        password, &params, manifest, &chunks,
    )?);
    if sealed.len() > MAX_EXPORT_FILE_LEN {
        return Err(CoreError::OutOfRange);
    }
    Ok(sealed)
}

type Collected = Vec<(String, Vec<(Id128, ItemDoc)>)>;
/// 附件 ID → 内容的 SHA-256。
type Hashes = BTreeMap<Id128, [u8; 32]>;

fn collect(vault: &Vault, only: Option<Id128>) -> Result<Collected> {
    let mut by_vault: BTreeMap<Id128, Vec<(Id128, ItemDoc)>> = BTreeMap::new();
    let infos = vault.vaults()?;
    if only.is_some_and(|id| !infos.iter().any(|v| v.id == id)) {
        return Err(CoreError::NotFound);
    }
    for summary in vault.items()? {
        if summary.overview.trashed_at.is_some() || only.is_some_and(|id| id != summary.vault_id) {
            continue;
        }
        let view = vault.item(summary.id)?;
        by_vault
            .entry(summary.vault_id)
            .or_default()
            .push((summary.id, view.doc));
    }
    Ok(infos
        .into_iter()
        .filter(|v| only.is_none_or(|id| id == v.id))
        .map(|v| {
            let mut items = by_vault.remove(&v.id).unwrap_or_default();
            items.sort_by_key(|(_, d)| d.overview().title.to_lowercase());
            (v.name, items)
        })
        .collect())
}

/// 写出 §2 的 JSON。`files` 为 `Some` 时附件字段也写出（第 2 版），并把（条目 ID，附件 ID）按出现的顺序放进去：
/// 这就是加密文件中附件内容的顺序。
fn json(
    vaults: &Collected,
    version: u32,
    files: &mut Option<Vec<(Id128, Id128)>>,
    hashes: &Hashes,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = ExportFile {
        format: FORMAT.into(),
        version,
        exported_at: now_rfc3339(),
        vaults: vaults
            .iter()
            .map(|(name, docs)| ExportVault {
                name: name.clone(),
                items: docs
                    .iter()
                    .map(|(id, doc)| item(*id, doc, files, hashes))
                    .collect(),
            })
            .collect(),
    };
    let mut out = Zeroizing::new(Vec::new());
    serde_json::to_writer_pretty(&mut *out, &file)
        .map_err(|_| CoreError::Format(keevo_format::FormatError::Malformed("export".into())))?;
    Ok(out)
}

fn item(
    item_id: Id128,
    doc: &ItemDoc,
    files: &mut Option<Vec<(Id128, Id128)>>,
    hashes: &Hashes,
) -> ExportItem {
    let with_attachments = files.is_some();
    let overview = doc.overview();
    // 分区与字段按排序键排列
    let mut sections: Vec<(Id128, &keevo_format::SectionValue)> = doc
        .records
        .iter()
        .filter_map(|(k, v)| match (k, &v.value) {
            (RecordKey::Section(id), Some(RecordValue::Section(s))) => Some((*id, s)),
            _ => None,
        })
        .collect();
    sections.sort_by(|a, b| a.1.order.cmp(&b.1.order));
    let mut fields: Vec<&keevo_format::FieldValue> = doc
        .records
        .iter()
        .filter_map(|(k, v)| match (k, &v.value) {
            // 附件只随第 2 版的加密文件导出（spec/export.md §2、§6）
            (RecordKey::Field(_), Some(RecordValue::Field(f)))
                if with_attachments || !matches!(f.data, FieldData::Attachment(_)) =>
            {
                Some(f)
            }
            _ => None,
        })
        .collect();
    let section_index =
        |id: Option<Id128>| id.and_then(|id| sections.iter().position(|(s, _)| *s == id));
    fields.sort_by(|a, b| {
        (
            section_index(a.section).map_or(0, |i| i.saturating_add(1)),
            &a.order,
        )
            .cmp(&(
                section_index(b.section).map_or(0, |i| i.saturating_add(1)),
                &b.order,
            ))
    });
    ExportItem {
        item_type: doc.item_type,
        title: overview.title,
        favorite: overview.favorite,
        tags: overview.tags,
        sections: sections.iter().map(|(_, s)| s.label.clone()).collect(),
        fields: fields
            .into_iter()
            .map(|f| {
                let attachment = match (&f.data, files.as_mut()) {
                    (FieldData::Attachment(a), Some(files)) => {
                        files.push((item_id, a.id));
                        Some(Some(Box::new(ExportAttachment {
                            name: a.name.clone(),
                            size: u64::try_from(a.size).unwrap_or(0),
                            added: a.added,
                            sha256: hashes.get(&a.id).copied().map(hex).unwrap_or_default(),
                        })))
                    }
                    _ => None,
                };
                let (value, entries, codes) = match &f.data {
                    FieldData::Text(t) => (Some(t.clone()), None, None),
                    FieldData::Kv(list) => (
                        None,
                        Some(
                            list.iter()
                                .map(|e| ExportKv {
                                    key: e.key.clone(),
                                    value: e.value.clone(),
                                    concealed: e.concealed,
                                })
                                .collect(),
                        ),
                        None,
                    ),
                    FieldData::Attachment(_) => (None, None, None),
                    FieldData::Codes(list) => (
                        None,
                        None,
                        Some(
                            list.iter()
                                .map(|c| ExportCode {
                                    code: c.code.clone(),
                                    used: c.used,
                                })
                                .collect(),
                        ),
                    ),
                };
                ExportField {
                    section: section_index(f.section),
                    kind: f.kind,
                    label: f.label.clone(),
                    purpose: f.purpose,
                    value,
                    entries,
                    codes,
                    attachment,
                }
            })
            .collect(),
    }
}

fn hex(bytes: [u8; 32]) -> String {
    use core::fmt::Write;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// CSV：`name,url,username,password,note,totp`，只有登录（Chrome、Safari、Bitwarden 等都能导入这些列）。
fn csv(vaults: &Collected) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(String::from("name,url,username,password,note,totp\n"));
    for (_, doc) in vaults.iter().flat_map(|(_, items)| items) {
        if doc.item_type != ItemType::Login {
            continue;
        }
        let fields: Vec<&keevo_format::FieldValue> = doc
            .records
            .values()
            .filter_map(|v| match &v.value {
                Some(RecordValue::Field(f)) => Some(f),
                _ => None,
            })
            .collect();
        let text = |pred: &dyn Fn(&keevo_format::FieldValue) -> bool| {
            fields
                .iter()
                .filter(|f| pred(f))
                .find_map(|f| f.text().filter(|t| !t.is_empty()))
                .unwrap_or_default()
        };
        let row = [
            doc.overview().title,
            text(&|f| f.kind == keevo_format::FieldKind::Url).to_owned(),
            text(&|f| f.purpose == Some(Purpose::Username)).to_owned(),
            text(&|f| f.purpose == Some(Purpose::Password)).to_owned(),
            text(&|f| f.purpose == Some(Purpose::Notes)).to_owned(),
            text(&|f| f.kind == keevo_format::FieldKind::Totp).to_owned(),
        ];
        let line: Vec<String> = row.iter().map(|v| csv_field(v)).collect();
        out.push_str(&line.join(","));
        out.push('\n');
    }
    Zeroizing::new(core::mem::take(&mut *out).into_bytes())
}

fn csv_field(v: &str) -> String {
    if v.contains([',', '"', '\n', '\r']) || v.starts_with(' ') || v.ends_with(' ') {
        format!("\"{}\"", v.replace('"', "\"\""))
    } else {
        v.to_owned()
    }
}

fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let date = crate::import::date_from_days(days);
    format!(
        "{date}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}
