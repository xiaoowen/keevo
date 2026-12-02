//! Keevo 的导出格式（`spec/export.md`）：明文 JSON，或用导出密码加密的文件（`keevo_crypto::seal_export`）。
//! 导出（`crate::export`）与导入共用这里的结构。

use keevo_crypto::CryptoError;
use keevo_format::{CodeEntry, FieldData, FieldKind, ItemType, KvEntry, Purpose, SecretString};
use serde::{Deserialize, Serialize};

use super::{Builder, ImportError, Parsed};
use crate::vault::NewField;

/// `format` 的值。
pub(crate) const FORMAT: &str = "keevo-export";
/// 第 1 版：只有文本内容（明文 JSON 与第 1 版的加密文件）。
pub(crate) const VERSION: u32 = 1;
/// 第 2 版：带附件，只出现在第 2 版的加密文件中（`spec/export.md` §6）。
pub(crate) const VERSION_2: u32 = 2;

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportFile {
    pub(crate) format: String,
    pub(crate) version: u32,
    /// 导出时间（UTC，RFC 3339）。
    pub(crate) exported_at: String,
    pub(crate) vaults: Vec<ExportVault>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportVault {
    pub(crate) name: String,
    pub(crate) items: Vec<ExportItem>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportItem {
    #[serde(rename = "type")]
    pub(crate) item_type: ItemType,
    pub(crate) title: String,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub(crate) favorite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sections: Vec<String>,
    pub(crate) fields: Vec<ExportField>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportField {
    /// 分区下标（`sections`）；没有时为默认分区。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) section: Option<usize>,
    pub(crate) kind: FieldKind,
    pub(crate) label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) purpose: Option<Purpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) value: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) entries: Option<Vec<ExportKv>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) codes: Option<Vec<ExportCode>>,
    /// 第 2 版：附件字段。内容是加密文件中接下来的若干块。区分成员缺席（`None`）与 `null`（`Some(None)`）：
    /// `null` 一律不合法（`spec/export.md` §6.3，第六轮评审 L8）。装箱以减小每个字段的解析结构。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub(crate) attachment: Option<Option<Box<ExportAttachment>>>,
}

/// 成员出现时（包括 `null`）为 `Some`；缺席时由 `#[serde(default)]` 给出 `None`。
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// 第 2 版的附件（`spec/export.md` §6）。
#[derive(Serialize, Deserialize)]
pub(crate) struct ExportAttachment {
    /// 文件名。
    pub(crate) name: String,
    /// 大小（字节）。
    pub(crate) size: u64,
    /// 添加时间（Unix 毫秒）。
    pub(crate) added: i64,
    /// 内容的 SHA-256（64 个小写十六进制字符）。
    pub(crate) sha256: String,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// 取出一个附件的内容：接下来的 ⌈size / 64 KiB⌉ 块，除最后一块外都是整块，总长度与 SHA-256 与清单一致。
/// 清单与各块都已认证，任何不符都说明文件不是按规范写出的，整次导入失败。
fn take_attachment(
    a: &ExportAttachment,
    chunks: &mut std::vec::IntoIter<keevo_crypto::SecretBytes>,
) -> Result<(keevo_format::AttachmentRef, zeroize::Zeroizing<Vec<u8>>), ImportError> {
    use crate::attachment::{CHUNK_LEN, MAX_ATTACHMENT_LEN, MAX_NAME_LEN, clean_name};
    let size = usize::try_from(a.size).map_err(|_| ImportError::Malformed)?;
    let sha256 = hex32(&a.sha256).ok_or(ImportError::Malformed)?;
    if size > MAX_ATTACHMENT_LEN
        || a.name.len() > MAX_NAME_LEN
        || clean_name(&a.name) != a.name
        || !(0..=keevo_format::MAX_SAFE_INT).contains(&a.added)
    {
        return Err(ImportError::Malformed);
    }
    let mut data = zeroize::Zeroizing::new(Vec::with_capacity(size));
    for i in 0..size.div_ceil(CHUNK_LEN) {
        let chunk = chunks.next().ok_or(ImportError::Malformed)?;
        let expected = CHUNK_LEN.min(size.saturating_sub(i.saturating_mul(CHUNK_LEN)));
        if chunk.len() != expected {
            return Err(ImportError::Malformed);
        }
        data.extend_from_slice(&chunk);
    }
    if keevo_crypto::sha256(&data) != sha256 {
        return Err(ImportError::Malformed);
    }
    Ok((
        keevo_format::AttachmentRef {
            // 写入时分配新的附件 ID（附件只封装一次，spec/crypto.md §8.9）
            id: keevo_crypto::Id128::ZERO,
            name: a.name.clone(),
            size: i64::try_from(a.size).map_err(|_| ImportError::Malformed)?,
            added: a.added,
            sha256: Some(sha256),
        },
        data,
    ))
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportKv {
    pub(crate) key: String,
    pub(crate) value: SecretString,
    #[serde(default)]
    pub(crate) concealed: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ExportCode {
    pub(crate) code: SecretString,
    #[serde(default)]
    pub(crate) used: bool,
}

pub(super) fn parse(data: &[u8], password: Option<&str>) -> Result<Parsed, ImportError> {
    let plain;
    let crypto_error = |e| match e {
        CryptoError::DecryptionFailed | CryptoError::EmptyPassword => ImportError::WrongPassword,
        CryptoError::KdfAboveMaximum => ImportError::TooLarge,
        // 更新的 Keevo 写出的文件
        CryptoError::UnsupportedVersion => ImportError::NotRecognized,
        _ => ImportError::Malformed,
    };
    // 第 2 版的加密文件：清单之后是附件内容的各块；清单的版本必须与文件的版本一致
    let (json, expected, mut chunks) = if keevo_crypto::is_export(data) {
        let password = password.ok_or(ImportError::PasswordRequired)?;
        if keevo_crypto::export_version(data) == Some(2) {
            let opened = keevo_crypto::open_export_v2(password, data).map_err(crypto_error)?;
            plain = opened.manifest;
            (plain.as_slice(), VERSION_2, opened.chunks.into_iter())
        } else {
            plain = keevo_crypto::open_export(password, data).map_err(crypto_error)?;
            (plain.as_slice(), VERSION, Vec::new().into_iter())
        }
    } else {
        (data, VERSION, Vec::new().into_iter())
    };
    super::check_json_nodes(json)?;
    let file: ExportFile = serde_json::from_slice(json).map_err(|_| ImportError::NotRecognized)?;
    if file.format != FORMAT || file.version != expected {
        return Err(ImportError::NotRecognized);
    }
    let several = file.vaults.len() > 1;
    let mut out = Parsed::default();
    for vault in file.vaults {
        // 多个保险库时每个条目带一个来源标签。它是派生的数据，会复制到每个条目：其中的保险库名截到标签的上限
        // （256 字节），每个条目派生的字节因此有界（spec/export.md §6.4，第六轮确认评审 M1）
        let source = several.then(|| {
            const PREFIX: &str = "Keevo · ";
            format!(
                "{PREFIX}{}",
                super::clip(&vault.name, super::MAX_TAG.saturating_sub(PREFIX.len()))
            )
        });
        for item in vault.items {
            // Keevo 自己的格式：原样导入（spec/export.md §2）
            let mut b = Builder::exact(item.item_type, &item.title);
            let sections: Vec<Option<usize>> = item.sections.iter().map(|s| b.section(s)).collect();
            for f in item.fields {
                let section = f.section.and_then(|i| sections.get(i).copied().flatten());
                // 恰好一种数据，且与字段类型一致（spec/export.md §2）；否则跳过这个字段并在备注中说明，
                // 而不是让整次导入失败（第五轮预审 K20）
                let text_kind = !matches!(
                    f.kind,
                    FieldKind::KvList | FieldKind::RecoveryCodes | FieldKind::Attachment
                );
                match &f.attachment {
                    Some(Some(a)) => {
                        // 附件只出现在第 2 版中，并且字段类型是附件、没有其他数据
                        let alone = f.value.is_none() && f.entries.is_none() && f.codes.is_none();
                        if expected != VERSION_2 || f.kind != FieldKind::Attachment || !alone {
                            return Err(ImportError::Malformed);
                        }
                        let (reference, data) = take_attachment(a, &mut chunks)?;
                        b.attach(section, f.label, reference, data);
                        continue;
                    }
                    // `attachment: null`：任何版本中都不合法
                    Some(None) => return Err(ImportError::Malformed),
                    // 第 2 版的附件字段必须带完整的 `attachment`（第 1 版照旧跳过并在备注中说明，§2）
                    None if expected == VERSION_2 && f.kind == FieldKind::Attachment => {
                        return Err(ImportError::Malformed);
                    }
                    None => {}
                }
                match (f.value, f.entries, f.codes) {
                    (None, None, None) => {}
                    (Some(v), None, None) if text_kind => {
                        b.add(section, f.kind, &f.label, f.purpose, v.expose());
                    }
                    (None, Some(entries), None) if f.kind == FieldKind::KvList => b.push(
                        section,
                        NewField {
                            kind: FieldKind::KvList,
                            label: f.label,
                            purpose: f.purpose,
                            data: FieldData::Kv(
                                entries
                                    .into_iter()
                                    .map(|e| KvEntry {
                                        key: e.key,
                                        value: e.value,
                                        concealed: e.concealed,
                                    })
                                    .collect(),
                            ),
                        },
                    ),
                    (None, None, Some(codes)) if f.kind == FieldKind::RecoveryCodes => b.push(
                        section,
                        NewField {
                            kind: FieldKind::RecoveryCodes,
                            label: f.label,
                            purpose: f.purpose,
                            data: FieldData::Codes(
                                codes
                                    .into_iter()
                                    .map(|c| CodeEntry {
                                        code: c.code,
                                        used: c.used,
                                    })
                                    .collect(),
                            ),
                        },
                    ),
                    _ => b.skip_field(),
                }
            }
            for t in &item.tags {
                b.tag(t);
            }
            if let Some(source) = &source {
                b.tag(source);
            }
            b.favorite(item.favorite);
            out.push(b.finish())?;
        }
    }
    // 没有被任何附件用到的块
    if chunks.next().is_some() {
        return Err(ImportError::Malformed);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "review6_export.rs"]
mod review6_export;
