//! `keevo://` 密钥引用（`spec/secret-refs.md`）：解析、按名称解析到值、为字段生成引用。
//!
//! 原则：名称有歧义时报错，从不猜测。

use std::fmt;

use keevo_crypto::Id128;
use keevo_format::{FieldData, FieldKind, FieldValue, ItemType, RecordKey, RecordValue};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::vault::Vault;

/// 引用的最大长度（字节）。
pub const MAX_REF_LEN: usize = 2048;
/// 解码后每段的最大长度（字节）。
pub const MAX_SEGMENT_LEN: usize = 256;

const SCHEME: &str = "keevo://";
/// 数据库条目的虚拟字段名（§3 第 5 步）。
const CONNECTION_STRING: [&str; 2] = ["connection_string", "连接串"];

/// 取值方式（`attribute` 参数）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    /// 字段的值。
    Value,
    /// 一次性密码字段的当前验证码。
    Otp,
}

/// 一个解析后的引用。各段已百分号解码并做 NFC 规范化。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRef {
    /// 保险库名称或 ID。
    pub vault: String,
    /// 条目标题或 ID。
    pub item: String,
    /// 分区名称或 ID（第 4 段或 `profile` 参数）。
    pub section: Option<String>,
    /// 字段名称、ID 或键值对的键。
    pub field: String,
    /// 取值方式。
    pub attribute: Attribute,
}

/// 引用中的一段（用于错误说明）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    /// 保险库。
    Vault,
    /// 条目。
    Item,
    /// 分区。
    Section,
    /// 字段。
    Field,
}

impl Segment {
    fn name(self) -> &'static str {
        match self {
            Self::Vault => "保险库",
            Self::Item => "条目",
            Self::Section => "分区",
            Self::Field => "字段",
        }
    }
}

/// 解析或取值失败（`spec/secret-refs.md` §6）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefError {
    /// 语法错误。附原因。
    BadRef(&'static str),
    /// 某一段没有匹配。
    NotFound {
        /// 哪一段。
        segment: Segment,
        /// 引用中写的名称。
        name: String,
    },
    /// 某一段匹配多于 1 个。
    Ambiguous {
        /// 哪一段。
        segment: Segment,
        /// 引用中写的名称。
        name: String,
        /// 候选（ID 或说明）。
        candidates: Vec<String>,
    },
    /// 字段类型不支持所请求的取值。
    UnsupportedField,
    /// 字段的值不能用于所请求的取值（连接串的主机、端口或连接参数不合法）。附原因。
    InvalidField(&'static str),
    /// 一次性密码配置不合法。
    InvalidOtp,
    /// 已锁定。
    Locked,
    /// 其他内部错误。
    Failed,
}

impl RefError {
    /// 稳定的错误码。
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRef(_) => "bad_ref",
            Self::NotFound { .. } => "not_found",
            Self::Ambiguous { .. } => "ambiguous",
            Self::UnsupportedField => "unsupported_field",
            Self::InvalidField(_) => "invalid_field",
            Self::InvalidOtp => "invalid_otp",
            Self::Locked => "locked",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for RefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRef(why) => write!(f, "引用的格式不正确：{why}"),
            Self::NotFound { segment, name } => write!(f, "找不到{}「{name}」", segment.name()),
            Self::Ambiguous {
                segment,
                name,
                candidates,
            } => write!(
                f,
                "{}「{name}」有 {} 个匹配，请改用 ID：{}",
                segment.name(),
                candidates.len(),
                candidates.join("、")
            ),
            Self::UnsupportedField => f.write_str("这个字段不支持所请求的取值"),
            Self::InvalidField(why) => write!(f, "无法生成连接串：{why}"),
            Self::InvalidOtp => f.write_str("一次性密码的配置不正确"),
            Self::Locked => f.write_str("Keevo 已锁定"),
            Self::Failed => f.write_str("读取失败"),
        }
    }
}

impl std::error::Error for RefError {}

impl From<CoreError> for RefError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Locked => Self::Locked,
            CoreError::InvalidOtp => Self::InvalidOtp,
            CoreError::NotFound => Self::NotFound {
                segment: Segment::Item,
                name: String::new(),
            },
            _ => Self::Failed,
        }
    }
}

// ---- 解析

fn nfc(s: &str) -> String {
    s.nfc().collect()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// 百分号解码一段，做 NFC 规范化，再检查是否为空、长度与控制字符（§1）。原样出现的 `&`、`=`、`?` 是
/// `bad_ref`：它们必须编码（`/` 与 `#` 在拆分时已经排除）。
fn decode_segment(raw: &str) -> Result<String, RefError> {
    if raw.contains(['&', '=', '?']) {
        return Err(RefError::BadRef("段中的 & = ? 必须编码"));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hi = bytes.get(i.saturating_add(1)).copied().and_then(hex_value);
            let lo = bytes.get(i.saturating_add(2)).copied().and_then(hex_value);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(RefError::BadRef("百分号编码不完整"));
            };
            out.push(hi.wrapping_mul(16).wrapping_add(lo));
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    let s = nfc(&String::from_utf8(out).map_err(|_| RefError::BadRef("不是合法的 UTF-8"))?);
    if s.is_empty() {
        return Err(RefError::BadRef("有一段为空"));
    }
    if s.len() > MAX_SEGMENT_LEN {
        return Err(RefError::BadRef("有一段太长"));
    }
    // Unicode 的控制字符（Cc）：U+0000–U+001F 与 U+007F–U+009F
    if s.chars().any(char::is_control) {
        return Err(RefError::BadRef("含有控制字符"));
    }
    Ok(s)
}

impl SecretRef {
    /// 解析引用文本。
    ///
    /// # Errors
    /// 语法错误返回 [`RefError::BadRef`]。
    pub fn parse(text: &str) -> Result<Self, RefError> {
        if text.len() > MAX_REF_LEN {
            return Err(RefError::BadRef("引用太长"));
        }
        let rest = text
            .strip_prefix(SCHEME)
            .ok_or(RefError::BadRef("必须以 keevo:// 开头"))?;
        if rest.contains('#') {
            return Err(RefError::BadRef("不允许 # 片段"));
        }
        let (path, query) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };
        let segments = path
            .split('/')
            .map(decode_segment)
            .collect::<Result<Vec<_>, _>>()?;
        let (vault, item, section, field) = match segments.as_slice() {
            [v, i, f] => (v.clone(), i.clone(), None, f.clone()),
            [v, i, s, f] => (v.clone(), i.clone(), Some(s.clone()), f.clone()),
            _ => {
                return Err(RefError::BadRef(
                    "应为 保险库/条目/字段 或 保险库/条目/分区/字段",
                ));
            }
        };
        let mut attribute = None;
        let mut profile = None;
        if let Some(query) = query {
            for param in query.split('&') {
                let (k, v) = param
                    .split_once('=')
                    .ok_or(RefError::BadRef("参数应为 名称=值"))?;
                match k {
                    "attribute" => {
                        if attribute.is_some() {
                            return Err(RefError::BadRef("attribute 出现了两次"));
                        }
                        attribute = Some(match v {
                            "value" => Attribute::Value,
                            "otp" => Attribute::Otp,
                            _ => return Err(RefError::BadRef("attribute 只能是 value 或 otp")),
                        });
                    }
                    "profile" => {
                        if profile.is_some() {
                            return Err(RefError::BadRef("profile 出现了两次"));
                        }
                        profile = Some(decode_segment(v)?);
                    }
                    _ => return Err(RefError::BadRef("不认识的参数")),
                }
            }
        }
        if profile.is_some() && section.is_some() {
            return Err(RefError::BadRef("分区段与 profile 不能同时给出"));
        }
        Ok(Self {
            vault,
            item,
            section: section.or(profile),
            field,
            attribute: attribute.unwrap_or(Attribute::Value),
        })
    }
}

// ---- 名称匹配（§2）

fn is_id_like(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 名称比较的形式：NFC 之后转为 Unicode 小写（§2）。
fn fold(s: &str) -> String {
    nfc(s).to_lowercase()
}

/// 在 (ID, 显示名) 候选中按 §2 查找：32 位小写十六进制的段只与 ID 比较；其他段与显示名忽略大小写比较，
/// 恰好 1 个时取它。完全相同的名称不优先于只差大小写的名称。
fn pick<T: Copy>(
    segment: Segment,
    name: &str,
    candidates: &[(Id128, String, T)],
) -> Result<T, RefError> {
    let matches: Vec<_> = if is_id_like(name) {
        candidates
            .iter()
            .filter(|(id, _, _)| id.to_hex() == name)
            .collect()
    } else {
        let folded = fold(name);
        candidates
            .iter()
            .filter(|(_, label, _)| fold(label) == folded)
            .collect()
    };
    match matches.as_slice() {
        [(_, _, t)] => Ok(*t),
        [] => Err(RefError::NotFound {
            segment,
            name: name.to_owned(),
        }),
        many => Err(RefError::Ambiguous {
            segment,
            name: name.to_owned(),
            candidates: many.iter().map(|(id, _, _)| id.to_hex()).collect(),
        }),
    }
}

/// 按名称或 ID 找保险库（§2 的匹配规则）。
///
/// # Errors
/// 没有或多于一个匹配、已锁定时返回错误。
pub fn find_vault(vault: &Vault, name: &str) -> Result<Id128, RefError> {
    let vaults: Vec<_> = vault
        .vaults()?
        .into_iter()
        .map(|v| (v.id, v.name, v.id))
        .collect();
    pick(Segment::Vault, &nfc(name), &vaults)
}

/// 按 `保险库/条目`（两段都可以百分号编码）或条目 ID 找条目，不含回收站中的条目。
///
/// # Errors
/// 格式错误、没有或多于一个匹配、已锁定时返回错误。
pub fn find_item(vault: &Vault, spec: &str) -> Result<Id128, RefError> {
    let items = vault.items()?;
    if is_id_like(spec) {
        return items
            .iter()
            .find(|i| i.id.to_hex() == spec && i.overview.trashed_at.is_none())
            .map(|i| i.id)
            .ok_or(RefError::NotFound {
                segment: Segment::Item,
                name: spec.to_owned(),
            });
    }
    let (v, i) = spec
        .split_once('/')
        .ok_or(RefError::BadRef("条目应写成 保险库/条目，或条目 ID"))?;
    let vault_id = find_vault(vault, &decode_segment(v)?)?;
    let candidates: Vec<_> = items
        .into_iter()
        .filter(|x| x.vault_id == vault_id && x.overview.trashed_at.is_none())
        .map(|x| (x.id, x.overview.title, x.id))
        .collect();
    pick(Segment::Item, &decode_segment(i)?, &candidates)
}

// ---- 取值（§3）

/// 字段匹配的目标。
enum Target<'a> {
    Field(Id128, &'a FieldValue),
    Kv(Id128, &'a FieldValue, usize),
    ConnectionString,
}

impl Target<'_> {
    /// 目标的身份：字段 ID 与键值对中的位置（生成引用时核对）。
    fn identity(&self) -> Option<(Id128, Option<usize>)> {
        match self {
            Self::Field(id, _) => Some((*id, None)),
            Self::Kv(id, _, i) => Some((*id, Some(*i))),
            Self::ConnectionString => None,
        }
    }
}

fn sections(doc: &keevo_format::ItemDoc) -> Vec<(Id128, String, Id128)> {
    doc.records
        .iter()
        .filter_map(|(k, v)| match (k, &v.value) {
            (RecordKey::Section(id), Some(RecordValue::Section(s))) => {
                Some((*id, s.label.clone(), *id))
            }
            _ => None,
        })
        .collect()
}

fn fields(doc: &keevo_format::ItemDoc) -> Vec<(Id128, &FieldValue)> {
    doc.records
        .iter()
        .filter_map(|(k, v)| match (k, &v.value) {
            (RecordKey::Field(id), Some(RecordValue::Field(f))) => Some((*id, f)),
            _ => None,
        })
        .collect()
}

fn section_label(doc: &keevo_format::ItemDoc, section: Option<Id128>) -> String {
    section
        .and_then(|s| match doc.get(&RecordKey::Section(s)) {
            Some(RecordValue::Section(v)) => Some(v.label.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "默认分区".into())
}

fn find_field<'a>(
    doc: &'a keevo_format::ItemDoc,
    section: Option<Id128>,
    name: &str,
) -> Result<Target<'a>, RefError> {
    let all = fields(doc);
    let scoped: Vec<_> = all
        .iter()
        .filter(|(_, f)| section.is_none_or(|s| f.section == Some(s)))
        .collect();
    // 32 位小写十六进制只与字段 ID 比较（§2）
    if is_id_like(name) {
        return scoped
            .iter()
            .find(|(id, _)| id.to_hex() == name)
            .map(|(id, f)| Target::Field(*id, f))
            .ok_or_else(|| RefError::NotFound {
                segment: Segment::Field,
                name: name.to_owned(),
            });
    }
    // 字段名（忽略大小写）与键值对的键（只比较完全相同）合在一起计数
    let mut found: Vec<(Target<'a>, String)> = Vec::new();
    let folded = fold(name);
    for (id, f) in scoped.iter().filter(|(_, f)| fold(&f.label) == folded) {
        found.push((Target::Field(*id, f), id.to_hex()));
    }
    for (id, f) in &scoped {
        if let FieldData::Kv(entries) = &f.data {
            for (i, e) in entries.iter().enumerate() {
                if nfc(&e.key) == name {
                    found.push((
                        Target::Kv(*id, f, i),
                        format!(
                            "{}（{} 中的 {}）",
                            id.to_hex(),
                            section_label(doc, f.section),
                            e.key
                        ),
                    ));
                }
            }
        }
    }
    match found.len() {
        1 => found.pop().map(|(t, _)| t).ok_or(RefError::Failed),
        0 => {
            if doc.item_type == ItemType::Database
                && CONNECTION_STRING
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(name))
            {
                Ok(Target::ConnectionString)
            } else {
                Err(RefError::NotFound {
                    segment: Segment::Field,
                    name: name.to_owned(),
                })
            }
        }
        _ => Err(RefError::Ambiguous {
            segment: Segment::Field,
            name: name.to_owned(),
            candidates: found.into_iter().map(|(_, d)| d).collect(),
        }),
    }
}

impl SecretRef {
    /// 在保险库中解析到值（`spec/secret-refs.md` §3）。`now_ms` 用于一次性密码。
    ///
    /// # Errors
    /// 见 [`RefError`]。
    pub fn resolve(&self, vault: &Vault, now_ms: u64) -> Result<Zeroizing<String>, RefError> {
        self.resolve_item(vault, now_ms).map(|(_, value)| value)
    }

    /// 同 [`SecretRef::resolve`]，另外返回引用指向的条目（记录使用，用于列表排序）。
    ///
    /// # Errors
    /// 同 [`SecretRef::resolve`]。
    pub fn resolve_item(
        &self,
        vault: &Vault,
        now_ms: u64,
    ) -> Result<(Id128, Zeroizing<String>), RefError> {
        let item_id = self.locate_item(vault)?;
        let view = vault.item(item_id)?;
        let doc = &view.doc;
        let target = self.locate_field(doc)?;
        let value = match (target, self.attribute) {
            (Target::Field(_, f), Attribute::Value) => match &f.data {
                FieldData::Text(t) => Ok(Zeroizing::new(t.expose().to_owned())),
                _ => Err(RefError::UnsupportedField),
            },
            (Target::Field(_, f), Attribute::Otp) => match (&f.kind, &f.data) {
                (FieldKind::Totp, FieldData::Text(t)) => {
                    let code = crate::otp::OtpConfig::parse(t.expose())
                        .and_then(|c| c.code_at(now_ms))
                        .map_err(|_| RefError::InvalidOtp)?;
                    Ok(Zeroizing::new(code.code.to_string()))
                }
                _ => Err(RefError::UnsupportedField),
            },
            (Target::Kv(_, f, i), Attribute::Value) => match &f.data {
                FieldData::Kv(entries) => entries
                    .get(i)
                    .map(|e| Zeroizing::new(e.value.expose().to_owned()))
                    .ok_or(RefError::Failed),
                _ => Err(RefError::Failed),
            },
            (Target::ConnectionString, Attribute::Value) => connection_uri(doc),
            (Target::Kv(..) | Target::ConnectionString, Attribute::Otp) => {
                Err(RefError::UnsupportedField)
            }
        };
        Ok((item_id, value?))
    }

    /// §3 第 1、2 步：保险库与条目。
    fn locate_item(&self, vault: &Vault) -> Result<Id128, RefError> {
        let vaults: Vec<_> = vault
            .vaults()?
            .into_iter()
            .map(|v| (v.id, v.name, v.id))
            .collect();
        let vault_id = pick(Segment::Vault, &self.vault, &vaults)?;
        let items: Vec<_> = vault
            .items()?
            .into_iter()
            .filter(|i| i.vault_id == vault_id && i.overview.trashed_at.is_none())
            .map(|i| (i.id, i.overview.title, i.id))
            .collect();
        pick(Segment::Item, &self.item, &items)
    }

    /// §3 第 3–5 步：分区与字段。
    fn locate_field<'a>(&self, doc: &'a keevo_format::ItemDoc) -> Result<Target<'a>, RefError> {
        let section = match &self.section {
            Some(s) => Some(pick(Segment::Section, s, &sections(doc))?),
            None => None,
        };
        find_field(doc, section, &self.field)
    }
}

// ---- 连接串（§4）

/// 按名称取文本字段：先找默认分区，再找其他分区。`trim` 只用于结构性的字段（引擎、主机、端口、
/// SSL 模式、连接参数）；用户名、密码、数据库名原样保留（§4）。
fn text_field(doc: &keevo_format::ItemDoc, labels: &[&str], trim: bool) -> String {
    let all = fields(doc);
    let pick = |default_only: bool| {
        all.iter().find_map(|(_, f)| {
            if default_only && f.section.is_some() {
                return None;
            }
            if !labels.iter().any(|l| f.label == *l) {
                return None;
            }
            match &f.data {
                FieldData::Text(t) if trim => Some(t.expose().trim().to_owned()),
                FieldData::Text(t) => Some(t.expose().to_owned()),
                _ => None,
            }
        })
    };
    pick(true).or_else(|| pick(false)).unwrap_or_default()
}

/// RFC 3986 百分号编码：只保留 unreserved 字符。
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 主机：域名或 IPv4（ASCII 字母、数字、`-`、`.`、`_`，最多 253 字节），或 IPv6 字面量（可以带方括号）。
/// 返回写进 URI 的形式（IPv6 加方括号）。
fn uri_host(host: &str) -> Result<String, RefError> {
    const BAD: RefError =
        RefError::InvalidField("主机只能是域名、IPv4 或 IPv6 地址，不能含 @ / ? # 等分隔符或空格");
    if host.contains(':') {
        let inner = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let ok =
            !inner.is_empty() && inner.len() <= 45 && inner.parse::<std::net::Ipv6Addr>().is_ok();
        return if ok {
            Ok(format!("[{inner}]"))
        } else {
            Err(BAD)
        };
    }
    let ok = host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    if ok { Ok(host.to_owned()) } else { Err(BAD) }
}

/// 连接参数：`key=value&key=value` 的原文（开头的 `?` 或 `&` 忽略，空的一项忽略）。键与值都按原文
/// 百分号编码，不能改变 URI 的结构；同一个键出现两次、或与 SSL 模式生成的参数相同（`managed`），是
/// `invalid_field`。
fn uri_params(params: &str, managed: Option<&str>) -> Result<Vec<String>, RefError> {
    let mut seen: Vec<String> = managed.map(str::to_ascii_lowercase).into_iter().collect();
    let mut out = Vec::new();
    for param in params.trim_start_matches(['?', '&']).split('&') {
        if param.is_empty() {
            continue;
        }
        let (k, v) = param.split_once('=').unwrap_or((param, ""));
        if k.is_empty() {
            return Err(RefError::InvalidField("连接参数应为 名称=值"));
        }
        let key = k.to_ascii_lowercase();
        if seen.contains(&key) {
            return Err(RefError::InvalidField(
                "连接参数中的名称重复，或与 SSL 模式生成的参数相同",
            ));
        }
        seen.push(key);
        out.push(format!("{}={}", pct(k), pct(v)));
    }
    Ok(out)
}

/// 由数据库条目的字段生成连接 URI（§4）。
fn connection_uri(doc: &keevo_format::ItemDoc) -> Result<Zeroizing<String>, RefError> {
    let engine = text_field(doc, &["引擎", "Engine"], true).to_lowercase();
    let host = text_field(doc, &["主机", "Host"], true);
    if host.is_empty() {
        return Err(RefError::UnsupportedField);
    }
    let port = text_field(doc, &["端口", "Port"], true);
    let database = text_field(doc, &["数据库", "Database"], false);
    let user = Zeroizing::new(text_field(doc, &["用户名", "Username"], false));
    let password = Zeroizing::new(text_field(doc, &["密码", "Password"], false));
    let ssl = text_field(doc, &["SSL 模式", "SSL Mode"], true);
    let params = text_field(doc, &["连接参数", "Parameters"], true);
    let (scheme, ssl_param) = match engine.as_str() {
        "postgresql" | "postgres" => ("postgresql", Some("sslmode")),
        "mysql" | "mariadb" => ("mysql", Some("ssl-mode")),
        "mongodb" => ("mongodb", None),
        "redis" => {
            if ssl.is_empty() || ssl.eq_ignore_ascii_case("disable") {
                ("redis", None)
            } else {
                ("rediss", None)
            }
        }
        _ => return Err(RefError::UnsupportedField),
    };
    let host = uri_host(&host)?;
    if !port.is_empty()
        && !matches!(port.parse::<u16>(), Ok(p) if p > 0 && port.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(RefError::InvalidField("端口应为 1–65535 的整数"));
    }
    let managed = ssl_param.filter(|_| !ssl.is_empty());
    let mut query: Vec<String> = Vec::new();
    if let Some(name) = managed {
        query.push(format!("{name}={}", pct(&ssl)));
    }
    query.extend(uri_params(&params, managed)?);
    let mut uri = Zeroizing::new(format!("{scheme}://"));
    if !user.is_empty() {
        uri.push_str(&Zeroizing::new(pct(&user)));
        if !password.is_empty() {
            uri.push(':');
            uri.push_str(&Zeroizing::new(pct(&password)));
        }
        uri.push('@');
    }
    uri.push_str(&host);
    if !port.is_empty() {
        uri.push(':');
        uri.push_str(&port);
    }
    if !database.is_empty() {
        uri.push('/');
        uri.push_str(&pct(&database));
    }
    if !query.is_empty() {
        uri.push('?');
        uri.push_str(&query.join("&"));
    }
    Ok(uri)
}

// ---- 生成引用（§5）

/// 编码一段：ASCII 只保留 unreserved 字符，非 ASCII 字符原样保留（便于阅读）。
fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !c.is_ascii() || c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~') {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// 一段用名称还是 ID：名称编码后能原样解码（不为空、不太长、没有控制字符、不像 ID），并且按 §2 恰好
/// 匹配到 `want` 时用名称，否则用 ID。
fn segment_for<T: Copy + PartialEq>(
    segment: Segment,
    id: Id128,
    name: &str,
    candidates: &[(Id128, String, T)],
    want: T,
) -> String {
    let name = nfc(name);
    let encoded = encode_segment(&name);
    let usable = !is_id_like(&name)
        && decode_segment(&encoded).as_deref() == Ok(name.as_str())
        && matches!(pick(segment, &name, candidates), Ok(t) if t == want);
    if usable { encoded } else { id.to_hex() }
}

/// 为条目中的一个字段（或键值对中的一项）生成引用（`spec/secret-refs.md` §5）。生成的引用都按 §3 解析
/// 核对过：指向的正是这个字段（或这一项）。
///
/// # Errors
/// 已锁定、条目或字段不存在时返回错误；键值对中的一项无法唯一表示时（例如同一分区中有名称只差大小写的
/// 字段）返回 [`RefError::Ambiguous`]。
pub fn reference_for(
    vault: &Vault,
    item_id: Id128,
    field_id: Id128,
    kv_key: Option<&str>,
) -> Result<String, RefError> {
    let items = vault.items()?;
    let item = items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or(RefError::NotFound {
            segment: Segment::Item,
            name: item_id.to_hex(),
        })?;
    let vaults: Vec<_> = vault
        .vaults()?
        .into_iter()
        .map(|v| (v.id, v.name, v.id))
        .collect();
    let vault_name = vaults
        .iter()
        .find(|(id, _, _)| *id == item.vault_id)
        .map(|(_, name, _)| name.clone())
        .ok_or(RefError::Failed)?;
    let titles: Vec<_> = items
        .iter()
        .filter(|i| i.vault_id == item.vault_id && i.overview.trashed_at.is_none())
        .map(|i| (i.id, i.overview.title.clone(), i.id))
        .collect();
    let view = vault.item(item_id)?;
    let doc = &view.doc;
    let field = match doc.get(&RecordKey::Field(field_id)) {
        Some(RecordValue::Field(f)) => f,
        _ => {
            return Err(RefError::NotFound {
                segment: Segment::Field,
                name: field_id.to_hex(),
            });
        }
    };
    let kv_index = match (kv_key, &field.data) {
        (Some(key), FieldData::Kv(entries)) => Some(
            entries
                .iter()
                .position(|e| e.key == key)
                .ok_or(RefError::NotFound {
                    segment: Segment::Field,
                    name: key.to_owned(),
                })?,
        ),
        (Some(key), _) => {
            return Err(RefError::NotFound {
                segment: Segment::Field,
                name: key.to_owned(),
            });
        }
        (None, _) => None,
    };
    let section_seg = field.section.map(|s| {
        segment_for(
            Segment::Section,
            s,
            &section_label(doc, Some(s)),
            &sections(doc),
            s,
        )
    });
    // 字段段的候选，按可读性排列：键值对总是带上分区段；字段先试只写字段名，再试带分区段，最后用字段 ID
    let mut paths: Vec<String> = Vec::new();
    match kv_key {
        Some(key) => {
            let key = encode_segment(key);
            paths.push(match &section_seg {
                Some(sec) => format!("{sec}/{key}"),
                None => key,
            });
        }
        None => {
            let label = encode_segment(&nfc(&field.label));
            paths.push(label.clone());
            if let Some(sec) = &section_seg {
                paths.push(format!("{sec}/{label}"));
            }
            paths.push(field_id.to_hex());
        }
    }
    let heads = [
        (
            segment_for(
                Segment::Vault,
                item.vault_id,
                &vault_name,
                &vaults,
                item.vault_id,
            ),
            segment_for(
                Segment::Item,
                item_id,
                &item.overview.title,
                &titles,
                item_id,
            ),
        ),
        (item.vault_id.to_hex(), item_id.to_hex()),
    ];
    let want = Some((field_id, kv_index));
    for (vault_seg, item_seg) in &heads {
        for path in &paths {
            let text = format!("{SCHEME}{vault_seg}/{item_seg}/{path}");
            let Ok(parsed) = SecretRef::parse(&text) else {
                continue;
            };
            if parsed.locate_item(vault).ok() == Some(item_id)
                && parsed.locate_field(doc).ok().and_then(|t| t.identity()) == want
            {
                return Ok(text);
            }
        }
    }
    Err(RefError::Ambiguous {
        segment: Segment::Field,
        name: kv_key.map_or_else(|| field.label.clone(), str::to_owned),
        candidates: vec![field_id.to_hex()],
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests;

#[cfg(test)]
#[path = "review6_secret_refs.rs"]
mod review6_secret_refs;
