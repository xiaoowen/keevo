use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use keevo_core::{FieldKind, Id128, ItemType, Purpose, RecordKey, RecordValue, Vault, url_match};
use keevo_ipc::message::{Candidate, FillData, Lookalike, LookalikeKind};
use keevo_ipc::service::VaultBackend;

/// 把 IPC 状态机的后端接口接到保险库上。只有登录条目、且不在回收站中的条目才会参与匹配。
///
/// 匹配的条目按最近使用排序（最近的在前，没有用过的保持原来的顺序）；排序用的使用记录要先由调用方读入
/// （`Vault::load_usage`），没有读入时不排序。
///
/// 后端只借用保险库（不可变），取用了凭据的条目先记在这里；调用方在借用结束后用 [`record_uses`] 写入使用记录
/// （列表排序的"使用频率""最近使用"）。
pub struct CoreBackend<'a> {
    vault: &'a Vault,
    used: RefCell<Vec<Id128>>,
}

impl<'a> CoreBackend<'a> {
    /// 包装一个保险库。
    #[must_use]
    pub const fn new(vault: &'a Vault) -> Self {
        Self {
            vault,
            used: RefCell::new(Vec::new()),
        }
    }

    /// 这次调用中取用了凭据的条目（同一条目只记一次）。
    #[must_use]
    pub fn take_used(&self) -> Vec<Id128> {
        let mut used = self.used.take();
        used.sort_unstable();
        used.dedup();
        used
    }
}

/// 记下这些条目被使用了一次。写入失败不影响已经完成的取用。
pub(crate) fn record_uses(vault: &mut Vault, items: &[Id128]) {
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return;
    };
    let now = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
    for id in items {
        let _ = vault.record_use(*id, now);
    }
}

/// 网址中的主机（小写，不含用户信息与端口）；保存的网址可以不带协议。
fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if authority.starts_with('[') {
        authority
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

pub(crate) fn parse_id(hex: &str) -> Option<Id128> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(Id128::from_bytes(out))
}

impl VaultBackend for CoreBackend<'_> {
    fn is_locked(&self) -> bool {
        !self.vault.is_unlocked()
    }

    fn unlock_epoch(&self) -> Option<u64> {
        self.vault.unlock_epoch()
    }

    fn candidates(&self, url: &str) -> Vec<Candidate> {
        let Ok(items) = self.vault.items() else {
            return Vec::new();
        };
        let mut hits: Vec<(Option<u64>, Candidate)> = items
            .into_iter()
            .filter(|i| i.overview.item_type == ItemType::Login && i.overview.trashed_at.is_none())
            .filter(|i| {
                i.overview
                    .urls
                    .iter()
                    .any(|saved| url_match::matches(saved, url))
            })
            .map(|i| {
                (
                    self.vault.last_used_ms(i.id),
                    Candidate::new(i.id.to_hex(), i.overview.title, i.overview.subtitle),
                )
            })
            .collect();
        // 稳定排序：最近使用的在前，没有用过的排在后面并保持原来的顺序
        hits.sort_by_key(|(used, _)| std::cmp::Reverse(*used));
        let mut out: Vec<Candidate> = Vec::with_capacity(hits.len());
        for (i, (used, mut c)) in hits.into_iter().enumerate() {
            if i == 0 && used.is_some() {
                c.last_used = Some(true);
            }
            out.push(c);
        }
        out
    }

    fn lookalike(&self, url: &str) -> Option<Lookalike> {
        let host = host_of(url)?;
        let items = self.vault.items().ok()?;
        let saved: Vec<String> = items
            .iter()
            .filter(|i| i.overview.item_type == ItemType::Login && i.overview.trashed_at.is_none())
            .flat_map(|i| i.overview.urls.iter())
            .filter_map(|u| host_of(u))
            .collect();
        let found = keevo_site::lookalike(&host, saved.iter().map(String::as_str))?;
        Some(Lookalike {
            saved: found.saved,
            site: found.site,
            kind: match found.kind {
                keevo_site::LookalikeKind::Embedded => LookalikeKind::Embedded,
                keevo_site::LookalikeKind::Similar => LookalikeKind::Similar,
            },
        })
    }

    fn recent(&self) -> Vec<Candidate> {
        let Ok(items) = self.vault.items() else {
            return Vec::new();
        };
        let mut used: Vec<(u64, Candidate)> = items
            .into_iter()
            .filter(|i| i.overview.item_type == ItemType::Login && i.overview.trashed_at.is_none())
            .filter_map(|i| {
                Some((
                    self.vault.last_used_ms(i.id)?,
                    Candidate::new(i.id.to_hex(), i.overview.title, i.overview.subtitle),
                ))
            })
            .collect();
        used.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        used.into_iter().map(|(_, c)| c).collect()
    }

    fn item_matches(&self, item_id: &str, url: &str) -> Option<bool> {
        let id = parse_id(item_id)?;
        let items = self.vault.items().ok()?;
        let item = items.into_iter().find(|i| i.id == id)?;
        Some(
            item.overview.item_type == ItemType::Login
                && item.overview.trashed_at.is_none()
                && item
                    .overview
                    .urls
                    .iter()
                    .any(|saved| url_match::matches(saved, url)),
        )
    }

    fn search(&self, query: &str) -> Vec<Candidate> {
        let Ok(items) = self.vault.items() else {
            return Vec::new();
        };
        let q = query.to_lowercase();
        let host = |u: &str| {
            let rest = u.split_once("://").map_or(u, |(_, r)| r);
            rest.split(['/', '?', '#'])
                .next()
                .unwrap_or("")
                .to_lowercase()
        };
        // 标题以搜索词开头的排在前面，其次是标题、用户名或网站中含有搜索词的；同一级按标题排序
        let mut hits: Vec<(u8, Candidate)> = items
            .into_iter()
            .filter(|i| i.overview.trashed_at.is_none())
            .filter_map(|i| {
                let title = i.overview.title.to_lowercase();
                let rank = if title.starts_with(&q) {
                    0
                } else if title.contains(&q)
                    || i.overview.subtitle.to_lowercase().contains(&q)
                    || i.overview.urls.iter().any(|u| host(u).contains(&q))
                {
                    1
                } else {
                    return None;
                };
                Some((
                    rank,
                    Candidate::new(i.id.to_hex(), i.overview.title, i.overview.subtitle),
                ))
            })
            .collect();
        hits.sort_by_cached_key(|(rank, c)| (*rank, c.title.to_lowercase()));
        hits.into_iter().map(|(_, c)| c).collect()
    }

    fn touch_id(&self) -> bool {
        self.vault.touch_id_enabled() && matches!(self.vault.password_reason(), Ok(None))
    }

    fn describe(&self, item_id: &str) -> Option<(String, String)> {
        let id = parse_id(item_id)?;
        let item = self.vault.items().ok()?.into_iter().find(|i| i.id == id)?;
        Some((item.overview.title, item.overview.subtitle))
    }

    fn fill(&self, item_id: &str) -> Option<FillData> {
        let id = parse_id(item_id)?;
        let view = self.vault.item(id).ok()?;
        let text_with = |purpose: Purpose| {
            view.doc
                .records
                .iter()
                .find_map(|(k, v)| match (k, &v.value) {
                    (RecordKey::Field(_), Some(RecordValue::Field(f)))
                        if f.purpose == Some(purpose) =>
                    {
                        f.text().map(str::to_owned)
                    }
                    _ => None,
                })
        };
        // 第一个一次性密码字段的当前验证码；生成失败（如 otpauth 无效）时不带
        let totp = view
            .doc
            .records
            .iter()
            .find_map(|(k, v)| match (k, &v.value) {
                (RecordKey::Field(field_id), Some(RecordValue::Field(f)))
                    if matches!(f.kind, FieldKind::Totp) =>
                {
                    Some(*field_id)
                }
                _ => None,
            })
            .and_then(|field_id| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
                let ms = u64::try_from(now.as_millis()).ok()?;
                self.vault.otp_code(id, field_id, ms).ok()
            })
            .map(|c| c.code.as_str().to_owned());
        let data = FillData {
            username: text_with(Purpose::Username).unwrap_or_default(),
            password: text_with(Purpose::Password)?,
            totp,
        };
        self.used.borrow_mut().push(id);
        Some(data)
    }
}
