// SPDX-License-Identifier: GPL-3.0-or-later（附加 App Store 许可，见仓库根目录 LICENSE）

//! 相似域名：当前网站不是保存过的任何网站，但网址看起来像其中一个（`docs/security.md` §12）。
//!
//! 只比较可注册域名（eTLD+1），三种情形，按把握从高到低：
//! 1. **嵌入**：保存的可注册域名整个出现在当前主机的子域名里，如 `github.com.login-check.example`；
//! 2. **形近**：把容易混淆的字符归一之后完全相同，如 `paypa1.com`、`rnicrosoft.com`、西里尔字母冒充的
//!    `xn--` 域名（先解出 punycode）；
//! 3. **只差一处**：增、删、改一个字符或相邻两个字符对调，如 `glthub.com`、`githubb.com`。
//!
//! 保守之处（宁可不提示）：
//! - 保存的域名的第一个标签少于 4 个字符时不做形近与只差一处的比较（`x.com`、`t.co` 这样的短域名彼此
//!   本来就只差一处）；
//! - 当前网站的可注册域名本身保存过时不提示：用户两个都在用；
//! - 只是公共后缀不同（`google.de`、`github.co` 之于 `.com`）不算：同一个品牌的各国站点很常见，
//!   不同的公司用同一个名字注册不同后缀也很常见。

use crate::registrable_domain;

/// 相似的方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookalikeKind {
    /// 保存的域名出现在当前主机的子域名里。
    Embedded,
    /// 形近，或只差一处。
    Similar,
}

/// 一次相似域名的判断结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookalike {
    /// 保存过的那个可注册域名。
    pub saved: String,
    /// 当前网站的可注册域名。
    pub site: String,
    /// 相似的方式。
    pub kind: LookalikeKind,
}

/// 做形近与只差一处比较时，保存的域名第一个标签的最少字符数。
const MIN_NAME_CHARS: usize = 4;

/// `host`（当前网站的主机，小写、punycode）是否像 `saved_hosts` 中的某一个。有几个都像时取把握最高的，
/// 同样把握时取字典序最小的。
#[must_use]
pub fn lookalike<'a>(
    host: &str,
    saved_hosts: impl IntoIterator<Item = &'a str>,
) -> Option<Lookalike> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let site = registrable_domain(&host)?;
    let mut saved: Vec<String> = saved_hosts
        .into_iter()
        .filter_map(registrable_domain)
        .collect();
    saved.sort_unstable();
    saved.dedup();
    if saved.contains(&site) {
        return None;
    }
    let dotted = format!(".{host}");
    let site_text = to_unicode(&site);
    let site_skeleton = skeleton(&site_text);
    let site_chars: Vec<char> = site_text.chars().collect();
    let mut best: Option<(u8, &String)> = None;
    for s in &saved {
        let rank = if dotted.contains(&format!(".{s}.")) {
            0
        } else {
            let text = to_unicode(s);
            let name_chars = text.split('.').next().map_or(0, |l| l.chars().count());
            if name_chars < MIN_NAME_CHARS || same_name_other_suffix(&site_text, &text) {
                continue;
            }
            if skeleton(&text) == site_skeleton {
                1
            } else if within_one_edit(&site_chars, &text.chars().collect::<Vec<_>>()) {
                2
            } else {
                continue;
            }
        };
        if best.is_none_or(|(r, _)| rank < r) {
            best = Some((rank, s));
        }
    }
    best.map(|(rank, s)| Lookalike {
        saved: s.clone(),
        site,
        kind: if rank == 0 {
            LookalikeKind::Embedded
        } else {
            LookalikeKind::Similar
        },
    })
}

/// 第一个标签相同、只是后面的公共后缀不同。
fn same_name_other_suffix(a: &str, b: &str) -> bool {
    match (a.split_once('.'), b.split_once('.')) {
        (Some((na, sa)), Some((nb, sb))) => na == nb && sa != sb,
        _ => false,
    }
}

/// 把 `xn--` 标签解成 Unicode；解不出的标签保持原样。
fn to_unicode(domain: &str) -> String {
    domain
        .split('.')
        .map(|label| {
            label
                .strip_prefix("xn--")
                .and_then(punycode_decode)
                .unwrap_or_else(|| label.to_owned())
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// 归一容易混淆的写法：其他文字中与拉丁字母同形的字母、`0`/`o`、`1`/`i`/`l`、`rn`/`m`、`vv`/`w`，并去掉连字符。
fn skeleton(domain: &str) -> String {
    let mapped: String = domain
        .chars()
        .filter(|c| *c != '-')
        .map(|c| match c {
            // 西里尔字母
            'а' => 'a',
            'е' => 'e',
            'о' => 'o',
            'р' => 'p',
            'с' => 'c',
            'х' => 'x',
            'у' => 'y',
            'ѕ' => 's',
            'ј' => 'j',
            'һ' => 'h',
            'ԁ' => 'd',
            'і' | 'ӏ' => 'l',
            // 希腊字母
            'ο' => 'o',
            'α' => 'a',
            'ν' => 'v',
            'ι' => 'l',
            // 拉丁字母的变体
            'ɡ' => 'g',
            'ı' | 'ł' => 'l',
            '0' => 'o',
            '1' | 'i' => 'l',
            other => other,
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

/// 两个字符串是否只差一处：增、删、改一个字符，或相邻两个字符对调。相同不算。
fn within_one_edit(a: &[char], b: &[char]) -> bool {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (
        a.get(prefix..).unwrap_or(&[]),
        b.get(prefix..).unwrap_or(&[]),
    );
    let suffix = ra
        .iter()
        .rev()
        .zip(rb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let ma = ra.get(..ra.len().saturating_sub(suffix)).unwrap_or(&[]);
    let mb = rb.get(..rb.len().saturating_sub(suffix)).unwrap_or(&[]);
    match (ma, mb) {
        ([_], []) | ([], [_]) | ([_], [_]) => true,
        ([a0, a1], [b0, b1]) => a0 == b1 && a1 == b0,
        _ => false,
    }
}

/// RFC 3492 的 punycode 解码（一个标签，不含 `xn--` 前缀）。输入不合法时返回 `None`。
fn punycode_decode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    /// 一个标签最多 63 个字节，解出的字符不会更多。
    const MAX_CHARS: usize = 63;

    fn adapt(delta: u32, count: u32, first: bool) -> Option<u32> {
        let mut delta = if first { delta / 700 } else { delta / 2 };
        delta = delta.checked_add(delta.checked_div(count)?)?;
        let mut k = 0u32;
        while delta > ((BASE - T_MIN) * T_MAX) / 2 {
            delta /= BASE - T_MIN;
            k = k.checked_add(BASE)?;
        }
        k.checked_add(((BASE - T_MIN + 1).checked_mul(delta)?).checked_div(delta.checked_add(38)?)?)
    }

    if !input.is_ascii() || input.len() > MAX_CHARS {
        return None;
    }
    let (basic, extended) = input.rsplit_once('-').unwrap_or(("", input));
    let mut output: Vec<char> = basic.chars().collect();
    let mut n = 128u32;
    let mut i = 0u32;
    let mut bias = 72u32;
    let mut digits = extended.bytes().peekable();
    while digits.peek().is_some() {
        let old_i = i;
        let mut weight = 1u32;
        let mut k = BASE;
        loop {
            let digit = match digits.next()? {
                c @ b'a'..=b'z' => u32::from(c.wrapping_sub(b'a')),
                c @ b'A'..=b'Z' => u32::from(c.wrapping_sub(b'A')),
                c @ b'0'..=b'9' => u32::from(c.wrapping_sub(b'0')).checked_add(26)?,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(weight)?)?;
            let t = if k <= bias {
                T_MIN
            } else if k >= bias.checked_add(T_MAX)? {
                T_MAX
            } else {
                k.checked_sub(bias)?
            };
            if digit < t {
                break;
            }
            weight = weight.checked_mul(BASE.checked_sub(t)?)?;
            k = k.checked_add(BASE)?;
        }
        let count = u32::try_from(output.len()).ok()?.checked_add(1)?;
        bias = adapt(i.checked_sub(old_i)?, count, old_i == 0)?;
        n = n.checked_add(i.checked_div(count)?)?;
        i = i.checked_rem(count)?;
        let at = usize::try_from(i).ok()?;
        if at > output.len() || output.len() >= MAX_CHARS {
            return None;
        }
        output.insert(at, char::from_u32(n)?);
        i = i.checked_add(1)?;
    }
    Some(output.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::{Lookalike, LookalikeKind, lookalike, punycode_decode, within_one_edit};

    const SAVED: [&str; 6] = [
        "github.com",
        "www.paypal.com",
        "login.microsoftonline.com",
        "x.com",
        "google.com",
        "mail.sina.com.cn",
    ];

    fn check(host: &str) -> Option<(String, LookalikeKind)> {
        lookalike(host, SAVED).map(|l| (l.saved, l.kind))
    }

    fn similar(saved: &str) -> Option<(String, LookalikeKind)> {
        Some((saved.to_owned(), LookalikeKind::Similar))
    }

    #[test]
    fn one_edit_away() {
        assert_eq!(check("glthub.com"), similar("github.com")); // 改一个字符
        assert_eq!(check("www.githb.com"), similar("github.com")); // 少一个字符
        assert_eq!(check("githubb.com"), similar("github.com")); // 多一个字符
        assert_eq!(check("gihtub.com"), similar("github.com")); // 相邻对调
        assert_eq!(check("github.co"), None); // 只是后缀不同
        assert_eq!(check("sina.com.co"), None); // 公共后缀不同，可注册域名是 com.co 下的 sina
        assert_eq!(check("slna.com.cn"), similar("sina.com.cn"));
    }

    #[test]
    fn confusable_characters() {
        assert_eq!(check("paypa1.com"), similar("paypal.com"));
        assert_eq!(check("pay-pal.com"), similar("paypal.com"));
        assert_eq!(check("g00gle.com"), similar("google.com")); // 两处都不同，归一后相同
        assert_eq!(
            lookalike("rnicrosoft.com", ["microsoft.com"]).map(|l| l.saved),
            Some("microsoft.com".to_owned())
        );
        // 西里尔字母 а 冒充 a：xn--pypal-4ve.com 即 pаypal.com
        assert_eq!(punycode_decode("pypal-4ve").as_deref(), Some("pаypal"));
        assert_eq!(check("xn--pypal-4ve.com"), similar("paypal.com"));
    }

    #[test]
    fn saved_domain_embedded_in_subdomain() {
        let embedded = |s: &str| Some((s.to_owned(), LookalikeKind::Embedded));
        assert_eq!(
            check("github.com.login-check.example"),
            embedded("github.com")
        );
        assert_eq!(
            check("secure.paypal.com.account.example.net"),
            embedded("paypal.com")
        );
        // 短域名不做形近比较，但嵌入照样提示
        assert_eq!(check("x.com.evil.example"), embedded("x.com"));
        // 只是名字里含有，不是完整的域名
        assert_eq!(check("github.community.example"), None);
        assert_eq!(check("notgithub.com.example.org"), None);
    }

    #[test]
    fn result_carries_both_domains() {
        assert_eq!(
            lookalike("www.glthub.com", SAVED),
            Some(Lookalike {
                saved: "github.com".into(),
                site: "glthub.com".into(),
                kind: LookalikeKind::Similar,
            })
        );
    }

    #[test]
    fn does_not_cry_wolf() {
        assert_eq!(check("github.com"), None); // 保存过的网站本身
        assert_eq!(check("gist.github.com"), None);
        assert_eq!(check("example.org"), None);
        assert_eq!(check("google.de"), None); // 只是后缀不同
        assert_eq!(check("google.co.uk"), None);
        assert_eq!(check("y.com"), None); // 短域名之间只差一处很常见
        assert_eq!(check("127.0.0.1"), None);
        assert_eq!(check("localhost"), None);
        assert_eq!(check(""), None);
        // 两个都保存过：用户两个都在用
        assert_eq!(
            lookalike("offices.com", ["office.com", "offices.com"]),
            None
        );
        // 差两处
        assert_eq!(check("gitlab.com"), None);
        assert_eq!(check("githuub1.com"), None);
    }

    #[test]
    fn prefers_the_strongest_match() {
        // 既嵌入 paypal.com，又与 github.com 只差一处：取嵌入
        let l = lookalike("paypal.com.glthub.com", SAVED).unwrap();
        assert_eq!(
            (l.saved.as_str(), l.kind),
            ("paypal.com", LookalikeKind::Embedded)
        );
    }

    #[test]
    fn one_edit_helper() {
        let c = |s: &str| s.chars().collect::<Vec<_>>();
        assert!(within_one_edit(&c("abc"), &c("abd")));
        assert!(within_one_edit(&c("abc"), &c("ab")));
        assert!(within_one_edit(&c("abc"), &c("xabc")));
        assert!(within_one_edit(&c("abcd"), &c("acbd")));
        assert!(!within_one_edit(&c("abc"), &c("abc")));
        assert!(!within_one_edit(&c("abcd"), &c("badc")));
        assert!(!within_one_edit(&c("abc"), &c("a")));
    }

    #[test]
    fn punycode_vectors() {
        // RFC 3492 §7.1 的样例与常见域名
        assert_eq!(punycode_decode("mnchen-3ya").as_deref(), Some("münchen"));
        assert_eq!(punycode_decode("fiqs8s").as_deref(), Some("中国"));
        assert_eq!(punycode_decode("bcher-kva").as_deref(), Some("bücher"));
        assert_eq!(punycode_decode("abc-"), Some("abc".to_owned()));
        assert_eq!(punycode_decode("!!!"), None);
        assert_eq!(punycode_decode("999999999999"), None);
        assert_eq!(punycode_decode(&"a".repeat(64)), None);
    }
}
