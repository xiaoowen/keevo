//! SSH 密钥：公钥的线上编码（blob）、公钥行与指纹、OpenSSH 私钥格式（`openssh-key-v1`）。
//!
//! 格式依据 OpenSSH 的 `PROTOCOL.key`、RFC 8709（Ed25519）、RFC 5656（ECDSA）、RFC 4253 与 RFC 8332（RSA）、
//! RFC 8410（PKCS#8 中的 Ed25519）。支持 Ed25519、ECDSA P-256 与 2048–8192 位的 RSA（`spec/ssh-agent.md` §3）；
//! 其他算法解析为 [`KeyError::Unsupported`]，由界面说明原因。
//!
//! 导入时接受：未加密或以 `aes*-ctr` + bcrypt 口令保护的 OpenSSH 私钥；未加密的 PKCS#8 PEM（Ed25519）。
//! RSA 与 ECDSA 的 PEM 说明怎样转换为 OpenSSH 格式。写出时只写未加密的 OpenSSH 格式（私钥由保险库加密保存）。

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use keevo_crypto::{
    CryptoError, ED25519_PUBLIC_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN, Ed25519SigningKey,
    OPENSSH_CIPHER_BLOCK, OPENSSH_CIPHERS, P256_POINT_LEN, P256_SCALAR_LEN, P256SigningKey,
    RSA_MAX_BITS, RSA_MIN_BITS, RsaHash, RsaSigningKey, ed25519_verify, openssh_decrypt,
    p256_point_valid, p256_verify_sha256, random_below, rsa_verify, sha256,
};
use zeroize::Zeroizing;

use crate::wire::{Reader, WireError, Writer};

/// Ed25519 的算法名。
pub const ED25519: &str = "ssh-ed25519";
/// ECDSA P-256 的算法名（RFC 5656）。
pub const ECDSA_P256: &str = "ecdsa-sha2-nistp256";
/// ECDSA P-256 的曲线标识。
const NISTP256: &[u8] = b"nistp256";
/// RSA 的密钥类型名（RFC 4253）。签名只用 [`RSA_SHA2_256`] 与 [`RSA_SHA2_512`]。
pub const RSA: &str = "ssh-rsa";
/// RSA PKCS#1 v1.5 + SHA-256 的签名算法名（RFC 8332）。
pub const RSA_SHA2_256: &str = "rsa-sha2-256";
/// RSA PKCS#1 v1.5 + SHA-512 的签名算法名（RFC 8332）。
pub const RSA_SHA2_512: &str = "rsa-sha2-512";
/// 签名请求的标志：RSA 用 SHA-256（draft-miller-ssh-agent §4.5.1）。
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
/// 签名请求的标志：RSA 用 SHA-512。
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";
/// 未加密时私钥段按 8 字节对齐（OpenSSH 的 `none` 密码的块大小）。
const BLOCK: usize = 8;
/// 私钥文本的长度上限：远大于任何真实的私钥（8192 位的 RSA 约 6.5 KiB），防止巨大的输入。
pub const MAX_PRIVATE_KEY_TEXT: usize = 64 * 1024;

/// 密钥解析错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyError {
    /// 不是 OpenSSH 私钥格式。
    NotOpenSsh,
    /// PEM 格式（加密的 PEM，或 RSA、ECDSA 的 PEM）：需要先用 `ssh-keygen -p` 转换为 OpenSSH 格式
    /// （可以保留口令）。
    Pem,
    /// 私钥有口令保护，需要提供口令。
    Encrypted,
    /// 口令不对。
    WrongPassphrase,
    /// 不支持的加密方式（例如 `aes256-gcm@openssh.com`）：需要先用 `ssh-keygen -p -Z aes256-ctr` 转换。
    UnsupportedCipher(String),
    /// 不支持的算法。
    Unsupported(String),
    /// RSA 模数的位数不在 2048–8192 之间。
    RsaSize(u32),
    /// 结构错误。
    Malformed,
}

impl KeyError {
    /// 稳定的错误码（供界面翻译）。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotOpenSsh => "not_openssh",
            Self::Pem => "pem",
            Self::Encrypted => "encrypted",
            Self::WrongPassphrase => "wrong_passphrase",
            Self::UnsupportedCipher(_) => "cipher",
            Self::Unsupported(_) => "unsupported",
            Self::RsaSize(_) => "rsa_size",
            Self::Malformed => "malformed",
        }
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(alg) => write!(f, "unsupported key type: {alg}"),
            Self::UnsupportedCipher(c) => write!(f, "unsupported cipher: {c}"),
            Self::RsaSize(bits) => write!(f, "unsupported RSA key size: {bits} bits"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for KeyError {}

impl From<WireError> for KeyError {
    fn from(_: WireError) -> Self {
        Self::Malformed
    }
}

/// 大端整数的位数（去掉开头的零）。
fn bit_len(v: &[u8]) -> u32 {
    let start = v.iter().position(|&b| b != 0).unwrap_or(v.len());
    let v = v.get(start..).unwrap_or_default();
    let Some(&first) = v.first() else {
        return 0;
    };
    let len = u32::try_from(v.len()).unwrap_or(u32::MAX);
    len.saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(8u32.saturating_sub(first.leading_zeros()))
}

/// 把不超过 `N` 字节的大端整数左侧补零到 `N` 字节；更长时为 `None`。
fn left_pad<const N: usize>(v: &[u8]) -> Option<Zeroizing<[u8; N]>> {
    let start = N.checked_sub(v.len())?;
    let mut out = Zeroizing::new([0u8; N]);
    out.get_mut(start..)?.copy_from_slice(v);
    Some(out)
}

/// 公钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// Ed25519。
    Ed25519([u8; ED25519_PUBLIC_LEN]),
    /// ECDSA P-256：未压缩的点（`0x04 ‖ x ‖ y`）。
    EcdsaP256([u8; P256_POINT_LEN]),
    /// RSA：公开指数与模数（大端，不带开头的零）。
    Rsa {
        /// 公开指数。
        e: Vec<u8>,
        /// 模数。
        n: Vec<u8>,
    },
}

impl PublicKey {
    /// 由线上编码（blob）解析。
    ///
    /// # Errors
    /// 算法不支持返回 [`KeyError::Unsupported`]；结构错误、不在曲线上的点返回 [`KeyError::Malformed`]。
    pub fn from_blob(blob: &[u8]) -> Result<Self, KeyError> {
        let mut r = Reader::new(blob);
        let alg = r.string()?;
        let key = match alg {
            a if a == ED25519.as_bytes() => {
                Self::Ed25519(r.string()?.try_into().map_err(|_| KeyError::Malformed)?)
            }
            a if a == ECDSA_P256.as_bytes() => {
                if r.string()? != NISTP256 {
                    return Err(KeyError::Malformed);
                }
                let point: [u8; P256_POINT_LEN] =
                    r.string()?.try_into().map_err(|_| KeyError::Malformed)?;
                // 只接受未压缩的点（OpenSSH 只写这种），并且必须在曲线上
                if point.first() != Some(&0x04) || !p256_point_valid(&point) {
                    return Err(KeyError::Malformed);
                }
                Self::EcdsaP256(point)
            }
            a if a == RSA.as_bytes() => {
                let e = r.mpint()?.to_vec();
                let n = r.mpint()?.to_vec();
                if e.is_empty() || n.is_empty() {
                    return Err(KeyError::Malformed);
                }
                Self::Rsa { e, n }
            }
            other => {
                return Err(KeyError::Unsupported(
                    String::from_utf8_lossy(other).into_owned(),
                ));
            }
        };
        r.finish()?;
        Ok(key)
    }

    /// 密钥类型名（公钥行与 blob 中的名字）。
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => ED25519,
            Self::EcdsaP256(_) => ECDSA_P256,
            Self::Rsa { .. } => RSA,
        }
    }

    /// 给人看的算法名：`Ed25519`、`ECDSA P-256`、`RSA 3072`。
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Ed25519(_) => "Ed25519".to_owned(),
            Self::EcdsaP256(_) => "ECDSA P-256".to_owned(),
            Self::Rsa { n, .. } => format!("RSA {}", bit_len(n)),
        }
    }

    /// 线上编码（blob）。
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Self::Ed25519(k) => w.string(ED25519.as_bytes()).string(k),
            Self::EcdsaP256(q) => w.string(ECDSA_P256.as_bytes()).string(NISTP256).string(q),
            Self::Rsa { e, n } => w.string(RSA.as_bytes()).mpint(e).mpint(n),
        };
        w.into_inner()
    }

    /// SHA-256 指纹，与 `ssh-keygen -l` 相同：`SHA256:` + 不带填充的 Base64。
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_blob(&self.blob())
    }

    /// `authorized_keys` 格式的公钥行：`ssh-ed25519 AAAA… 注释`。
    #[must_use]
    pub fn to_line(&self, comment: &str) -> String {
        let mut line = format!("{} {}", self.algorithm(), STANDARD.encode(self.blob()));
        let comment = comment.trim();
        if !comment.is_empty() {
            line.push(' ');
            // 公钥行中不能有换行
            line.push_str(&comment.replace(['\n', '\r'], " "));
        }
        line
    }

    /// 解析公钥行（`算法 Base64 [注释]`）。
    ///
    /// # Errors
    /// 格式错误或算法不支持时返回错误。
    pub fn parse_line(line: &str) -> Result<(Self, String), KeyError> {
        let mut parts = line.trim().splitn(3, char::is_whitespace);
        let alg = parts.next().ok_or(KeyError::Malformed)?;
        let b64 = parts.next().ok_or(KeyError::Malformed)?;
        let comment = parts.next().unwrap_or("").trim().to_owned();
        let blob = STANDARD.decode(b64).map_err(|_| KeyError::Malformed)?;
        let key = Self::from_blob(&blob)?;
        if key.algorithm() != alg {
            return Err(KeyError::Malformed);
        }
        Ok((key, comment))
    }

    /// 验证签名 blob（`string 算法` + `string 签名`）是否为本公钥对 `data` 的签名。RSA 只接受
    /// `rsa-sha2-256` 与 `rsa-sha2-512`，不接受 SHA-1 的 `ssh-rsa`。
    #[must_use]
    pub fn verify(&self, data: &[u8], signature_blob: &[u8]) -> bool {
        let mut r = Reader::new(signature_blob);
        let (Ok(alg), Ok(sig)) = (r.string(), r.string()) else {
            return false;
        };
        if r.finish().is_err() {
            return false;
        }
        match self {
            Self::Ed25519(k) => {
                let Ok(sig) = <[u8; ED25519_SIGNATURE_LEN]>::try_from(sig) else {
                    return false;
                };
                alg == ED25519.as_bytes() && ed25519_verify(k, data, &sig)
            }
            Self::EcdsaP256(q) => {
                // 签名：mpint r、mpint s（RFC 5656 §3.1.2）
                let mut s = Reader::new(sig);
                let (Ok(sig_r), Ok(sig_s)) = (s.mpint(), s.mpint()) else {
                    return false;
                };
                let (Some(sig_r), Some(sig_s)) = (
                    left_pad::<P256_SCALAR_LEN>(sig_r),
                    left_pad::<P256_SCALAR_LEN>(sig_s),
                ) else {
                    return false;
                };
                alg == ECDSA_P256.as_bytes()
                    && s.finish().is_ok()
                    && p256_verify_sha256(q, data, &sig_r, &sig_s)
            }
            Self::Rsa { e, n } => {
                let hash = match alg {
                    a if a == RSA_SHA2_256.as_bytes() => RsaHash::Sha256,
                    a if a == RSA_SHA2_512.as_bytes() => RsaHash::Sha512,
                    _ => return false,
                };
                rsa_verify(n, e, hash, data, sig)
            }
        }
    }
}

/// 任意公钥 blob 的 SHA-256 指纹（包括不支持的算法，例如 session-bind 中的 ECDSA P-384 主机密钥）。
#[must_use]
pub fn fingerprint_blob(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(sha256(blob)))
}

enum Secret {
    Ed25519(Ed25519SigningKey),
    EcdsaP256(P256SigningKey),
    Rsa(RsaSigningKey),
}

/// 私钥。不实现 `Clone`、`Debug`；释放时清零。
pub struct PrivateKey {
    key: Secret,
    comment: String,
}

impl PrivateKey {
    /// 生成新的 Ed25519 私钥。
    ///
    /// # Errors
    /// 随机数生成器不可用时返回 [`KeyError::Malformed`]（不会在正常系统上发生）。
    pub fn generate_ed25519(comment: &str) -> Result<Self, KeyError> {
        Ok(Self {
            key: Secret::Ed25519(Ed25519SigningKey::generate().map_err(|_| KeyError::Malformed)?),
            comment: comment.to_owned(),
        })
    }

    /// 公钥。
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        match &self.key {
            Secret::Ed25519(k) => PublicKey::Ed25519(k.public_key()),
            Secret::EcdsaP256(k) => PublicKey::EcdsaP256(k.public_point()),
            Secret::Rsa(k) => PublicKey::Rsa {
                e: k.exponent(),
                n: k.modulus(),
            },
        }
    }

    /// 私钥中记录的注释。
    #[must_use]
    pub fn comment(&self) -> &str {
        &self.comment
    }

    /// 签名，返回签名 blob（`string 算法` + `string 签名`）。`flags` 是 agent 签名请求中的标志，只对 RSA 有意义：
    /// [`SSH_AGENT_RSA_SHA2_256`] 用 `rsa-sha2-256`，否则 [`SSH_AGENT_RSA_SHA2_512`] 用 `rsa-sha2-512`
    /// （与 OpenSSH 的 ssh-agent 相同的优先顺序）。
    ///
    /// 返回 `None`：RSA 的请求两个标志都没有（要求 SHA-1 的 `ssh-rsa`，不提供），或者随机数不可用。
    #[must_use]
    pub fn sign(&self, data: &[u8], flags: u32) -> Option<Vec<u8>> {
        let mut w = Writer::new();
        match &self.key {
            Secret::Ed25519(k) => {
                w.string(ED25519.as_bytes()).string(&k.sign(data));
            }
            Secret::EcdsaP256(k) => {
                let (r, s) = k.sign_sha256(data);
                let mut inner = Writer::new();
                inner.mpint(&r).mpint(&s);
                w.string(ECDSA_P256.as_bytes()).string(&inner.into_inner());
            }
            Secret::Rsa(k) => {
                let (name, hash) = if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                    (RSA_SHA2_256, RsaHash::Sha256)
                } else if flags & SSH_AGENT_RSA_SHA2_512 != 0 {
                    (RSA_SHA2_512, RsaHash::Sha512)
                } else {
                    return None;
                };
                let sig = k.sign(hash, data).ok()?;
                w.string(name.as_bytes()).string(&sig);
            }
        }
        Some(w.into_inner())
    }

    /// 解析私钥文本（未加密）。有口令保护时返回 [`KeyError::Encrypted`]。
    ///
    /// # Errors
    /// 见 [`PrivateKey::parse_with_passphrase`]。
    pub fn parse(text: &str) -> Result<Self, KeyError> {
        Self::parse_with_passphrase(text, None)
    }

    /// 解析私钥文本：OpenSSH 格式（可以有口令保护），或未加密的 PKCS#8 PEM（Ed25519）。
    ///
    /// # Errors
    /// - 不是私钥：[`KeyError::NotOpenSsh`]；PEM（加密的，或 RSA、ECDSA 的）：[`KeyError::Pem`]；
    /// - 算法不支持：[`KeyError::Unsupported`]；RSA 的位数不在范围内：[`KeyError::RsaSize`]（都不需要口令就能判断）；
    ///   加密方式不支持：[`KeyError::UnsupportedCipher`]；
    /// - 需要口令而没有给出：[`KeyError::Encrypted`]；口令不对：[`KeyError::WrongPassphrase`]；
    /// - 结构错误、公私钥不一致：[`KeyError::Malformed`]。
    pub fn parse_with_passphrase(text: &str, passphrase: Option<&str>) -> Result<Self, KeyError> {
        if text.len() > MAX_PRIVATE_KEY_TEXT {
            return Err(KeyError::Malformed);
        }
        let text = text.trim();
        if text.starts_with("-----BEGIN ") && !text.starts_with(BEGIN) {
            return parse_pem(text);
        }
        let bytes = pem_body(text, BEGIN, END)?;
        let rest = bytes.strip_prefix(MAGIC).ok_or(KeyError::NotOpenSsh)?;
        let mut r = Reader::new(rest);
        let cipher = r.string()?;
        let kdf = r.string()?;
        let kdf_options = r.string()?;
        let encrypted = match (cipher, kdf) {
            (b"none", b"none") => false,
            (_, b"bcrypt") if cipher != b"none" => true,
            _ => return Err(KeyError::Malformed),
        };
        if r.u32()? != 1 {
            // 一个文件中有多把密钥：ssh-keygen 不会这样写
            return Err(KeyError::Malformed);
        }
        let public_blob = r.string()?;
        let private = r.string()?;
        // 先判断算法与 RSA 的位数（公钥在加密范围之外）：不支持的密钥不必先要口令，也给出原因而不是笼统的结构错误
        let public = PublicKey::from_blob(public_blob)?;
        if let PublicKey::Rsa { n, .. } = &public {
            let bits = bit_len(n);
            if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                return Err(KeyError::RsaSize(bits));
            }
        }
        if !encrypted {
            r.finish()?;
            return parse_private(private, &public, BLOCK, false);
        }
        let cipher = String::from_utf8_lossy(cipher).into_owned();
        if !OPENSSH_CIPHERS.contains(&cipher.as_str()) {
            // 带认证的加密方式在私钥段之后还有认证标签，这里不再往下解析
            return Err(KeyError::UnsupportedCipher(cipher));
        }
        r.finish()?;
        let passphrase = passphrase
            .filter(|p| !p.is_empty())
            .ok_or(KeyError::Encrypted)?;
        let mut o = Reader::new(kdf_options);
        let salt = o.string()?;
        let rounds = o.u32()?;
        o.finish()?;
        let mut plain = Zeroizing::new(private.to_vec());
        openssh_decrypt(&cipher, passphrase.as_bytes(), salt, rounds, &mut plain).map_err(|e| {
            match e {
                CryptoError::EmptyPassword => KeyError::Encrypted,
                _ => KeyError::Malformed,
            }
        })?;
        parse_private(&plain, &public, OPENSSH_CIPHER_BLOCK, true)
    }

    /// 设置注释（例如 PKCS#8 没有注释时，用条目标题）。
    pub fn set_comment(&mut self, comment: &str) {
        comment.clone_into(&mut self.comment);
    }

    /// 编码为 OpenSSH 私钥文本（未加密），与 `ssh-keygen -N ''` 的输出格式相同。
    ///
    /// # Errors
    /// 随机数生成器不可用时返回 [`KeyError::Malformed`]（不会在正常系统上发生）。
    pub fn to_openssh(&self) -> Result<Zeroizing<String>, KeyError> {
        let public = self.public_key();
        let check = random_below(u32::MAX).map_err(|_| KeyError::Malformed)?;

        let mut p = Writer::new();
        p.u32(check).u32(check);
        match &self.key {
            Secret::Ed25519(k) => {
                let pk = k.public_key();
                let mut secret = Zeroizing::new(Vec::with_capacity(ED25519_SEED_LEN * 2));
                secret.extend_from_slice(k.seed().as_ref());
                secret.extend_from_slice(&pk);
                p.string(ED25519.as_bytes()).string(&pk).string(&secret);
            }
            Secret::EcdsaP256(k) => {
                p.string(ECDSA_P256.as_bytes())
                    .string(NISTP256)
                    .string(&k.public_point())
                    .mpint(k.scalar().as_ref());
            }
            Secret::Rsa(k) => {
                let [d, iqmp, prime_p, prime_q] =
                    k.private_parts().map_err(|_| KeyError::Malformed)?;
                p.string(RSA.as_bytes())
                    .mpint(&k.modulus())
                    .mpint(&k.exponent())
                    .mpint(&d)
                    .mpint(&iqmp)
                    .mpint(&prime_p)
                    .mpint(&prime_q);
            }
        }
        p.string(self.comment.as_bytes());
        let mut pad = 1u8;
        while !p.len().is_multiple_of(BLOCK) {
            p.u8(pad);
            pad = pad.wrapping_add(1);
        }
        let private = Zeroizing::new(p.into_inner());

        let mut w = Writer::new();
        w.raw(MAGIC)
            .string(b"none")
            .string(b"none")
            .string(b"")
            .u32(1)
            .string(&public.blob())
            .string(&private);
        let bytes = Zeroizing::new(w.into_inner());
        let b64 = Zeroizing::new(STANDARD.encode(bytes.as_slice()));
        let mut out = Zeroizing::new(String::with_capacity(b64.len().saturating_add(80)));
        out.push_str(BEGIN);
        out.push('\n');
        // OpenSSH 每行 70 个字符
        for chunk in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(chunk).map_err(|_| KeyError::Malformed)?);
            out.push('\n');
        }
        out.push_str(END);
        out.push('\n');
        Ok(out)
    }
}

/// 取出 PEM 包装中的 Base64 内容并解码。
fn pem_body(text: &str, begin: &str, end: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let body = text
        .strip_prefix(begin)
        .and_then(|t| t.strip_suffix(end))
        .ok_or(KeyError::NotOpenSsh)?;
    let b64: Zeroizing<String> =
        Zeroizing::new(body.chars().filter(|c| !c.is_whitespace()).collect());
    Ok(Zeroizing::new(
        STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| KeyError::Malformed)?,
    ))
}

/// 私钥段（未加密或已解密）：两个校验数、算法与私钥、注释、填充。`encrypted` 时校验数不一致说明口令不对。
/// 私钥必须与段外的公钥一致，否则是伪造或损坏的文件。
fn parse_private(
    private: &[u8],
    public: &PublicKey,
    block: usize,
    encrypted: bool,
) -> Result<PrivateKey, KeyError> {
    let mut p = Reader::new(private);
    let check1 = p.u32()?;
    let check2 = p.u32()?;
    if check1 != check2 {
        return Err(if encrypted {
            KeyError::WrongPassphrase
        } else {
            KeyError::Malformed
        });
    }
    let alg = p.string()?;
    if alg != public.algorithm().as_bytes() {
        return Err(KeyError::Malformed);
    }
    let key = match public {
        PublicKey::Ed25519(pk) => {
            let embedded: [u8; ED25519_PUBLIC_LEN] =
                p.string()?.try_into().map_err(|_| KeyError::Malformed)?;
            let sk = p.string()?;
            // Ed25519 私钥字段是 种子 ‖ 公钥（64 字节）
            let (seed, embedded_pk) = sk
                .split_at_checked(ED25519_SEED_LEN)
                .ok_or(KeyError::Malformed)?;
            if embedded_pk != pk || &embedded != pk {
                return Err(KeyError::Malformed);
            }
            Secret::Ed25519(ed25519_from_seed(seed, pk)?)
        }
        PublicKey::EcdsaP256(q) => {
            if p.string()? != NISTP256 || p.string()? != q.as_slice() {
                return Err(KeyError::Malformed);
            }
            let d = left_pad::<P256_SCALAR_LEN>(p.mpint()?).ok_or(KeyError::Malformed)?;
            let key = P256SigningKey::from_scalar(&d).map_err(|_| KeyError::Malformed)?;
            if &key.public_point() != q {
                return Err(KeyError::Malformed);
            }
            Secret::EcdsaP256(key)
        }
        PublicKey::Rsa { e, n } => {
            // n、e、d、iqmp、p、q（OpenSSH 的私钥段）
            let (key_n, key_e) = (p.mpint()?, p.mpint()?);
            let d = Zeroizing::new(p.mpint()?.to_vec());
            let iqmp = Zeroizing::new(p.mpint()?.to_vec());
            let prime_p = Zeroizing::new(p.mpint()?.to_vec());
            let prime_q = Zeroizing::new(p.mpint()?.to_vec());
            if key_n != n.as_slice() || key_e != e.as_slice() {
                return Err(KeyError::Malformed);
            }
            let key =
                RsaSigningKey::from_components(n, e, &d, &prime_p, &prime_q).map_err(|err| {
                    match err {
                        CryptoError::UnsupportedAlgorithm => KeyError::RsaSize(bit_len(n)),
                        _ => KeyError::Malformed,
                    }
                })?;
            // iqmp 不参与签名（由 p、q 重新计算），但不一致说明文件被改动过
            let parts = key.private_parts().map_err(|_| KeyError::Malformed)?;
            if parts.get(1).map(|v| v.as_slice()) != Some(iqmp.as_slice()) {
                return Err(KeyError::Malformed);
            }
            Secret::Rsa(key)
        }
    };
    let comment = String::from_utf8_lossy(p.string()?).into_owned();
    // 填充：1, 2, 3, …，补齐到块大小
    let padding = p.remaining();
    if padding.len() >= block
        || padding
            .iter()
            .zip(1u8..)
            .any(|(&byte, expected)| byte != expected)
    {
        return Err(KeyError::Malformed);
    }
    Ok(PrivateKey { key, comment })
}

/// 由种子恢复 Ed25519 私钥，并核对与公钥一致。
fn ed25519_from_seed(
    seed: &[u8],
    expected_public: &[u8; 32],
) -> Result<Ed25519SigningKey, KeyError> {
    let mut seed_arr = Zeroizing::new([0u8; ED25519_SEED_LEN]);
    seed_arr.copy_from_slice(seed.get(..ED25519_SEED_LEN).ok_or(KeyError::Malformed)?);
    let key = Ed25519SigningKey::from_seed(seed_arr);
    if &key.public_key() != expected_public {
        return Err(KeyError::Malformed);
    }
    Ok(key)
}

/// RFC 8410 的 PKCS#8 v1（`OneAsymmetricKey` 版本 0）中 Ed25519 私钥的固定前缀，之后是 32 字节种子。
const PKCS8_ED25519_V1: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
/// 版本 1（带公钥）的前缀；种子之后是 `[1] BIT STRING` 形式的公钥。
const PKCS8_ED25519_V2: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PKCS8_V2_PUBLIC: [u8; 3] = [0x81, 0x21, 0x00];
/// 算法标识（DER 编码的 OID），用于说明 RSA 与 ECDSA 的 PKCS#8。
const OID_RSA: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
];
const OID_EC: [u8; 9] = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// PEM 格式的私钥：只直接接受未加密的 PKCS#8（Ed25519）。RSA 与 ECDSA 的 PEM（PKCS#1、SEC1 或 PKCS#8）
/// 说明转换为 OpenSSH 格式的方法（[`KeyError::Pem`]）；DSA 不支持。
fn parse_pem(text: &str) -> Result<PrivateKey, KeyError> {
    let label = text
        .strip_prefix("-----BEGIN ")
        .and_then(|t| t.split_once("-----"))
        .map_or("", |(label, _)| label);
    match label {
        "PRIVATE KEY" => {}
        "ENCRYPTED PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
            return Err(KeyError::Pem);
        }
        "DSA PRIVATE KEY" => return Err(KeyError::Unsupported("ssh-dss".into())),
        _ => return Err(KeyError::NotOpenSsh),
    }
    let der = pem_body(
        text,
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
    )?;
    let contains = |needle: &[u8]| der.windows(needle.len()).any(|w| w == needle);
    if der.len() == 48 && der.starts_with(&PKCS8_ED25519_V1) {
        // v1 不带公钥，没有可核对的
        let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
        seed.copy_from_slice(der.get(16..48).ok_or(KeyError::Malformed)?);
        return Ok(PrivateKey {
            key: Secret::Ed25519(Ed25519SigningKey::from_seed(seed)),
            comment: String::new(),
        });
    }
    if der.len() == 83 && der.starts_with(&PKCS8_ED25519_V2) {
        let seed = der.get(16..48).ok_or(KeyError::Malformed)?;
        if der.get(48..51) != Some(&PKCS8_V2_PUBLIC[..]) {
            return Err(KeyError::Malformed);
        }
        let pk: [u8; 32] = der
            .get(51..83)
            .and_then(|b| b.try_into().ok())
            .ok_or(KeyError::Malformed)?;
        return Ok(PrivateKey {
            key: Secret::Ed25519(ed25519_from_seed(seed, &pk)?),
            comment: String::new(),
        });
    }
    if contains(&OID_RSA) || contains(&OID_EC) {
        return Err(KeyError::Pem);
    }
    Err(KeyError::Malformed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// 由 `ssh-keygen -q -t ed25519 -N '' -C test@keevo` 生成（仅用于测试，不对应任何真实账户）。
    const SSH_KEYGEN_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCEINkisk/PQal8sdhMm95ScnaOrT06e7/sQx8InucktwAAAJDcsvP33LLz
9wAAAAtzc2gtZWQyNTUxOQAAACCEINkisk/PQal8sdhMm95ScnaOrT06e7/sQx8Inucktw
AAAEBjyq8TKb7fOKhypCbR67h4HweHfOoFSjYrXbKFS5kj3YQg2SKyT89BqXyx2Eyb3lJy
do6tPTp7v+xDHwie5yS3AAAACnRlc3RAa2Vldm8BAgM=
-----END OPENSSH PRIVATE KEY-----
";
    /// 同一把密钥的 `.pub` 文件与 `ssh-keygen -lf` 的指纹。
    const SSH_KEYGEN_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIQg2SKyT89BqXyx2Eyb3lJydo6tPTp7v+xDHwie5yS3 test@keevo";
    const SSH_KEYGEN_FINGERPRINT: &str = "SHA256:7c8GBuOAt2qcDj3Pik3RNArB+fLS3hcl/jaWXEu0Xq0";

    #[test]
    fn generated_keys_round_trip() {
        let key = PrivateKey::generate_ed25519("me@mac").unwrap();
        let text = key.to_openssh().unwrap();
        let again = PrivateKey::parse(&text).unwrap();
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(again.comment(), "me@mac");
        let sig = again.sign(b"data", 0).unwrap();
        assert!(key.public_key().verify(b"data", &sig));
        assert!(!key.public_key().verify(b"other", &sig));
        let line = key.public_key().to_line("me@mac");
        let (parsed, comment) = PublicKey::parse_line(&line).unwrap();
        assert_eq!(parsed, key.public_key());
        assert_eq!(comment, "me@mac");
        assert!(key.public_key().fingerprint().starts_with("SHA256:"));
    }

    #[test]
    fn parses_ssh_keygen_output() {
        let key = PrivateKey::parse(SSH_KEYGEN_KEY).unwrap();
        assert_eq!(key.comment(), "test@keevo");
        assert_eq!(key.public_key().to_line("test@keevo"), SSH_KEYGEN_PUB);
        assert_eq!(key.public_key().fingerprint(), SSH_KEYGEN_FINGERPRINT);
        let sig = key.sign(b"x", 0).unwrap();
        assert!(key.public_key().verify(b"x", &sig));
        // 重新编码后除了随机的校验数，其余与 ssh-keygen 的输出相同：能被再次解析为同一把密钥
        let again = PrivateKey::parse(&key.to_openssh().unwrap()).unwrap();
        assert_eq!(again.public_key(), key.public_key());
    }

    #[test]
    fn rejects_other_formats() {
        assert_eq!(
            PrivateKey::parse(
                "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----"
            )
            .err(),
            Some(KeyError::Pem)
        );
        assert_eq!(
            PrivateKey::parse(
                "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----"
            )
            .err(),
            Some(KeyError::Unsupported("ssh-dss".into()))
        );
        assert_eq!(
            PrivateKey::parse("ssh-ed25519 AAAA").err(),
            Some(KeyError::NotOpenSsh)
        );
        let mut text = PrivateKey::generate_ed25519("")
            .unwrap()
            .to_openssh()
            .unwrap()
            .to_string();
        text = text.replace(
            "BEGIN OPENSSH PRIVATE KEY-----\n",
            "BEGIN OPENSSH PRIVATE KEY-----\nAAAA",
        );
        assert!(PrivateKey::parse(&text).is_err());
    }

    const PASSPHRASE: &str = "correct horse";

    /// 由 ssh-keygen 生成的有口令保护的私钥（`testdata/README.md`）：三种 AES-CTR 都能用口令解开，
    /// 得到与 `.pub` 相同的公钥；没有口令、口令不对时分别说明。
    #[test]
    fn decrypts_passphrase_protected_keys() {
        for (text, pub_line, comment) in [
            (
                include_str!("testdata/ed25519-aes256-ctr"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO9fhNi5eNgkx390VfLRbowBEnQAcpHN6we/lRG6ehH6",
                "enc256@keevo",
            ),
            (
                include_str!("testdata/ed25519-aes128-ctr"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDTFHOeW7xJ893wKuwXvVlQ4ZstbkIshbCNLT62d0tbq",
                "enc128@keevo",
            ),
            (
                include_str!("testdata/ed25519-aes192-ctr"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOzFfdQEalUvbU5EjfPO4uIjik2IPV96g4jMihuKfrM3",
                "enc192@keevo",
            ),
        ] {
            assert_eq!(PrivateKey::parse(text).err(), Some(KeyError::Encrypted));
            assert_eq!(
                PrivateKey::parse_with_passphrase(text, Some("")).err(),
                Some(KeyError::Encrypted)
            );
            assert_eq!(
                PrivateKey::parse_with_passphrase(text, Some("wrong horse")).err(),
                Some(KeyError::WrongPassphrase)
            );
            let key = PrivateKey::parse_with_passphrase(text, Some(PASSPHRASE)).unwrap();
            assert_eq!(key.comment(), comment);
            assert_eq!(key.public_key().to_line(""), pub_line);
            let sig = key.sign(b"x", 0).unwrap();
            assert!(key.public_key().verify(b"x", &sig));
            // 重新编码为未加密的格式（保险库中保存的形式）后可以直接解析
            let plain = key.to_openssh().unwrap();
            assert!(plain.contains(BEGIN));
            assert_eq!(
                PrivateKey::parse(&plain).unwrap().public_key(),
                key.public_key()
            );
        }
    }

    /// 不支持的加密方式、算法与 RSA 位数：不需要口令就能说明；PEM 说明转换方法。
    #[test]
    fn explains_unsupported_ciphers_and_formats() {
        assert_eq!(
            PrivateKey::parse(include_str!("testdata/ed25519-aes256-gcm")).err(),
            Some(KeyError::UnsupportedCipher("aes256-gcm@openssh.com".into()))
        );
        for passphrase in [None, Some(PASSPHRASE)] {
            assert_eq!(
                PrivateKey::parse_with_passphrase(include_str!("testdata/ecdsa-p384"), passphrase)
                    .err(),
                Some(KeyError::Unsupported("ecdsa-sha2-nistp384".into()))
            );
            assert_eq!(
                PrivateKey::parse_with_passphrase(include_str!("testdata/rsa-1024"), passphrase)
                    .err(),
                Some(KeyError::RsaSize(1024))
            );
        }
        assert_eq!(
            PrivateKey::parse(include_str!("testdata/rsa-legacy-encrypted.pem")).err(),
            Some(KeyError::Pem)
        );
        // 未加密的 SEC1 PEM：说明转换为 OpenSSH 格式
        assert_eq!(
            PrivateKey::parse(include_str!("testdata/ec.pem")).err(),
            Some(KeyError::Pem)
        );
        assert_eq!(
            PrivateKey::parse(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"
            )
            .err(),
            Some(KeyError::Pem)
        );
    }

    /// openssl 生成的 PKCS#8 PEM（RFC 8410）：v1 只有种子；v2 带公钥，必须一致。
    #[test]
    fn parses_pkcs8_ed25519() {
        let key = PrivateKey::parse(include_str!("testdata/ed25519-pkcs8.pem")).unwrap();
        assert_eq!(
            key.public_key().to_line(""),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO/U5n7j7xECrWn4b042vu0pSaJ3cVe6gFLYOjqbAPf5"
        );
        assert_eq!(key.comment(), "");
        // 由同一个种子构造 v2（带公钥）
        let v1 = include_str!("testdata/ed25519-pkcs8.pem");
        let body: String = v1.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(body).unwrap();
        let pem = |der: &[u8]| {
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                STANDARD.encode(der)
            )
        };
        let PublicKey::Ed25519(pk) = key.public_key() else {
            panic!("应为 Ed25519")
        };
        let mut v2 = PKCS8_ED25519_V2.to_vec();
        v2.extend_from_slice(&der[16..48]);
        v2.extend_from_slice(&PKCS8_V2_PUBLIC);
        v2.extend_from_slice(&pk);
        assert_eq!(
            PrivateKey::parse(&pem(&v2)).unwrap().public_key(),
            key.public_key()
        );
        let mut forged = v2.clone();
        forged[82] ^= 1;
        assert_eq!(
            PrivateKey::parse(&pem(&forged)).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            PrivateKey::parse(&pem(&der[..47])).err(),
            Some(KeyError::Malformed)
        );
    }

    #[test]
    fn rejects_mismatched_public_key() {
        let a = PrivateKey::generate_ed25519("").unwrap();
        let b = PrivateKey::generate_ed25519("").unwrap();
        // 用 b 的公钥替换外层的公钥 blob
        let text = a.to_openssh().unwrap();
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut bytes = STANDARD.decode(body).unwrap();
        let pa = a.public_key().blob();
        let pb = b.public_key().blob();
        let pos = bytes.windows(pa.len()).position(|w| w == pa).unwrap();
        bytes[pos..pos + pb.len()].copy_from_slice(&pb);
        let forged = format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(&bytes));
        assert_eq!(PrivateKey::parse(&forged).err(), Some(KeyError::Malformed));
    }

    /// ssh-keygen 生成的 ECDSA P-256 与 RSA 私钥（`testdata/README.md`）：公钥行与 `.pub` 相同，指纹与
    /// `ssh-keygen -l` 相同；签名能验证；重新编码后仍是同一把密钥。
    #[test]
    fn parses_ecdsa_and_rsa_from_ssh_keygen() {
        for (text, pub_text, fingerprint, name) in [
            (
                include_str!("testdata/ecdsa-p256"),
                include_str!("testdata/ecdsa-p256.pub"),
                "SHA256:QmA6Xyt5LFTvpgRicOBOVELg7wy7wxwMUfKnnV/8xGY",
                "ECDSA P-256",
            ),
            (
                include_str!("testdata/rsa-3072"),
                include_str!("testdata/rsa-3072.pub"),
                "SHA256:UMRVEjLBQeQCCCCjJu4fuKG2vwhmiMGxvrOLXUWyefI",
                "RSA 3072",
            ),
        ] {
            let key = PrivateKey::parse(text).unwrap();
            let public = key.public_key();
            assert_eq!(public.to_line(key.comment()), pub_text.trim());
            assert_eq!(public.fingerprint(), fingerprint);
            assert_eq!(public.display_name(), name);
            let (parsed, _) = PublicKey::parse_line(pub_text).unwrap();
            assert_eq!(parsed, public);
            let again = PrivateKey::parse(&key.to_openssh().unwrap()).unwrap();
            assert_eq!(again.public_key(), public);
            assert_eq!(again.comment(), key.comment());
            let sig = key.sign(b"keevo", SSH_AGENT_RSA_SHA2_512).unwrap();
            assert!(public.verify(b"keevo", &sig));
            assert!(again.public_key().verify(b"keevo", &sig));
            assert!(!public.verify(b"keevo!", &sig));
        }
    }

    /// RSA 的签名算法由标志决定（与 OpenSSH 的 ssh-agent 相同：SHA-256 优先）；不提供 SHA-1。
    /// PKCS#1 v1.5 是确定性的：同一消息的签名每次相同（盲化不改变结果）。
    #[test]
    fn rsa_signature_algorithm_follows_flags() {
        let key = PrivateKey::parse(include_str!("testdata/rsa-3072")).unwrap();
        let public = key.public_key();
        let alg_of = |sig: &[u8]| {
            let mut r = Reader::new(sig);
            let alg = String::from_utf8(r.string().unwrap().to_vec()).unwrap();
            let len = r.string().unwrap().len();
            (alg, len)
        };
        for (flags, alg) in [
            (SSH_AGENT_RSA_SHA2_256, RSA_SHA2_256),
            (SSH_AGENT_RSA_SHA2_512, RSA_SHA2_512),
            (
                SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512,
                RSA_SHA2_256,
            ),
        ] {
            let sig = key.sign(b"data", flags).unwrap();
            assert_eq!(alg_of(&sig), (alg.to_owned(), 384));
            assert!(public.verify(b"data", &sig));
            assert_eq!(key.sign(b"data", flags).unwrap(), sig, "确定性");
        }
        assert!(key.sign(b"data", 0).is_none(), "不提供 SHA-1 的 ssh-rsa");
        // 把 rsa-sha2-256 的签名改称 ssh-rsa：不接受
        let sig = key.sign(b"data", SSH_AGENT_RSA_SHA2_256).unwrap();
        let mut r = Reader::new(&sig);
        r.string().unwrap();
        let raw = r.string().unwrap();
        let mut w = Writer::new();
        w.string(RSA.as_bytes()).string(raw);
        assert!(!public.verify(b"data", &w.into_inner()));
        // 标志对 ECDSA 与 Ed25519 没有影响
        let ecdsa = PrivateKey::parse(include_str!("testdata/ecdsa-p256")).unwrap();
        assert!(
            ecdsa
                .public_key()
                .verify(b"x", &ecdsa.sign(b"x", 0).unwrap())
        );
    }

    /// 有口令保护的 ECDSA 与 RSA：口令解开后得到与公钥相同的密钥。
    #[test]
    fn decrypts_ecdsa_and_rsa() {
        for (text, pub_line) in [
            (
                include_str!("testdata/ecdsa-p256-aes256-ctr"),
                "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBIOa6dmVo5HJ/4ck1q/LgqXSS4/DcDkTCFkt6ExoDmL4ENPUn3SF2BvCiT9Qifu5+P4hMxr8iHiPSs4Lclh5oEg=",
            ),
            (
                include_str!("testdata/rsa-aes256-ctr"),
                include_str!("testdata/rsa-aes256-ctr.pub"),
            ),
        ] {
            assert_eq!(PrivateKey::parse(text).err(), Some(KeyError::Encrypted));
            assert_eq!(
                PrivateKey::parse_with_passphrase(text, Some("wrong horse")).err(),
                Some(KeyError::WrongPassphrase)
            );
            let key = PrivateKey::parse_with_passphrase(text, Some(PASSPHRASE)).unwrap();
            let (expected, _) = PublicKey::parse_line(pub_line).unwrap();
            assert_eq!(key.public_key(), expected);
            let sig = key.sign(b"x", SSH_AGENT_RSA_SHA2_512).unwrap();
            assert!(expected.verify(b"x", &sig));
        }
    }

    /// 由给定的私钥字段拼出一个未加密的 OpenSSH 私钥（测试私钥与公钥不一致的情形）。
    fn assemble(public: &PublicKey, fields: impl FnOnce(&mut Writer)) -> String {
        let mut p = Writer::new();
        p.u32(7).u32(7);
        fields(&mut p);
        p.string(b"forged");
        let mut pad = 1u8;
        while !p.len().is_multiple_of(BLOCK) {
            p.u8(pad);
            pad = pad.wrapping_add(1);
        }
        let mut w = Writer::new();
        w.raw(MAGIC)
            .string(b"none")
            .string(b"none")
            .string(b"")
            .u32(1)
            .string(&public.blob())
            .string(&p.into_inner());
        format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(w.into_inner()))
    }

    /// 私钥段与公钥不一致、或被改动：拒绝，而不是用错误的密钥签名。
    #[test]
    fn rejects_inconsistent_ecdsa_and_rsa_keys() {
        // ECDSA：公钥是 A，私钥标量是 B
        let a = PrivateKey::parse(include_str!("testdata/ecdsa-p256")).unwrap();
        let other = P256SigningKey::from_scalar(&[5; 32]).unwrap();
        let PublicKey::EcdsaP256(qa) = a.public_key() else {
            panic!()
        };
        let forged = assemble(&a.public_key(), |p| {
            p.string(ECDSA_P256.as_bytes())
                .string(NISTP256)
                .string(&qa)
                .mpint(other.scalar().as_ref());
        });
        assert_eq!(PrivateKey::parse(&forged).err(), Some(KeyError::Malformed));
        // 曲线名不对
        let forged = assemble(&a.public_key(), |p| {
            p.string(ECDSA_P256.as_bytes())
                .string(b"nistp384")
                .string(&qa)
                .mpint(other.scalar().as_ref());
        });
        assert_eq!(PrivateKey::parse(&forged).err(), Some(KeyError::Malformed));

        // RSA：iqmp 被改动、p 与 q 对调（iqmp 随之不对）、d 被改动
        let key = PrivateKey::parse(include_str!("testdata/rsa-3072")).unwrap();
        let Secret::Rsa(rsa) = &key.key else { panic!() };
        let [d, iqmp, prime_p, prime_q] = rsa.private_parts().unwrap();
        let (n, e) = (rsa.modulus(), rsa.exponent());
        let write = |d: &[u8], iqmp: &[u8], pp: &[u8], qq: &[u8]| {
            assemble(&key.public_key(), |w| {
                w.string(RSA.as_bytes())
                    .mpint(&n)
                    .mpint(&e)
                    .mpint(d)
                    .mpint(iqmp)
                    .mpint(pp)
                    .mpint(qq);
            })
        };
        assert!(PrivateKey::parse(&write(&d, &iqmp, &prime_p, &prime_q)).is_ok());
        let mut bad_iqmp = iqmp.to_vec();
        *bad_iqmp.last_mut().unwrap() ^= 1;
        assert_eq!(
            PrivateKey::parse(&write(&d, &bad_iqmp, &prime_p, &prime_q)).err(),
            Some(KeyError::Malformed)
        );
        assert_eq!(
            PrivateKey::parse(&write(&d, &iqmp, &prime_q, &prime_p)).err(),
            Some(KeyError::Malformed)
        );
        let mut bad_d = d.to_vec();
        *bad_d.last_mut().unwrap() ^= 2;
        assert_eq!(
            PrivateKey::parse(&write(&bad_d, &iqmp, &prime_p, &prime_q)).err(),
            Some(KeyError::Malformed)
        );
    }

    /// 公钥 blob：曲线外的点、压缩的点、空的 RSA 分量都拒绝；不支持的算法给出名称。
    #[test]
    fn rejects_bad_public_blobs() {
        let a = PrivateKey::parse(include_str!("testdata/ecdsa-p256")).unwrap();
        let PublicKey::EcdsaP256(mut q) = a.public_key() else {
            panic!()
        };
        q[64] ^= 1;
        let mut w = Writer::new();
        w.string(ECDSA_P256.as_bytes()).string(NISTP256).string(&q);
        assert_eq!(
            PublicKey::from_blob(&w.into_inner()).err(),
            Some(KeyError::Malformed)
        );
        let mut w = Writer::new();
        w.string(RSA.as_bytes()).mpint(&[]).mpint(&[1, 2, 3]);
        assert_eq!(
            PublicKey::from_blob(&w.into_inner()).err(),
            Some(KeyError::Malformed)
        );
        let mut w = Writer::new();
        w.string(b"ecdsa-sha2-nistp521")
            .string(b"nistp521")
            .string(&[4; 133]);
        assert_eq!(
            PublicKey::from_blob(&w.into_inner()).err(),
            Some(KeyError::Unsupported("ecdsa-sha2-nistp521".into()))
        );
    }
}
