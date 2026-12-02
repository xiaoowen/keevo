//! Keevo 加密导出文件（`spec/export.md`）：用导出密码保护的一个文件，可以在另一台 Mac 或另一个账户中导入。
//!
//! ```text
//! magic "KEEVOEXP" (8) || version 0x01 (1) || KdfParams (29, spec/crypto.md §5.1) || nonce (24) || 密文与标签
//! ```
//! 密钥 = HKDF-SHA256(Argon2id(NFKD(导出密码), KdfParams), salt = 空, info = "keevo/v1/export")；
//! 算法 XChaCha20-Poly1305，AAD 为密文之前的全部字节。导出密码与主密码无关。

use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::SecretBytes;
use crate::envelope::TAG_LEN;
use crate::error::{CryptoError, Result};
use crate::hkdf::hkdf_sha256;
use crate::kdf::KdfParams;
use crate::random;
use crate::two_skd::normalize_password;

/// 文件开头的标记。
pub const EXPORT_MAGIC: &[u8; 8] = b"KEEVOEXP";
const VERSION: u8 = 0x01;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = 8 + 1 + KdfParams::ENCODED_LEN + NONCE_LEN;
const INFO: &[u8] = b"keevo/v1/export";
/// 明文的长度上限：256 MiB。
pub const MAX_EXPORT_LEN: usize = 256 * 1024 * 1024;

fn cipher(password: &str, params: &KdfParams) -> Result<XChaCha20Poly1305> {
    let normalized = normalize_password(password)?;
    let k = params.argon2id(normalized.as_bytes())?;
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(k.as_ref(), &[], INFO, key.as_mut())?;
    XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Malformed)
}

/// 用导出密码加密。`params` 通常为 [`KdfParams::generate_default`]。耗时约一秒，应在后台线程调用。
///
/// # Errors
/// 口令为空或过长、明文超过 [`MAX_EXPORT_LEN`]、随机数或 KDF 失败。
pub fn seal_export(password: &str, params: &KdfParams, plaintext: &[u8]) -> Result<Vec<u8>> {
    seal_export_with_nonce(password, params, plaintext, random::array()?)
}

/// 用给定的 nonce 加密（跨实现测试向量用；正式写出一律用随机 nonce）。
pub(crate) fn seal_export_with_nonce(
    password: &str,
    params: &KdfParams,
    plaintext: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    if plaintext.len() > MAX_EXPORT_LEN {
        return Err(CryptoError::TooLarge);
    }
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(EXPORT_MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&params.encode());
    header.extend_from_slice(&nonce);
    let mut buf = Zeroizing::new(plaintext.to_vec());
    cipher(password, params)?
        .encrypt_in_place(&XNonce::from(nonce), &header, &mut *buf)
        .map_err(|_| CryptoError::TooLarge)?;
    let mut out = header;
    out.extend_from_slice(&buf);
    Ok(out)
}

/// 文件是否以 Keevo 导出文件的标记开头（不验证其余部分）。
#[must_use]
pub fn is_export(data: &[u8]) -> bool {
    data.starts_with(EXPORT_MAGIC)
}

/// 用导出密码解密。KDF 参数超出本机自动执行预算时拒绝（防止恶意文件耗尽内存）。
///
/// # Errors
/// - 不是导出文件或长度不对：[`CryptoError::Malformed`]；版本不支持：[`CryptoError::UnsupportedVersion`]；
/// - KDF 参数越界：[`CryptoError::KdfAboveMaximum`] 等；
/// - 导出密码错误或文件被改动：[`CryptoError::DecryptionFailed`]。
pub fn open_export(password: &str, data: &[u8]) -> Result<SecretBytes> {
    let rest = data
        .strip_prefix(EXPORT_MAGIC)
        .ok_or(CryptoError::Malformed)?;
    let (&version, rest) = rest.split_first().ok_or(CryptoError::Malformed)?;
    if version != VERSION {
        return Err(CryptoError::UnsupportedVersion);
    }
    let (params, rest) = rest
        .split_first_chunk::<{ KdfParams::ENCODED_LEN }>()
        .ok_or(CryptoError::Malformed)?;
    let params = KdfParams::decode(params)?;
    if !params.within_auto_budget() {
        return Err(CryptoError::KdfAboveMaximum);
    }
    let (nonce, body) = rest
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Malformed)?;
    if body.len() < TAG_LEN || body.len() > MAX_EXPORT_LEN.saturating_add(TAG_LEN) {
        return Err(CryptoError::Malformed);
    }
    let header = data.get(..HEADER_LEN).ok_or(CryptoError::Malformed)?;
    let mut buf = Zeroizing::new(body.to_vec());
    cipher(password, &params)?
        .decrypt_in_place(&XNonce::from(*nonce), header, &mut *buf)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(buf)
}

// ---- 第 2 版：分段的加密文件，带附件（`spec/export.md` §6）

const VERSION_2: u8 = 0x02;
const HEADER_2_LEN: usize = 8 + 1 + KdfParams::ENCODED_LEN;
const INFO_2: &[u8] = b"keevo/v2/export";
const KIND_MANIFEST: u8 = 0x01;
const KIND_CHUNK: u8 = 0x02;
/// 第 2 版中附件内容每块明文的最大长度。
pub const EXPORT_CHUNK_LEN: usize = 64 * 1024;
/// 第 2 版中附件内容的块数上限（`spec/export.md` §6.4）。清单的 JSON 节点上限（400 万）已把附件个数限制在约
/// 28 万个以内，512 MiB 的文件最多再有 8192 个满块，正常写出的文件远小于它。读取方在派生密钥之前按它拒绝，
/// 段的描述因此最多约 24 MiB。
pub const MAX_EXPORT_CHUNKS: usize = 1 << 20;

fn cipher_v2(password: &str, params: &KdfParams) -> Result<XChaCha20Poly1305> {
    let normalized = normalize_password(password)?;
    let k = params.argon2id(normalized.as_bytes())?;
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf_sha256(k.as_ref(), &[], INFO_2, key.as_mut())?;
    XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Malformed)
}

/// 一段的 AAD：文件头 ‖ 段的种类 ‖ 序号（大端 64 位）‖ 是否是最后一段。
fn segment_aad(header: &[u8], kind: u8, index: u64, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len().saturating_add(10));
    aad.extend_from_slice(header);
    aad.push(kind);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(last));
    aad
}

/// 导出文件的版本字节；不是导出文件时为 `None`。
#[must_use]
pub fn export_version(data: &[u8]) -> Option<u8> {
    data.strip_prefix(EXPORT_MAGIC)?.first().copied()
}

/// 用导出密码加密第 2 版的导出文件：一段清单（`spec/export.md` §2 的 JSON，`"version": 2`），之后是附件内容的各块。
/// 每块 1 到 [`EXPORT_CHUNK_LEN`] 字节；块怎样对应到附件由清单决定，这里不解释。耗时约一秒（Argon2id）。
///
/// # Errors
/// 口令为空或过长、清单超过 [`MAX_EXPORT_LEN`]、某一块为空或过长、随机数或 KDF 失败。
pub fn seal_export_v2(
    password: &str,
    params: &KdfParams,
    manifest: &[u8],
    chunks: &[&[u8]],
) -> Result<Vec<u8>> {
    seal_export_v2_with(password, params, manifest, chunks, |_| random::array())
}

/// 用给定的 nonce 加密（`nonce(i)` 是第 i 段的 nonce；跨实现测试向量用，正式写出一律用随机 nonce）。
pub(crate) fn seal_export_v2_with(
    password: &str,
    params: &KdfParams,
    manifest: &[u8],
    chunks: &[&[u8]],
    mut nonce: impl FnMut(u64) -> Result<[u8; NONCE_LEN]>,
) -> Result<Vec<u8>> {
    if manifest.len() > MAX_EXPORT_LEN
        || chunks.len() > MAX_EXPORT_CHUNKS
        || chunks
            .iter()
            .any(|c| c.is_empty() || c.len() > EXPORT_CHUNK_LEN)
    {
        return Err(CryptoError::TooLarge);
    }
    let mut out = Vec::with_capacity(HEADER_2_LEN);
    out.extend_from_slice(EXPORT_MAGIC);
    out.push(VERSION_2);
    out.extend_from_slice(&params.encode());
    let header = out.clone();
    let cipher = cipher_v2(password, params)?;
    let count = chunks.len();
    let segments =
        core::iter::once((KIND_MANIFEST, manifest)).chain(chunks.iter().map(|c| (KIND_CHUNK, *c)));
    for (i, (kind, plaintext)) in segments.enumerate() {
        let index = u64::try_from(i).map_err(|_| CryptoError::TooLarge)?;
        let n = nonce(index)?;
        let mut buf = Zeroizing::new(plaintext.to_vec());
        cipher
            .encrypt_in_place(
                &XNonce::from(n),
                &segment_aad(&header, kind, index, i == count),
                &mut *buf,
            )
            .map_err(|_| CryptoError::TooLarge)?;
        let len = u32::try_from(buf.len()).map_err(|_| CryptoError::TooLarge)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&n);
        out.extend_from_slice(&buf);
    }
    Ok(out)
}

type Segments<'a> = Vec<(&'a [u8; NONCE_LEN], &'a [u8])>;

/// 第 2 版的结构：文件头、KDF 参数（在本机预算之内）与各段的边界。不派生密钥、不解密。
fn split_v2(data: &[u8]) -> Result<(KdfParams, &[u8], Segments<'_>)> {
    let rest = data
        .strip_prefix(EXPORT_MAGIC)
        .ok_or(CryptoError::Malformed)?;
    let (&version, rest) = rest.split_first().ok_or(CryptoError::Malformed)?;
    if version != VERSION_2 {
        return Err(CryptoError::UnsupportedVersion);
    }
    let (params, mut rest) = rest
        .split_first_chunk::<{ KdfParams::ENCODED_LEN }>()
        .ok_or(CryptoError::Malformed)?;
    let params = KdfParams::decode(params)?;
    if !params.within_auto_budget() {
        return Err(CryptoError::KdfAboveMaximum);
    }
    let header = data.get(..HEADER_2_LEN).ok_or(CryptoError::Malformed)?;
    // 先按长度把各段切出来（不解密）：结构不对的文件不值得做一次 Argon2id
    let mut segments: Segments<'_> = Vec::new();
    while !rest.is_empty() {
        // 段数有上限：不按不可信的段数分配（第六轮评审 L9）
        if segments.len() > MAX_EXPORT_CHUNKS {
            return Err(CryptoError::Malformed);
        }
        let (len, tail) = rest
            .split_first_chunk::<4>()
            .ok_or(CryptoError::Malformed)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| CryptoError::Malformed)?;
        let max = if segments.is_empty() {
            MAX_EXPORT_LEN
        } else {
            EXPORT_CHUNK_LEN
        };
        let min = if segments.is_empty() { 0 } else { 1 };
        if len < TAG_LEN.saturating_add(min) || len > max.saturating_add(TAG_LEN) {
            return Err(CryptoError::Malformed);
        }
        let (nonce, tail) = tail
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::Malformed)?;
        let (body, tail) = tail.split_at_checked(len).ok_or(CryptoError::Malformed)?;
        segments.push((nonce, body));
        rest = tail;
    }
    if segments.is_empty() {
        return Err(CryptoError::Malformed);
    }
    Ok((params, header, segments))
}

/// 第 2 版导出文件的结构是否完整（文件头、KDF 参数与各段的长度），不派生密钥、不解密：打开之前的全部检查。
/// 返回段数（清单加上附件内容的块）。
///
/// # Errors
/// 同 [`open_export_v2`] 在派生密钥之前的错误。
pub fn export_v2_segments(data: &[u8]) -> Result<usize> {
    split_v2(data).map(|(_, _, segments)| segments.len())
}

/// 第 2 版导出文件解密后的内容。
pub struct OpenedExport {
    /// 清单（JSON）。
    pub manifest: SecretBytes,
    /// 附件内容的各块，按文件中的顺序。
    pub chunks: Vec<SecretBytes>,
}

/// 用导出密码解密第 2 版的导出文件。每一段在读入之前先检查长度：清单不超过 [`MAX_EXPORT_LEN`]，其余每段不超过
/// [`EXPORT_CHUNK_LEN`]；段的序号、种类与"最后一段"的标记都在 AAD 中，调换、删去、截断或追加都会认证失败。
///
/// # Errors
/// 同 [`open_export`]。
pub fn open_export_v2(password: &str, data: &[u8]) -> Result<OpenedExport> {
    let (params, header, segments) = split_v2(data)?;
    let last = segments
        .len()
        .checked_sub(1)
        .ok_or(CryptoError::Malformed)?;
    let cipher = cipher_v2(password, &params)?;
    let mut manifest = None;
    let mut chunks = Vec::with_capacity(last);
    for (i, (nonce, body)) in segments.into_iter().enumerate() {
        let index = u64::try_from(i).map_err(|_| CryptoError::Malformed)?;
        let kind = if i == 0 { KIND_MANIFEST } else { KIND_CHUNK };
        let mut buf = Zeroizing::new(body.to_vec());
        cipher
            .decrypt_in_place(
                &XNonce::from(*nonce),
                &segment_aad(header, kind, index, i == last),
                &mut *buf,
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        if i == 0 {
            manifest = Some(buf);
        } else {
            chunks.push(buf);
        }
    }
    Ok(OpenedExport {
        manifest: manifest.ok_or(CryptoError::Malformed)?,
        chunks,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn params() -> KdfParams {
        KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, 1, [3; 16]).unwrap()
    }

    #[test]
    fn round_trip_and_tampering() {
        let sealed = seal_export("export password", &params(), b"{\"items\":[]}").unwrap();
        assert!(is_export(&sealed));
        assert_eq!(sealed.len(), HEADER_LEN + 12 + TAG_LEN);
        assert_eq!(
            open_export("export password", &sealed).unwrap().as_slice(),
            b"{\"items\":[]}"
        );
        // NFKD：全角与半角相同
        assert!(open_export("ｅｘｐｏｒｔ password", &sealed).is_ok());
        assert_eq!(
            open_export("export passworD", &sealed).err(),
            Some(CryptoError::DecryptionFailed)
        );
        for i in [0, 8, 9, HEADER_LEN - 1, HEADER_LEN, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open_export("export password", &bad).is_err(), "byte {i}");
        }
        assert_eq!(
            open_export("x", &sealed[..HEADER_LEN + 3]).err(),
            Some(CryptoError::Malformed)
        );
        assert_eq!(
            open_export("x", b"not an export").err(),
            Some(CryptoError::Malformed)
        );
    }

    /// 第 2 版：清单与各块原样取回；任何一个字节的改动、段的调换、删去、截断与追加都被拒绝。
    #[test]
    fn v2_round_trip_and_tampering() {
        let full = vec![7u8; EXPORT_CHUNK_LEN];
        let chunks: [&[u8]; 3] = [&full, b"tail", b"x"];
        let sealed = seal_export_v2("export password", &params(), b"{\"v\":2}", &chunks).unwrap();
        assert_eq!(export_version(&sealed), Some(2));
        assert_eq!(export_version(b"nope"), None);
        let opened = open_export_v2("export password", &sealed).unwrap();
        assert_eq!(opened.manifest.as_slice(), b"{\"v\":2}");
        assert_eq!(
            opened.chunks.iter().map(|c| c.len()).collect::<Vec<_>>(),
            [EXPORT_CHUNK_LEN, 4, 1]
        );
        assert_eq!(opened.chunks[1].as_slice(), b"tail");
        // 没有附件块时，清单就是最后一段
        let alone = seal_export_v2("export password", &params(), b"{}", &[]).unwrap();
        assert!(
            open_export_v2("export password", &alone)
                .unwrap()
                .chunks
                .is_empty()
        );
        // 两个版本互不相认，密钥也不同
        assert_eq!(
            open_export("export password", &sealed).err(),
            Some(CryptoError::UnsupportedVersion)
        );
        let v1 = seal_export("export password", &params(), b"{}").unwrap();
        assert_eq!(
            open_export_v2("export password", &v1).err(),
            Some(CryptoError::UnsupportedVersion)
        );
        assert_eq!(
            open_export_v2("wrong password", &sealed).err(),
            Some(CryptoError::DecryptionFailed)
        );

        // 各段在文件中的位置：长度(4) ‖ nonce(24) ‖ 密文与标签
        let seg = |plain: usize| 4 + NONCE_LEN + plain + TAG_LEN;
        let first = HEADER_2_LEN;
        let second = first + seg(7);
        let third = second + seg(EXPORT_CHUNK_LEN);
        let fourth = third + seg(4);
        assert_eq!(sealed.len(), fourth + seg(1));
        for i in [
            0,
            8,
            9,
            HEADER_2_LEN - 1,
            first,
            first + 4,
            first + 30,
            second + 40,
            sealed.len() - 1,
        ] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open_export_v2("export password", &bad).is_err(), "byte {i}");
        }
        // 截断：去掉最后一段、去掉最后一个字节
        assert_eq!(
            open_export_v2("export password", &sealed[..fourth]).err(),
            Some(CryptoError::DecryptionFailed),
            "少了最后一段：前一段不带“最后一段”的标记"
        );
        assert!(open_export_v2("export password", &sealed[..sealed.len() - 1]).is_err());
        assert_eq!(
            open_export_v2("export password", &sealed[..first]).err(),
            Some(CryptoError::Malformed),
            "只有文件头"
        );
        // 调换两段、重复一段、在末尾追加一段
        let mut swapped = sealed[..third].to_vec();
        swapped.extend_from_slice(&sealed[fourth..]);
        swapped.extend_from_slice(&sealed[third..fourth]);
        assert!(open_export_v2("export password", &swapped).is_err());
        let mut repeated = sealed.clone();
        repeated.extend_from_slice(&sealed[fourth..]);
        assert!(open_export_v2("export password", &repeated).is_err());
        // 把另一份文件（同一个密码，不同的 salt）的块拼过来
        let other_params =
            KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, 1, [4; 16]).unwrap();
        let other =
            seal_export_v2("export password", &other_params, b"{\"v\":2}", &chunks).unwrap();
        let mut spliced = sealed[..fourth].to_vec();
        spliced.extend_from_slice(&other[fourth..]);
        assert!(open_export_v2("export password", &spliced).is_err());
    }

    /// 第 2 版：长度在读入与派生密钥之前检查。
    #[test]
    fn v2_bounds_are_checked_before_the_kdf() {
        let too_long = vec![0u8; EXPORT_CHUNK_LEN + 1];
        assert_eq!(
            seal_export_v2("pw", &params(), b"{}", &[&too_long]).err(),
            Some(CryptoError::TooLarge)
        );
        assert_eq!(
            seal_export_v2("pw", &params(), b"{}", &[b""]).err(),
            Some(CryptoError::TooLarge)
        );
        let mut header = Vec::new();
        header.extend_from_slice(EXPORT_MAGIC);
        header.push(VERSION_2);
        header.extend_from_slice(&params().encode());
        let segment = |len: u32, body: usize| {
            let mut s = len.to_be_bytes().to_vec();
            s.extend_from_slice(&[0; NONCE_LEN]);
            s.extend(std::iter::repeat_n(0u8, body));
            s
        };
        // 块声称比上限长；块是空的；声称的长度超出文件
        for bad in [
            [
                segment(16, 16),
                segment(u32::try_from(EXPORT_CHUNK_LEN + 17).unwrap(), 0),
            ]
            .concat(),
            [segment(16, 16), segment(16, 16)].concat(),
            segment(100, 16),
            segment(15, 15),
        ] {
            let mut file = header.clone();
            file.extend_from_slice(&bad);
            assert_eq!(
                open_export_v2("pw", &file).err(),
                Some(CryptoError::Malformed)
            );
        }
        let expensive = KdfParams::new(KdfParams::MAX_M_KIB, KdfParams::MIN_T, 1, [3; 16]).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(EXPORT_MAGIC);
        forged.push(VERSION_2);
        forged.extend_from_slice(&expensive.encode());
        forged.extend_from_slice(&segment(16, 16));
        assert_eq!(
            open_export_v2("pw", &forged).err(),
            Some(CryptoError::KdfAboveMaximum)
        );
    }

    #[test]
    fn rejects_expensive_parameters() {
        let expensive = KdfParams::new(KdfParams::MAX_M_KIB, KdfParams::MIN_T, 1, [3; 16]).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(EXPORT_MAGIC);
        forged.push(VERSION);
        forged.extend_from_slice(&expensive.encode());
        forged.extend_from_slice(&[0; NONCE_LEN + TAG_LEN]);
        assert_eq!(
            open_export("pw", &forged).err(),
            Some(CryptoError::KdfAboveMaximum)
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stderr)]
mod review6c_tests {
    use super::*;
    #[test]
    fn review6c_l9_chunk_limit_and_descriptor_capacity() {
        let p = KdfParams::new(65536, 3, 1, [9; 16]).unwrap();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(EXPORT_MAGIC);
        bytes.push(VERSION_2);
        bytes.extend_from_slice(&p.encode());
        let mut segment = Vec::new();
        segment.extend_from_slice(&17u32.to_be_bytes());
        segment.extend_from_slice(&[0; NONCE_LEN + 17]);
        // One manifest plus exactly the allowed number of chunks; no KDF needed.
        for _ in 0..=MAX_EXPORT_CHUNKS {
            bytes.extend_from_slice(&segment);
        }
        let (_, _, parts) = split_v2(&bytes).unwrap();
        assert_eq!(parts.len(), MAX_EXPORT_CHUNKS + 1);
        eprintln!(
            "review6c L9: descriptors={} capacity={} allocated_bytes={}",
            parts.len(),
            parts.capacity(),
            parts.capacity() * std::mem::size_of::<(&[u8; NONCE_LEN], &[u8])>()
        );
        drop(parts);
        bytes.extend_from_slice(&segment);
        assert!(matches!(split_v2(&bytes), Err(CryptoError::Malformed)));
        // Empty password would fail at KDF setup: Malformed proves the count gate wins.
        assert!(matches!(
            open_export_v2("", &bytes),
            Err(CryptoError::Malformed)
        ));
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::print_stderr,
    clippy::arithmetic_side_effects
)]
mod review6c3_budget {
    use super::*;
    /// 处理记录（第三次确认评审 N5）：调试构建下约 3 分钟（构造 2²⁰ 个块），平时不运行；
    /// `cargo test -p keevo-crypto -- --ignored review6c3` 单独运行。
    #[test]
    #[ignore = "约 3 分钟（调试构建）：构造 2²⁰ 个块"]
    fn review6c3_n1_decryption_stage_counts_chunk_storage() {
        let params = KdfParams::new(65536, 3, 1, [34; 16]).unwrap();
        let manifest =
            br#"{"format":"keevo-export","version":2,"exported_at":"fixture","vaults":[]}"#;
        let input = vec![b"x".as_slice(); MAX_EXPORT_CHUNKS];
        // Unique deterministic nonces, only for this synthetic fixture.
        let file = seal_export_v2_with("review6c3 synthetic", &params, manifest, &input, |i| {
            let mut nonce = [0; NONCE_LEN];
            nonce[..8].copy_from_slice(&i.to_le_bytes());
            Ok(nonce)
        })
        .unwrap()
        .into_boxed_slice();
        drop(input);
        let (_, _, segments) = split_v2(&file).unwrap();
        let descriptors = segments.capacity() * std::mem::size_of::<(&[u8; NONCE_LEN], &[u8])>();
        drop(segments);
        let opened = open_export_v2("review6c3 synthetic", &file).unwrap();
        assert_eq!(opened.chunks.len(), MAX_EXPORT_CHUNKS);
        // Same 16-byte allocation rounding as export §6.4's type-based estimate, not RSS.
        let alloc = |n: usize| n.div_ceil(16) * 16;
        let slots = alloc(opened.chunks.capacity() * std::mem::size_of::<SecretBytes>());
        let data = alloc(opened.manifest.capacity())
            + opened
                .chunks
                .iter()
                .map(|c| alloc(c.capacity()))
                .sum::<usize>();
        // Immediately before the production decrypt loop ends, its IntoIter still owns
        // the measured descriptor allocation and all of opened's buffers already exist.
        let live = file.len() + descriptors + slots + data;
        // 处理记录（第三次确认评审 N5）：export §6.4 的解密阶段补上块容器的槽位（2²⁰ × 24 字节 = 24 MiB），
        // 每块缓冲保留的认证标签容量与取整不超过文件中对应段的大小。原来按旧公式写成 2F + M + 48 MiB
        let claimed = 2 * file.len() + manifest.len() + 48 * 1024 * 1024 + 24 * 1024 * 1024;
        eprintln!(
            "review6c3 N1 stage3: F={} M={} descriptors={descriptors} slots={slots} buffers={data} live={live} claimed={claimed}",
            file.len(),
            manifest.len()
        );
        assert!(
            live <= claimed,
            "stage 3 omits chunk slots and retained authentication-tag capacity"
        );
    }
}
