//! RSA PKCS#1 v1.5 签名与验证（RFC 8017 §8.2），供 SSH Agent 的 `rsa-sha2-256` / `rsa-sha2-512` 使用
//! （RFC 8332，`spec/ssh-agent.md` §3）。
//!
//! 实现来自 RustCrypto 的 `rsa` 0.10（基于常数时间的 `crypto-bigint`；供应链见 `docs/governance.md` §4）。
//! - **只签名，不解密**：Keevo 不做 RSA 解密，Marvin 一类针对解密填充的计时攻击不适用。
//! - **盲化**：私钥运算用系统随机数做基、指数与 CRT 模数的盲化（`sign_with_rng`），降低签名时间泄露私钥的风险。
//! - **只用 SHA-2**：不提供 SHA-1（`ssh-rsa`）签名。
//! - **模数 2048–8192 位**：更短的密钥不安全；更长的签名太慢，而且 OpenSSH 之外的实现常常不接受。
//!
//! SSH 的线上编码（mpint 等）在 `keevo-ssh` 中，这里只接收与返回大端无符号整数。

use rsa::rand_core::{TryCryptoRng, TryRng};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, PublicKey};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::random;

/// 接受的最短模数（位）。
pub const RSA_MIN_BITS: u32 = 2048;
/// 接受的最长模数（位）。
pub const RSA_MAX_BITS: u32 = 8192;

/// 签名所用的摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    /// SHA-256（`rsa-sha2-256`）。
    Sha256,
    /// SHA-512（`rsa-sha2-512`）。
    Sha512,
}

impl RsaHash {
    fn scheme(self) -> Pkcs1v15Sign {
        match self {
            Self::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
            Self::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
        }
    }

    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(message).to_vec(),
            Self::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
}

/// 盲化用的系统随机数。
struct SysRng;

impl TryRng for SysRng {
    type Error = CryptoError;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        random::fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        random::fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        random::fill(dst)
    }
}

impl TryCryptoRng for SysRng {}

/// 大端无符号整数 → `BoxedUint`。去掉开头的零；精度按字节数取整。
fn uint(bytes: &[u8]) -> Result<BoxedUint> {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let trimmed = bytes.get(start..).unwrap_or_default();
    let bits = u32::try_from(trimmed.len().max(1).saturating_mul(8))
        .map_err(|_| CryptoError::Malformed)?;
    BoxedUint::from_be_slice(trimmed, bits).map_err(|_| CryptoError::Malformed)
}

fn modulus_bits(n: &[u8]) -> u32 {
    let start = n.iter().position(|&b| b != 0).unwrap_or(n.len());
    let Some(rest) = n.get(start..) else {
        return 0;
    };
    let Some(&first) = rest.first() else {
        return 0;
    };
    let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
    len.saturating_sub(1)
        .saturating_mul(8)
        .saturating_add(8u32.saturating_sub(first.leading_zeros()))
}

/// RSA 私钥。释放时清零（`rsa::PrivateKey` 自带）；不实现 `Clone`、`Debug`。
pub struct RsaSigningKey {
    key: PrivateKey,
}

impl RsaSigningKey {
    /// 由分量恢复（OpenSSH 私钥中的 n、e、d、p、q，大端无符号整数）。核对 `n = p·q` 与私钥指数，
    /// 模数必须在 [`RSA_MIN_BITS`]–[`RSA_MAX_BITS`] 之间。
    ///
    /// # Errors
    /// - 模数长度不在范围内：[`CryptoError::UnsupportedAlgorithm`]；
    /// - 分量不一致或不是合法的 RSA 私钥：[`CryptoError::Malformed`]。
    pub fn from_components(n: &[u8], e: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> Result<Self> {
        let bits = modulus_bits(n);
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let key =
            PrivateKey::from_components(uint(n)?, uint(e)?, uint(d)?, vec![uint(p)?, uint(q)?])
                .map_err(|_| CryptoError::Malformed)?;
        Ok(Self { key })
    }

    /// 模数的位数。
    #[must_use]
    pub fn bits(&self) -> u32 {
        modulus_bits(&self.modulus())
    }

    /// 模数 n（大端，不带开头的零）。
    #[must_use]
    pub fn modulus(&self) -> Vec<u8> {
        self.key
            .n()
            .as_ref()
            .to_be_bytes_trimmed_vartime()
            .into_vec()
    }

    /// 公开指数 e（大端，不带开头的零）。
    #[must_use]
    pub fn exponent(&self) -> Vec<u8> {
        self.key.e().to_be_bytes_trimmed_vartime().into_vec()
    }

    /// 私钥分量 `(d, iqmp, p, q)`（大端，不带开头的零），`iqmp = q⁻¹ mod p`：写入 OpenSSH 私钥格式时使用。
    ///
    /// # Errors
    /// 私钥不是两个素数时返回 [`CryptoError::Malformed`]（[`RsaSigningKey::from_components`] 不会构造这样的私钥）。
    pub fn private_parts(&self) -> Result<[Zeroizing<Vec<u8>>; 4]> {
        let primes = self.key.primes();
        let (Some(p), Some(q)) = (primes.first(), primes.get(1)) else {
            return Err(CryptoError::Malformed);
        };
        let iqmp = self.key.crt_coefficient().ok_or(CryptoError::Malformed)?;
        let bytes = |v: &BoxedUint| Zeroizing::new(v.to_be_bytes_trimmed_vartime().into_vec());
        Ok([
            bytes(self.key.d()),
            bytes(&iqmp),
            bytes(p.as_ref()),
            bytes(q.as_ref()),
        ])
    }

    /// 对 `message` 签名（PKCS#1 v1.5，盲化）。签名长度等于模数的字节数。
    ///
    /// # Errors
    /// 随机数不可用或私钥运算失败时返回错误。
    pub fn sign(&self, hash: RsaHash, message: &[u8]) -> Result<Vec<u8>> {
        self.key
            .sign_with_rng(&mut SysRng, hash.scheme(), &hash.digest(message))
            .map_err(|_| CryptoError::Malformed)
    }
}

/// 验证 RSA PKCS#1 v1.5 签名。模数 1024–8192 位（主机密钥可能比 Agent 接受的私钥更短）；其他情况不通过。
#[must_use]
pub fn rsa_verify(n: &[u8], e: &[u8], hash: RsaHash, message: &[u8], signature: &[u8]) -> bool {
    let (Ok(n), Ok(e)) = (uint(n), uint(e)) else {
        return false;
    };
    let Ok(key) = PublicKey::new(n, e) else {
        return false;
    };
    key.verify(hash.scheme(), &hash.digest(message), signature)
        .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn modulus_bits_counts_from_the_top_bit() {
        assert_eq!(modulus_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(modulus_bits(&[0x01, 0xff]), 9);
        assert_eq!(modulus_bits(&[0x00]), 0);
        assert_eq!(modulus_bits(&[]), 0);
    }
}
