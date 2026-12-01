//! ECDSA P-256 签名与验证（FIPS 186-5、RFC 6979），供 SSH Agent 使用（`spec/ssh-agent.md` §3）。
//!
//! 实现来自 RustCrypto 的 `p256` / `ecdsa`（供应链见 `docs/governance.md` §4）。签名的随机数 k 按 RFC 6979
//! 由私钥与消息确定性地派生，不依赖签名时的随机数质量；摘要固定为 SHA-256（OpenSSH 的 `ecdsa-sha2-nistp256`，
//! RFC 5656 §6.2.1）。这里只处理定长的标量与点，SSH 的线上编码（mpint 等）在 `keevo-ssh` 中。

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

/// 私钥标量的长度（大端）。
pub const P256_SCALAR_LEN: usize = 32;
/// 未压缩的公钥点（SEC1：`0x04 ‖ x ‖ y`）的长度。
pub const P256_POINT_LEN: usize = 65;

/// ECDSA P-256 私钥。释放时清零（`SigningKey` 自带）；不实现 `Clone`、`Debug`。
pub struct P256SigningKey {
    key: SigningKey,
    public: [u8; P256_POINT_LEN],
}

fn uncompressed(key: &VerifyingKey) -> Result<[u8; P256_POINT_LEN]> {
    let point = key.to_sec1_point(false);
    point
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::Malformed)
}

impl P256SigningKey {
    /// 由私钥标量（32 字节大端）恢复。
    ///
    /// # Errors
    /// 标量为 0 或不小于群的阶时返回 [`CryptoError::Malformed`]。
    pub fn from_scalar(scalar: &[u8; P256_SCALAR_LEN]) -> Result<Self> {
        let key = SigningKey::from_slice(scalar).map_err(|_| CryptoError::Malformed)?;
        let public = uncompressed(key.verifying_key())?;
        Ok(Self { key, public })
    }

    /// 未压缩的公钥点。
    #[must_use]
    pub const fn public_point(&self) -> [u8; P256_POINT_LEN] {
        self.public
    }

    /// 私钥标量（写入 OpenSSH 私钥格式时使用）。
    #[must_use]
    pub fn scalar(&self) -> Zeroizing<[u8; P256_SCALAR_LEN]> {
        let mut out = Zeroizing::new([0u8; P256_SCALAR_LEN]);
        out.copy_from_slice(&self.key.to_bytes());
        out
    }

    /// 对 `message` 签名（SHA-256，RFC 6979 的确定性 k），返回 `(r, s)`，各 32 字节大端。
    #[must_use]
    pub fn sign_sha256(&self, message: &[u8]) -> ([u8; P256_SCALAR_LEN], [u8; P256_SCALAR_LEN]) {
        let signature: Signature = self.key.sign(message);
        let (r, s) = signature.split_bytes();
        let mut out_r = [0u8; P256_SCALAR_LEN];
        let mut out_s = [0u8; P256_SCALAR_LEN];
        out_r.copy_from_slice(&r);
        out_s.copy_from_slice(&s);
        (out_r, out_s)
    }
}

/// 公钥点是否是 P-256 上合法的点（SEC1 编码，未压缩或压缩；不接受无穷远点）。
#[must_use]
pub fn p256_point_valid(point: &[u8]) -> bool {
    VerifyingKey::from_sec1_bytes(point).is_ok()
}

/// 验证 ECDSA P-256 / SHA-256 签名。`r`、`s` 为 32 字节大端；任一为 0 或不小于群的阶时不通过。
#[must_use]
pub fn p256_verify_sha256(
    point: &[u8],
    message: &[u8],
    r: &[u8; P256_SCALAR_LEN],
    s: &[u8; P256_SCALAR_LEN],
) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(point) else {
        return false;
    };
    let Ok(signature) = Signature::from_scalars(*r, *s) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// RFC 6979 附录 A.2.5（P-256，SHA-256）：由私钥得到公钥，"sample" 与 "test" 的签名逐字节相同。
    #[test]
    fn rfc6979_known_answers() {
        let x: [u8; 32] = unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let key = P256SigningKey::from_scalar(&x).unwrap();
        let mut expected = vec![0x04];
        expected.extend(
            hex::decode("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
                .unwrap(),
        );
        expected.extend(
            hex::decode("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
                .unwrap(),
        );
        assert_eq!(key.public_point().to_vec(), expected);
        assert_eq!(*key.scalar(), x);
        for (message, r, s) in [
            (
                "sample",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
            ),
            (
                "test",
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
                "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
            ),
        ] {
            let (got_r, got_s) = key.sign_sha256(message.as_bytes());
            assert_eq!(
                (hex::encode(got_r), hex::encode(got_s)),
                (r.to_owned(), s.to_owned())
            );
            assert!(p256_verify_sha256(
                &key.public_point(),
                message.as_bytes(),
                &got_r,
                &got_s
            ));
        }
    }

    #[test]
    fn rejects_invalid_keys_and_signatures() {
        assert!(P256SigningKey::from_scalar(&[0; 32]).is_err());
        // 群的阶 n 本身不是合法的私钥
        let n: [u8; 32] = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert!(P256SigningKey::from_scalar(&n).is_err());

        let key = P256SigningKey::from_scalar(&[7; 32]).unwrap();
        let (r, s) = key.sign_sha256(b"keevo");
        let point = key.public_point();
        assert!(p256_point_valid(&point));
        assert!(!p256_verify_sha256(&point, b"keevo!", &r, &s));
        let mut bad = s;
        bad[31] ^= 1;
        assert!(!p256_verify_sha256(&point, b"keevo", &r, &bad));
        assert!(!p256_verify_sha256(&point, b"keevo", &[0; 32], &s));
        let other = P256SigningKey::from_scalar(&[9; 32]).unwrap();
        assert!(!p256_verify_sha256(&other.public_point(), b"keevo", &r, &s));
        // 不在曲线上的点
        let mut off = point;
        off[64] ^= 1;
        assert!(!p256_point_valid(&off));
        assert!(!p256_verify_sha256(&off, b"keevo", &r, &s));
        assert!(!p256_point_valid(&[0x00]));
    }
}
