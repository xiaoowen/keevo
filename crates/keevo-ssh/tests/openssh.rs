//! 与 OpenSSH 的互通：Keevo 生成或重新编码的私钥能被 `ssh-keygen` 读取，算出相同的公钥与指纹；
//! Keevo 的签名与 OpenSSH 用同一把私钥文件做的签名一致（RSA、Ed25519 是确定性的，逐字节比较），或能被它验证（ECDSA）。
//! 系统中没有 `ssh-keygen` 时跳过（macOS 自带 /usr/bin/ssh-keygen）。

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use keevo_ssh::wire::Writer;
use keevo_ssh::{PrivateKey, PublicKey, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512};

const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

#[test]
fn ssh_keygen_reads_keys_generated_by_keevo() {
    if !Path::new(SSH_KEYGEN).exists() {
        eprintln!("没有 {SSH_KEYGEN}，跳过");
        return;
    }
    let dir = std::env::temp_dir().join(format!("keevo-ssh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for comment in ["", "me@mac", "中文 注释"] {
        let key = PrivateKey::generate_ed25519(comment).unwrap();
        let path = dir.join("id");
        std::fs::write(&path, key.to_openssh().unwrap().as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let out = Command::new(SSH_KEYGEN)
            .arg("-y")
            .arg("-f")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let line = String::from_utf8(out.stdout).unwrap();
        let (public, parsed_comment) = PublicKey::parse_line(&line).unwrap();
        assert_eq!(public, key.public_key());
        assert_eq!(parsed_comment, comment.trim());

        let out = Command::new(SSH_KEYGEN)
            .arg("-l")
            .arg("-f")
            .arg(&path)
            .output()
            .unwrap();
        assert!(out.status.success());
        let listed = String::from_utf8(out.stdout).unwrap();
        assert!(
            listed.contains(&key.public_key().fingerprint()),
            "{listed} 不含 {}",
            key.public_key().fingerprint()
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `ssh-keygen -Y sign` 的签名格式（OpenSSH `PROTOCOL.sshsig`），哈希用 SHA-256。
const NAMESPACE: &str = "keevo-test";

fn sshsig(key: &PrivateKey, message: &[u8], flags: u32) -> Vec<u8> {
    let mut signed = Writer::new();
    signed
        .raw(b"SSHSIG")
        .string(NAMESPACE.as_bytes())
        .string(b"")
        .string(b"sha256")
        .string(&keevo_crypto::sha256(message));
    let signature = key.sign(&signed.into_inner(), flags).unwrap();
    let mut w = Writer::new();
    w.raw(b"SSHSIG")
        .u32(1)
        .string(&key.public_key().blob())
        .string(NAMESPACE.as_bytes())
        .string(b"")
        .string(b"sha256")
        .string(&signature);
    w.into_inner()
}

fn armor(blob: &[u8]) -> String {
    let b64 = STANDARD.encode(blob);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        lines.join("\n")
    )
}

fn unarmor(text: &str) -> Vec<u8> {
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(body).unwrap()
}

#[test]
fn signatures_match_openssh() {
    if !Path::new(SSH_KEYGEN).exists() {
        eprintln!("没有 {SSH_KEYGEN}，跳过");
        return;
    }
    let dir = std::env::temp_dir().join(format!("keevo-sshsig-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let message = dir.join("message");
    std::fs::write(&message, "在 Keevo 中签名\n").unwrap();
    let ed25519 = PrivateKey::generate_ed25519("ed@keevo").unwrap();
    let ed25519_text = ed25519.to_openssh().unwrap().to_string();
    for (name, text, deterministic) in [
        (
            "rsa",
            include_str!("../src/testdata/rsa-3072").to_owned(),
            true,
        ),
        ("ed25519", ed25519_text, true),
        (
            "ecdsa",
            include_str!("../src/testdata/ecdsa-p256").to_owned(),
            false,
        ),
    ] {
        let key = PrivateKey::parse(&text).unwrap();
        // Keevo 重新编码的私钥也能被 ssh-keygen 读取（保险库中保存的就是这种形式）
        let path = dir.join(name);
        std::fs::write(&path, key.to_openssh().unwrap().as_bytes()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let out = Command::new(SSH_KEYGEN)
            .arg("-y")
            .arg("-f")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let (public, _) = PublicKey::parse_line(&String::from_utf8(out.stdout).unwrap()).unwrap();
        assert_eq!(public, key.public_key(), "{name}");

        // OpenSSH 用同一把私钥签名
        let sig_path = dir.join(format!("message.{name}.sig"));
        let _ = std::fs::remove_file(&sig_path);
        let out = Command::new(SSH_KEYGEN)
            .args(["-Y", "sign", "-O", "hashalg=sha256", "-n", NAMESPACE, "-f"])
            .arg(&path)
            .arg(&message)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::rename(dir.join("message.sig"), &sig_path).unwrap();
        let theirs = unarmor(&std::fs::read_to_string(&sig_path).unwrap());
        // OpenSSH 的 -Y sign 对 RSA 用 rsa-sha2-256
        let content = std::fs::read(&message).unwrap();
        let ours = sshsig(&key, &content, SSH_AGENT_RSA_SHA2_256);
        if deterministic {
            assert_eq!(ours, theirs, "{name}: 与 OpenSSH 的签名逐字节相同");
        }

        // ssh-keygen 验证 Keevo 的签名（RSA 也验证 rsa-sha2-512）；篡改过的签名不被接受，确认验证不是空过
        let check = |blob: &[u8], tag: &str| {
            let path = dir.join(format!("ours.{name}.{tag}.sig"));
            std::fs::write(&path, armor(blob)).unwrap();
            Command::new(SSH_KEYGEN)
                .args(["-Y", "check-novalidate", "-n", NAMESPACE, "-s"])
                .arg(&path)
                .stdin(std::fs::File::open(&message).unwrap())
                .output()
                .unwrap()
        };
        for (tag, flags) in [
            ("256", SSH_AGENT_RSA_SHA2_256),
            ("512", SSH_AGENT_RSA_SHA2_512),
        ] {
            let out = check(&sshsig(&key, &content, flags), tag);
            assert!(
                out.status.success(),
                "{name}: ssh-keygen 不接受 Keevo 的签名：{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let mut bad = ours.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(
            !check(&bad, "bad").status.success(),
            "{name}: 篡改过的签名应被拒绝"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
