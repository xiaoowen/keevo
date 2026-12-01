//! 开发服务：在没有 Keevo.app 的情况下运行 Vault Service，供浏览器扩展原型联调。
//!
//! **只用于开发，切勿存放真实数据**：
//! - 演示保险库的主密码固定，账户密钥以明文保存在数据目录中；
//! - socket 对端只依赖目录权限校验（release 构建拒绝运行）。
//!
//! 用法：
//! ```text
//! cargo run -p keevo-service --bin keevo-dev-service              # 交互确认配对
//! cargo run -p keevo-service --bin keevo-dev-service -- --auto-confirm --dir <目录>   # 自动化测试
//! ```

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "开发用命令行工具，终端输出就是它的界面"
)]

use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use keevo_core::{
    AccountSecretKey, FieldData, FieldKind, ItemType, KdfParams, NewField, Purpose, Vault,
};
use keevo_crypto::StaticKeypair;
use keevo_ipc::service::{FillRequest, SearchRequest, WriteOp, WriteRequest};
use keevo_service::{FillDecision, PairingPrompt, PeerPolicy, VaultService, bind};
use zeroize::Zeroizing;

const DEMO_PASSWORD: &str = "keevo-dev-only-password";

struct TerminalPrompt;

impl PairingPrompt for TerminalPrompt {
    fn started(&self, browser: &str) {
        eprintln!("\n[配对] 收到来自 {browser} 的配对请求，等待扩展完成握手……");
    }

    fn confirm(
        &self,
        sas: [u8; 6],
        name: &str,
        browser: &str,
        deadline: std::time::Instant,
    ) -> bool {
        let words = keevo_ipc::sas::sas_words(&sas);
        let zh: Vec<&str> = words.iter().map(|w| w.zh).collect();
        let en: Vec<&str> = words.iter().map(|w| w.en).collect();
        eprintln!("\n浏览器「{name}」（{browser}）请求配对。");
        eprintln!("请确认扩展弹窗中显示的配对码与此一致：");
        eprintln!("  {}", zh.join("  "));
        eprintln!("  {}", en.join(" "));
        eprint!("一致吗？[y/N] ");
        let _ = std::io::stderr().flush();
        let ok = ask(deadline);
        eprintln!(
            "{}",
            if ok {
                "已配对。"
            } else {
                "已拒绝（或超时）。"
            }
        );
        ok
    }

    fn authorize_fill(&self, r: &FillRequest, deadline: std::time::Instant) -> FillDecision {
        eprintln!(
            "\n「{}」（{}）请求在 {} 上取用「{}」（{}）的凭据。",
            r.pairing_name, r.browser, r.site, r.title, r.username
        );
        eprint!("允许吗？[y/N] ");
        let _ = std::io::stderr().flush();
        let ok = ask(deadline);
        eprintln!(
            "{}",
            if ok {
                "已允许（仅这个网站）。"
            } else {
                "已拒绝（或超时）。"
            }
        );
        if ok {
            FillDecision::ThisSite
        } else {
            FillDecision::Deny
        }
    }

    fn fill_paused(&self, _: &[u8; 32], name: &str, _: &str) {
        eprintln!("\n「{name}」短时间内取用了太多条目，已暂停它的填充。");
    }

    fn confirm_update(
        &self,
        r: &WriteRequest,
        changed: bool,
        deadline: std::time::Instant,
    ) -> bool {
        let WriteOp::Update {
            title, username, ..
        } = &r.op
        else {
            return false;
        };
        eprintln!(
            "\n「{}」（{}）请求更新「{title}」（{username}）在 {} 上的密码{}。",
            r.pairing_name,
            r.browser,
            r.site,
            if changed {
                ""
            } else {
                "（与保存的相同）"
            }
        );
        eprint!("允许吗？[y/N] ");
        let _ = std::io::stderr().flush();
        let ok = ask(deadline);
        eprintln!(
            "{}",
            if ok {
                "已更新。"
            } else {
                "已拒绝（或超时）。"
            }
        );
        ok
    }

    fn saved(&self, name: &str, _: &str, title: &str) {
        eprintln!("\n「{name}」保存了新的登录「{title}」。");
    }

    fn queries_limited(&self, _: &[u8; 32], name: &str, _: &str) {
        eprintln!("\n「{name}」短时间内查询了太多网站，已暂时停止回答它的查询。");
    }

    fn authorize_search(&self, r: &SearchRequest, deadline: std::time::Instant) -> bool {
        eprintln!(
            "\n「{}」（{}）请求在全部条目中搜索「{}」。允许后到下次锁定前不再询问。",
            r.pairing_name, r.browser, r.query
        );
        eprint!("允许吗？[y/N] ");
        let _ = std::io::stderr().flush();
        let ok = ask(deadline);
        eprintln!(
            "{}",
            if ok {
                "已允许。"
            } else {
                "已拒绝（或超时）。"
            }
        );
        ok
    }

    fn open(&self, name: &str, _: &str, item_id: Option<&str>) {
        eprintln!(
            "\n「{name}」请求打开 Keevo{}。",
            item_id.map_or(String::new(), |i| format!("中的条目 {i}"))
        );
    }

    fn unlock_requested(&self, name: &str, _: &str) {
        eprintln!("\n「{name}」请求解锁 Keevo。");
    }
}

/// 在另一个线程读终端，到截止时间仍未回答即按拒绝处理。
fn ask(deadline: std::time::Instant) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let ok = std::io::stdin().lock().read_line(&mut line).is_ok()
            && line.trim().eq_ignore_ascii_case("y");
        let _ = tx.send(ok);
    });
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    rx.recv_timeout(left).unwrap_or(false)
}

struct AutoConfirm;

impl PairingPrompt for AutoConfirm {
    fn confirm(&self, _: [u8; 6], name: &str, _: &str, _: std::time::Instant) -> bool {
        eprintln!("[auto-confirm] 已自动确认「{name}」的配对");
        true
    }

    fn authorize_fill(&self, r: &FillRequest, _: std::time::Instant) -> FillDecision {
        eprintln!(
            "[auto-confirm] 已自动允许在 {} 上取用「{}」",
            r.site, r.title
        );
        FillDecision::ThisSite
    }

    fn confirm_update(&self, r: &WriteRequest, _: bool, _: std::time::Instant) -> bool {
        eprintln!("[auto-confirm] 已自动允许更新 {} 上的密码", r.site);
        true
    }

    fn saved(&self, name: &str, _: &str, title: &str) {
        eprintln!("[auto-confirm] 「{name}」保存了新的登录「{title}」");
    }

    fn authorize_search(&self, r: &SearchRequest, _: std::time::Instant) -> bool {
        eprintln!("[auto-confirm] 已自动允许搜索「{}」", r.query);
        true
    }

    fn open(&self, name: &str, _: &str, item_id: Option<&str>) {
        eprintln!(
            "[auto-confirm] 「{name}」请求打开条目 {}",
            item_id.unwrap_or("-")
        );
    }

    fn unlock_requested(&self, name: &str, _: &str) {
        eprintln!("[auto-confirm] 「{name}」请求解锁");
    }
}

fn main() -> ExitCode {
    if !cfg!(debug_assertions) {
        eprintln!("keevo-dev-service 只能以 debug 构建运行。");
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("错误：{e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let auto_confirm = args.iter().any(|a| a == "--auto-confirm");
    let dir = match args
        .iter()
        .position(|a| a == "--dir")
        .and_then(|i| args.get(i.saturating_add(1)))
    {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var("HOME")?).join("Library/Application Support/Keevo-Dev"),
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;

    eprintln!(
        "⚠️  Keevo 开发服务：仅供开发，账户密钥以明文保存在 {}，切勿存放真实数据。",
        dir.display()
    );
    // 本地开发演示条目的网址：浏览器测试在随机端口上提供登录页
    let local_url = args
        .iter()
        .position(|a| a == "--local-url")
        .and_then(|i| args.get(i.saturating_add(1)))
        .map_or("http://localhost:3000", String::as_str);
    let vault = Arc::new(Mutex::new(open_or_create_demo(&dir, local_url)?));
    let key = load_or_create_service_key(&dir.join("service-key"))?;
    let prompt: Arc<dyn PairingPrompt> = if auto_confirm {
        Arc::new(AutoConfirm)
    } else {
        Arc::new(TerminalPrompt)
    };

    let svc = VaultService::new(Arc::clone(&vault), key, prompt, PeerPolicy::DevSameUserOnly)?;
    if auto_confirm {
        spawn_test_commands(vault, svc.clone(), dir.join("dev-secret-key.txt"));
    }
    // 演示保险库已解锁：读入配对记录（存在加密数据库中，spec/ipc.md §4.2）
    svc.load_pairings()?;
    let socket = keevo_ipc::paths::socket_path()?;
    let listener = bind(&socket)?;
    eprintln!("正在监听 {}", socket.display());
    // 自动化测试据此判断服务已就绪
    println!("READY");
    std::io::stdout().flush()?;
    svc.serve(&listener);
    Ok(())
}

/// 自动化测试（`--auto-confirm`）：从标准输入读 `lock` 与 `unlock`，模拟用户在 Keevo 中锁定与解锁（浏览器测试：
/// 菜单打开时 Keevo 已锁定，解锁后菜单自动显示条目）。与 Keevo.app 一样，之后向扩展推送 `locked` / `unlocked`
/// 事件。结果写到标准错误，测试据此等待。
fn spawn_test_commands(vault: Arc<Mutex<Vault>>, svc: VaultService, secret_key: PathBuf) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            {
                let Ok(mut vault) = vault.lock() else { break };
                run_test_command(&mut vault, line.trim(), &secret_key);
            }
            // 放开保险库之后再推送
            svc.push_lock_state();
        }
    });
}

fn run_test_command(vault: &mut Vault, command: &str, secret_key: &Path) {
    match command {
        "lock" => {
            vault.lock();
            eprintln!("[test] 已锁定");
        }
        "unlock" => {
            let unlocked = fs::read_to_string(secret_key)
                .map_err(|e| e.to_string())
                .and_then(|text| AccountSecretKey::parse(text.trim()).map_err(|e| e.to_string()))
                .and_then(|sk| vault.unlock(DEMO_PASSWORD, &sk).map_err(|e| e.to_string()));
            match unlocked {
                Ok(()) => eprintln!("[test] 已解锁"),
                Err(e) => eprintln!("[test] 解锁失败：{e}"),
            }
        }
        _ => {}
    }
}

fn open_or_create_demo(dir: &Path, local_url: &str) -> Result<Vault, Box<dyn std::error::Error>> {
    let db = dir.join("vault.sqlite");
    let sk_path = dir.join("dev-secret-key.txt");
    if db.exists() {
        let mut vault = Vault::open(&db)?;
        let sk = AccountSecretKey::parse(fs::read_to_string(&sk_path)?.trim())?;
        vault.unlock(DEMO_PASSWORD, &sk)?;
        return Ok(vault);
    }
    // 演示保险库使用规范允许的最小 KDF 参数，启动更快
    let params = KdfParams::new(
        KdfParams::MIN_M_KIB,
        KdfParams::MIN_T,
        1,
        keevo_crypto::Id128::random()?.as_bytes().to_owned(),
    )?;
    let (mut vault, sk) = Vault::create(&db, DEMO_PASSWORD, params)?;
    write_private(&sk_path, sk.to_display_string().as_bytes())?;

    let vault_id = vault
        .vaults()?
        .first()
        .map(|v| v.id)
        .ok_or("no default vault")?;
    let field = |kind, label: &str, purpose, value: &str| NewField {
        kind,
        label: label.into(),
        purpose,
        data: FieldData::Text(value.into()),
    };
    for (title, user, pw, url) in [
        (
            "GitHub（演示）",
            "octocat",
            "demo-github-password",
            "https://github.com",
        ),
        (
            "Example（演示）",
            "demo@example.com",
            "demo-example-password",
            "https://example.com",
        ),
        (
            "本地开发（演示）",
            "admin",
            "demo-local-password",
            local_url,
        ),
    ] {
        vault.create_item(
            vault_id,
            ItemType::Login,
            title,
            vec![
                field(FieldKind::Text, "用户名", Some(Purpose::Username), user),
                field(FieldKind::Concealed, "密码", Some(Purpose::Password), pw),
                field(FieldKind::Url, "网站", None, url),
            ],
        )?;
    }
    eprintln!("已创建演示保险库：{}", db.display());
    Ok(vault)
}

fn load_or_create_service_key(path: &Path) -> Result<StaticKeypair, Box<dyn std::error::Error>> {
    if let Ok(hex) = fs::read_to_string(path) {
        let hex = hex.trim();
        let mut bytes = Zeroizing::new([0u8; 32]);
        if hex.len() != 64 {
            return Err("service-key 格式错误".into());
        }
        for (slot, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            *slot = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
        }
        return Ok(StaticKeypair::from_private(bytes));
    }
    // M1 中服务静态密钥由 Secure Enclave 包裹后存成文件（ADR-0003）
    let key = StaticKeypair::generate()?;
    let hex: String = key
        .export_private()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    write_private(path, hex.as_bytes())?;
    Ok(key)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
