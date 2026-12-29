# Keevo

> 开源、本地优先、以安全为核心的个人数字保险库。

Keevo 保存你的密码、双因素验证、SSH 密钥、API 令牌、数据库凭证和环境变量。数据默认只在你的设备上；需要多设备时，通过你自己的 iCloud、云盘或 NAS 端到端加密同步。除了你，没有人能读取，包括我们。

> **状态：Alpha（0.1.0-alpha.5，内测）**。macOS 应用、Chrome 扩展、SSH Agent 与命令行工具已经可以使用；数据只保存在本机，还没有同步。这是早期版本，**还没有经过第三方安全审计**（目前的评审由 AI 模型完成，见 [docs/reviews/](docs/reviews/)）。请保管好应急包，把备份放到另一块硬盘，试用期间先保留原来的密码管理器。安装前请阅读[安装说明](docs/alpha/install.md)（应用没有经过 Apple 公证，需要先用 Sigstore 核对下载的文件）。

## 核心理念

- **安全至上**：
  - 主密码与 128 位账户密钥共同派生密钥（2SKD）。
  - 元数据同样加密。
  - 规范先行；1.0 前完成第三方审计并公开报告（尚未进行）。
- **隐私设计**：零遥测；同步文件中只有不透明的密文。
- **本地优先**：无需账户、无需网络即可完整使用。
- **自托管**：同步可以只走你自己的存储，不需要运行任何服务端。
- **卓越体验**：原生 macOS 应用与 Chrome 扩展，对标一流的密码管理器。

支持平台：搭载 Apple 芯片的 Mac（暂不支持 Intel），macOS 15 及以上，Google Chrome。其他 Chromium 系浏览器要先按[白名单流程](docs/browser-allowlist.md)核实后加入。

## 文档

| 内容 | 位置 |
|---|---|
| 产品与技术设计 | [docs/](docs/README.md) |
| 威胁模型与安全设计 | [docs/security.md](docs/security.md) |
| 规范（加密、修订模型、保险库格式、本地通信、导出等）与冻结清单 | [spec/](spec/README.md) |
| 路线图 | [docs/roadmap.md](docs/roadmap.md) |
| 安装与发布说明（Alpha） | [docs/alpha/install.md](docs/alpha/install.md)、发布说明（[0.1.0-alpha.5](docs/alpha/release-notes-0.1.0-alpha.5.md)、[0.1.0-alpha.4](docs/alpha/release-notes-0.1.0-alpha.4.md)、[0.1.0-alpha.3](docs/alpha/release-notes-0.1.0-alpha.3.md)、[0.1.0-alpha.2](docs/alpha/release-notes-0.1.0-alpha.2.md)、[0.1.0-alpha.1](docs/alpha/release-notes-0.1.0-alpha.1.md)） |

## 仓库结构

```
crates/keevo-crypto/   密码学边界：2SKD、加密信封、密钥集（实现 spec/crypto.md）
crates/keevo-format/   数据模型：记录映射、修订图、HLC、因果合并（实现 spec/revisions.md）
crates/keevo-store/    本地 SQLite 存储，只存密文
crates/keevo-core/     账户、解锁状态机、保险库与条目操作
crates/keevo-ffi/      UniFFI 导出给 Swift
crates/keevo-ipc/      本地通信协议（spec/ipc.md）：分帧、Noise 配对与会话
crates/keevo-service/  Vault Service 的 socket 服务与开发服务
crates/keevo-native-host/  由浏览器启动的转发进程，校验父进程代码签名
crates/keevo-generator/  密码生成器（App 与扩展共用）
crates/keevo-site/     可注册域名与同站判断（Public Suffix List，扩展用）
crates/keevo-wasm/     扩展使用的 WASM 客户端
crates/keevo-macos/    代码签名校验（唯一允许 unsafe 的 crate）
apps/macos/            macOS 应用（M0：SwiftUI 空壳 + 端到端冒烟测试）
apps/browser-extension/  Chrome 扩展（M0 原型）
spec/                  可审计的规范、独立参考实现与测试向量
design/                设计系统：令牌（单一来源）、生成脚本与对比度报告
fuzz/                  模糊测试目标（nightly + cargo-fuzz）
tools/                 构建工具
docs/                  设计文档与架构决策记录（ADR）
scripts/               CI 检查脚本
supply-chain/          cargo-vet 供应链审计记录
```

## 开发

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
scripts/build-macos.sh --smoke     # 构建 macOS 空壳应用并运行 Swift 端冒烟测试
scripts/build-extension.sh --test  # 构建浏览器扩展并运行端到端测试
scripts/package-release.sh         # 组装发布包：Keevo.app 的磁盘映像、扩展的 zip、SHA-256（正式发布由 v* 标签触发 .github/workflows/release.yml）
```

### 在 Chrome 中试用扩展原型（只用演示数据）

这是开发时的流程。日常使用时扩展内置在 Keevo.app 中，安装方法见[安装说明](docs/alpha/install.md)。

1. `scripts/build-extension.sh`，然后在 `chrome://extensions` 打开开发者模式，用「加载已解压的扩展程序」选择 `apps/browser-extension/dist`。
2. `scripts/install-native-host-dev.sh`：为本机 Chrome 安装开发版 native host 清单（`--uninstall` 卸载）。
3. `cargo run -p keevo-service --bin keevo-dev-service`：启动开发服务，它会创建只含示例数据的演示保险库。
4. 点开扩展，选择「与 Keevo 配对」，核对验证码后在终端中输入 `y`；然后打开 github.com 的登录页，点开扩展填充演示账户。

完整流程与规则见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 安全

请按 [SECURITY.md](SECURITY.md) 私下报告漏洞，不要提交公开 issue。

## 许可证

Keevo 按目录采用不同的许可证：
- 核心库与规范：MIT OR Apache-2.0
- 客户端应用：GPL-3.0-or-later，附加 App Store 许可

详见 [LICENSE](LICENSE)。
