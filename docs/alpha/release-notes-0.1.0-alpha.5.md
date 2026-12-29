Keevo 0.1.0-alpha.5：应急包可以选择印上主密码。忘记主密码时，Keevo 无法替你重置，以前只能靠自己手写在应急包上的那一份；现在保存应急包时可以直接把主密码印上去。其余功能与已知限制见 [0.1.0-alpha.1 的发布说明](https://github.com/xiaoowen/keevo/releases/tag/v0.1.0-alpha.1)与 [0.1.0-alpha.4 的发布说明](https://github.com/xiaoowen/keevo/releases/tag/v0.1.0-alpha.4)，下文写明有变化的部分。

> **开始试用之前**（2026-12-29 补充，[最新的安装说明](https://github.com/xiaoowen/keevo/blob/master/docs/alpha/install.md)）：
> - 只支持搭载 Apple 芯片（M 系列）的 Mac，在 Intel Mac 上无法打开。
> - 还没有经过第三方安全审计，目前的评审由 AI 模型完成。试用期间请先保留原来的密码管理器和其中的数据。
> - 默认的备份文件夹和数据在同一块硬盘上，请在"设置 → 备份"中把位置改到外置硬盘等其他位置。

**安装或更新之前请先阅读[安装说明](https://github.com/xiaoowen/keevo/blob/v0.1.0-alpha.5/docs/alpha/install.md)**：应用没有经过 Apple 公证，安装前要用 Sigstore 核对下载的文件，第一次打开需要在系统设置中放行。

**从 0.1.0-alpha.4 更新**：按安装说明的"更新"一节替换 `Keevo.app`，打开新版本后在 `chrome://extensions` 中点 Keevo 卡片上的"重新加载"（这一版扩展的功能没有变化，重新加载后显示新的版本号）。数据与浏览器的配对都会保留。从 0.1.0-alpha.2 或更早的版本更新时，另按 [0.1.0-alpha.3 的发布说明](https://github.com/xiaoowen/keevo/releases/tag/v0.1.0-alpha.3)重新安装一次扩展。

## 新功能

- **把主密码印在应急包上**：首次使用的"保存应急包"一步，以及"设置 → 安全 → 重新保存应急包"，都新增了"把主密码印在应急包上"。
  - 默认不勾选，也不记住上次的选择。不勾选时和以前一样，应急包上留出空白，由你决定是否手写。
  - 印出的是核对过的主密码：首次使用时是上一步刚设置的；重新保存时是验证身份所用的主密码。如果是用 Touch ID 验证的，勾选后要再输入一次主密码，在这台 Mac 上核对通过后才能保存或打印。
  - 主密码单独印在一个框里，用等宽字体，空格印成 ␣，太长时换行、不截断。印出的形式与解锁时的处理一致（例如全角空格印成普通空格），照着输入就能解锁。超过 200 个字符的主密码一页印不下，会提示改为手写。
  - 二维码仍然只含账户密钥。
  - 主密码只在应急包界面打开期间留在内存中，关闭界面或锁定时清除。

**请注意**：印上主密码后，**拿到这页纸和你的保险库数据（数据库文件、备份或导出文件）的人，就能打开保险库**。建议直接打印，不要保存 PDF；把这页纸存放在只有你能拿到的地方。不印主密码时，应急包泄露后保险库仍然有主密码保护（详见[威胁模型](https://github.com/xiaoowen/keevo/blob/v0.1.0-alpha.5/docs/security.md) A1）。

## 修复

- **依赖**：serde_json 升级到 1.0.157（RUSTSEC-2026-0649、RUSTSEC-2026-0650、RUSTSEC-2026-0659，都在反序列化）。Keevo 不使用 `RawValue`，也不把 JSON 反序列化为以 bool 为键的 map，不受实际影响。另外替换了被撤回的 serde 1.0.229 与 ecdsa 0.17.0。

## 已知限制

与 0.1.0-alpha.4 相同：没有同步，不会自动安装更新，只支持 Chrome，不能导入 KeePass（KDBX），构建尚不可复现。

## 反馈

- 问题与建议：在 GitHub 上提 issue。
- **安全问题请不要公开提 issue**，使用仓库的 Security → Report a vulnerability（见 [SECURITY.md](https://github.com/xiaoowen/keevo/blob/v0.1.0-alpha.5/SECURITY.md)）。
