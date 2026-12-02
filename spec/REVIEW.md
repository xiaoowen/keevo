# Keevo 规范评审说明

感谢你愿意评审 Keevo 的规范。这份说明告诉你：要评审什么、按什么顺序读、我们最担心哪些地方、哪些问题已经知道不必再报，以及怎样反馈。

- **评审对象**：`spec/` 下的 4 份 1.0 规范（2026-11-18 冻结），以及实现它们的 Rust 代码。冻结之后的评审重点是：实现是否符合已冻结的规范，以及冻结范围之外的新格式（见 [README.md](README.md)）
- **已完成的评审**：2026-11-18 的四轮模型评审，报告与处理记录都在 [docs/reviews/](../docs/reviews/)。其中的发现都已处理；欢迎你检验这些修复是否正确，但不必重复报告原问题
- **预计时间**：核心部分（§3 的必读项）约 1 天；全部约 2–3 天
- **请在反馈中注明你评审时的提交哈希**（`git rev-parse HEAD`）
- **每一轮的范围**：见 §0（当前一轮）与 §0.1（上一轮，已完成）

## 0. 第六轮评审（2026-12-01）：浏览器协议 v2–v4、导出文件第 2 版与开发者功能的三份规范

这一轮评审尚未冻结的协议与格式，目标是判断能否冻结。评审通过、处理完发现后，它们并入[冻结清单](README.md)。

**结果**（2026-12-01）：正式评审完成（[报告](../docs/reviews/2026-12-01-model-review-round6.md)），确认 15 项发现（9 中、6 低），没有严重或高的发现，另有 10 项冻结前必须修改的条文。全部条文已改入规范、全部发现已修复（[处理记录](../docs/reviews/2026-12-01-model-review-round6-response.md)）。确认评审（2026-12-02，[报告](../docs/reviews/2026-12-02-model-review-round6-confirmation.md)）确认 5 项剩余问题（3 中、1 低、1 建议），已处理（[处理记录](../docs/reviews/2026-12-02-model-review-round6-confirmation-response.md)）。第二次确认评审（[报告](../docs/reviews/2026-12-02-model-review-round6-confirmation2.md)）确认 3 项问题（1 中、2 建议），判 7 个对象可以冻结、协议 v2 与导出文件第 2 版修改后可以冻结；已处理（[处理记录](../docs/reviews/2026-12-02-model-review-round6-confirmation2-response.md)）。第三次确认评审（[报告](../docs/reviews/2026-12-02-model-review-round6-confirmation3.md)）确认 3 项问题（1 中、2 建议），判断与上一次相同；已处理（[处理记录](../docs/reviews/2026-12-02-model-review-round6-confirmation3-response.md)）。第四次确认评审（[报告](../docs/reviews/2026-12-02-model-review-round6-confirmation4.md)）判 8 个对象可以冻结，导出文件第 2 版修改后可以冻结（3 项建议，都在内存分项上界）。作者决定先冻结这 8 个：协议 v2–v4（ipc.md 3.0）与密钥引用、命令行、SSH Agent（各 1.0），2026-12-02 并入[冻结清单](README.md)。导出文件第 2 版的 3 项已处理（[处理记录](../docs/reviews/2026-12-02-model-review-round6-confirmation4-response.md)，export.md 2.5）。第五次确认评审（[报告](../docs/reviews/2026-12-02-model-review-round6-confirmation5.md)）判它修改后可以冻结；剩余 2 项建议处理之后（[处理记录](../docs/reviews/2026-12-02-model-review-round6-confirmation5-response.md)），2026-12-02 冻结（export.md 3.0）。第六轮评审的 9 个对象至此全部冻结。下面是这一轮开始时的评审说明，保留原样。

- **此前没有评审过**：浏览器协议 v2–v4（M1.3 起陆续加入，前四轮只覆盖 v1）、[secret-refs.md](secret-refs.md)、[cli.md](cli.md)、[ssh-agent.md](ssh-agent.md)（第五轮只看了 §4.1 策略的存放）。导出文件第 2 版与 SSH Agent 的 ECDSA、RSA 是 2026-12-01 新增的。
- **没有预审**：这一轮没有先用 Claude 子代理预审，请按当前版本直接评审。
- **评审的性质**：作者对自己项目的设计与实现评审，目的是在冻结前找出规范不严密、实现与规范不一致的地方并修复。验证用单元测试、属性测试或模糊测试，只作用于临时数据。每条发现写到能定位与修复即可：哪条性质不成立、在哪条规则或哪段代码、前提、影响、修改建议。不需要攻击步骤或利用代码。
- **评审提交**：以作者交给你的提交为准，开始前用 `git rev-parse HEAD` 确认，并写进报告。
- §1–§7 的背景、威胁模型、严重程度与反馈方式仍然适用；§4、§5 是 1.0 冻结时的内容，已知问题以 [docs/roadmap.md](../docs/roadmap.md) 与本节的"不必报告"为准。

| 对象 | 规范 | 实现与测试 | 优先级 |
|---|---|---|---|
| 协议 v2：保存与更新 | [ipc.md](ipc.md) §5.5、§6 | `crates/keevo-ipc/src/service.rs`（`prepare_write`、`resolve_write`）、`crates/keevo-service/src/write.rs`、`pairing.rs`（频率限制、授权记录） | **必读** |
| 协议 v3：搜索、打开、解锁 | ipc.md §5.6 | `service.rs`（`Search`、`Open`、`Unlock`，`search_allowed`、`attention_gate`）、`crates/keevo-service/src/server.rs`（`AuthorizeSearch`） | **必读** |
| 协议 v4：上次使用、相似域名、最近使用 | ipc.md §5.7 | `service.rs`（`candidates_reply`、`recent_reply`）、`crates/keevo-service/src/backend.rs`（排序、`lookalike`、`recent`）、`crates/keevo-site/src/lookalike.rs`（含 punycode 解码）、`crates/keevo-core/src/vault/stats.rs`；`crates/keevo-ipc/src/tests.rs` 的 `v4_*` | **必读** |
| 锁定事件推送 | ipc.md §5.4、§5.6"配合" | `server.rs`（`Slot`、`push_lock_state`、`push_pending`）、`crates/keevo-ffi/src/lib.rs`（`lock`、`after_unlock`） | 推荐 |
| 导出文件第 2 版（带附件） | [export.md](export.md) §6 | `crates/keevo-crypto/src/export.rs`（`seal_export_v2`、`split_v2`、`open_export_v2`）、`crates/keevo-core/src/export.rs`、`import/keevo.rs`（`take_attachment`）、`vault.rs` 的 `import_items`；独立实现 `spec/reference/generate_vectors.py` 与向量 `spec/test-vectors/export-v2.json`；模糊测试 `export_open` | **必读** |
| 密钥引用 | [secret-refs.md](secret-refs.md) 0.1 | `crates/keevo-core/src/secret_ref.rs`；模糊测试 `secret_ref_parse` | **必读** |
| 命令行协议与会话授权 | [cli.md](cli.md) 0.3 | `crates/keevo-ipc/src/cli.rs`、`crates/keevo-service/src/cli.rs`、`origin.rs`、`developer.rs`；`crates/keevo-cli/src`（`run.rs`、`mask.rs`）；测试 `crates/keevo-cli/tests/cli.rs`、`crates/keevo-service/tests/developer.rs` | **必读** |
| SSH Agent | [ssh-agent.md](ssh-agent.md) 0.6 | `crates/keevo-ssh/src`（`wire.rs` 的 mpint、`agent.rs`、`key.rs`）、`crates/keevo-crypto/src/ecdsa_p256.rs`、`rsa_sign.rs`、`crates/keevo-service/src/agent.rs`、`crates/keevo-core/src/vault.rs`（策略）；测试 `crates/keevo-ssh/tests/openssh.rs`（与 `ssh-keygen` 的互通与逐字节比对）、`crates/keevo-service/tests/developer.rs`；模糊测试 `ssh_agent_request`、`ssh_private_key_parse` | **必读** |
| 扩展一侧的约定 | ipc.md §5.5–§5.7 的"扩展的约定"、[docs/security.md](../docs/security.md) §12 | `apps/browser-extension/src`（`background.ts`、`content.ts`、`menu.ts`、`shared.ts`、`popup.ts`）；`apps/browser-extension/test/browser.mjs`、`corpus.mjs` | 推荐 |

**这一轮最希望你回答的问题**：每个问题对应规范声称的一条性质。请判断它成立 / 不成立 / 有条件成立，并说明理由；不成立时写明是哪条规则或哪段代码、什么前提、什么影响、建议怎样改。问题分三组，评审可以一次做完，也可以按组分开做。

**第一组：浏览器协议**

- **IP1 版本协商**：v4 的相似域名提示是一项安全提示。`unsupported_version` 是握手之前、未经认证的控制帧，扩展收到后降一级重连，直到 Service Worker 重启。版本写进 Noise prologue，是否足以保证握手完成后双方的版本一致？扩展是否可能在 §1 的威胁模型内一直停在较低的版本？如果可能，应该怎样改（例如记住已经成功的最高版本）？
- **IP2 写操作的限制**：`save` 不需要确认、同一配对 10 分钟内最多 5 个，保存后自动为该站点授权；`update` 每次在原生界面确认，等待期间一次一个。配对被冒用时（ipc.md §6 的残余风险），这些限制是否把影响控制在规范所写的范围内？`save` 之后的自动授权是否授出了多于新条目本身的东西？`update` 的回复是否只含规范列出的内容，不带旧密码的任何信息？
- **IP3 不需要授权的查询**：`candidates` 不需要用户允许。v4 起它多了 `last_used`（几个账户中最近使用的是哪个；使用记录也包括在 Keevo 中复制、命令行取用与 SSH 签名）与 `lookalike`（不匹配的网址最像哪个保存过的网站）。相对 v3，它向配对方多公开了哪些信息？ipc.md §6 对此的说明是否完整？§5.2 的频率限制（10 分钟内 60 个不同站点）是否仍然合适？如果需要收窄，建议怎样做？
- **IP4 `recent` 复用搜索的允许**：只在这次解锁后允许过 `search` 时回答，从不另外询问。它给出的"最近使用的 5 个登录"（含顺序）是否超出了搜索已能得到的信息？
- **IP5 相似域名的判断**：只比较可注册域名；嵌入子域名 > 形近（punycode 解出后归一同形字）> 只差一处；保存的域名第一个标签少于 4 个字符时不做后两种；只差公共后缀不算。它是提示，不是边界。误报与漏报是否在可接受的范围？punycode 解码与各项上限能否保证对任意主机名的处理有界（不 panic，计算量有上限）？
- **IP6 事件推送的并发**：处理线程从处理一帧到发完输出一直持有连接的锁；推送方只尝试加锁，拿不到时置位 `pending`，由持有者放开后补发。Noise 的发送计数与写入顺序是否始终一致？是否不会死锁、不会永久丢失事件、锁定之后不会再发出 `unlocked`？
- **IP7 扩展的约定**（推荐）：页内菜单的"搜索全部条目…"经 `storage.session` 中一次性的意图（30 秒）打开弹窗；新密码框旁的"生成密码"只填锚点所在的表单，在跨站 iframe 中不填；网址像保存过的网站时不提示保存、不能新建登录。实现是否保证这些约定：意图只用一次、过期失效；生成的密码只进锚点所在表单的新密码框；页面内容不会改变这些判断的结果？

**第二组：导出文件第 2 版与密钥引用**

- **EX1 分段与 AAD**：每段的 AAD 为 文件头 ‖ 种类 ‖ 序号 ‖ 最后一段标记，nonce 各自随机，HKDF 的 `info` 与第 1 版不同。没有导出密码时，对段的调换、删去、截断、追加、跨文件拼接，以及对长度字段的改动，是否都会在导入时被检出？
- **EX2 清单与块的对应**：块按清单中附件出现的顺序、按 `size` 分配；每个附件核对每块长度、总长度与 SHA-256；任何不符整次导入失败。是否保证附件内容只会挂到它所属的条目，导入要么完整、要么失败？写出方为没有承诺的旧附件在导出时现算 SHA-256，是否合适？
- **EX3 版本的选择**：没有附件时仍写第 1 版；清单的 `version` 必须与文件的版本一致；明文 JSON 没有第 2 版；第 1 版中带 `attachment` 成员即拒绝。这些规则是否严密？旧版读取方遇到第 2 版的行为是否正确？
- **EX4 资源**：派生密钥之前先按长度切段；段数只受文件大小（512 MiB）约束，最小的段 45 字节。导入对任意输入文件的内存与 CPU 是否有界，例如大量极小的段，或接近 256 MiB 的清单再加块？§6.4"峰值约为文件三倍"的估计是否成立？
- **EX5 导入的原子性与撤销**：附件与条目在同一个事务中写入；带附件的条目不算重复；撤销导入时进入最近删除。是否有附件残留或丢失的路径？
- **SR1 歧义与优先级**：ID > 完全相同（NFC）> 忽略大小写，第一步有结果就停。这是否违背了"歧义即报错"的目标？例如引用 `keevo://个人/github.com/密码` 原本按忽略大小写解析到标题为 `GitHub.com` 的条目；之后保险库中多了一个标题恰为 `github.com` 的条目（例如经协议 v2 的 `save`，它以主机名为标题，或经一次导入），同一个引用就改为解析到新条目，而使用者得不到提示。标题恰好是 32 位十六进制、等于另一条目的 ID 时呢？规则应该怎样改？
- **SR2 语法与解码**：百分号解码、控制字符、长度上限、段数、`profile` 与第 4 段互斥。是否每个引用只有一种解析结果？生成（§5）与解析是否互逆？
- **SR3 连接串**：用户名、密码、数据库名百分号编码，主机与"连接参数"原样拼接。生成的 URI 的结构是否只由模板决定？字段值中含 `@`、`/`、`?`、`#`，或"连接参数"中含 `sslmode=disable` 时会怎样？这算不算问题，应该编码还是拒绝？

**第三组：命令行与 SSH Agent**

- **CL1 会话授权的范围**：授权按终端会话，而不是按引用或命令。授权之后，同一会话中的进程（包括 `keevo run` 启动的子进程）调用 CLI 都不再确认，可以读取任意条目（`keevo item get --reveal`）。这个范围是否合适？是否应该收窄，例如只允许 `.env.keevo` 中的引用、按命令授权，或把 `resolve` 与读取任意条目分开授权？
- **CL2 会话键**：由内核读取对端进程，有终端时为（终端设备，最早使用同一终端的祖先的 pid 与启动时间），没有终端时为父进程。实现是否与 cli.md §5 的定义一致，只把同一个终端会话中的进程归为一个会话？读取对端身份的几个步骤之间是否存在竞态？pid 复用与启动时间的比较是否严密？
- **CL3 确认的频率**：同一时间只显示一个确认，拒绝后同一会话 10 秒内直接 `denied`。这是否足以避免反复弹出的确认干扰用户、导致误点？`lock` 不需要授权，任何同用户进程都能锁定 Keevo，是否合适？
- **CL4 输出**：`read` 输出到终端时要求 `--reveal`；`inject` 写出的文件为 0600，覆盖要求 `--force`；遮蔽不是安全边界（已写明）。还有没有让秘密意外落盘、进入 shell 历史或日志的路径？
- **SA1 消息解析**：单条消息上限 256 KiB；多余字节、长度越界与不支持的请求一律失败。解析是否对任意输入有界：不 panic、内存有上限、出错后连接的状态一致？
- **SA2 转发与 session-bind**：Ed25519、ECDSA P-256 与 RSA 主机密钥验证签名，其他算法记为"未验证"，只用于显示；一个连接上收到 `is_forwarding` 为真的绑定之后逐次确认。实现是否符合 §5？不发送 session-bind 的客户端（旧版 OpenSSH 或其他实现）怎样处理，规范是否写清楚了？经转发的请求在什么情况下会被当作本地请求，从而按 `session` 或 `unlocked` 策略不经确认就签名？
- **SA3 来源会话**：没有终端时，SSH 的会话是"最近的应用祖先"，CLI 是父进程（cli.md §5，实现中有意不同）。同一个应用（例如编辑器）下的所有后台进程因此共用一次确认。这个差异是否合理？
- **SA4 策略**：`unlocked` 在解锁期间对任何同用户进程自动签名，只记录与提示。界面与文档对它的风险说明是否足够？第五轮 L4、C5、M3 对策略存放的修复是否到位？
- **SA5 私钥导入**：bcrypt 轮数上限 1024、校验数、PKCS#8 v2 公钥一致、算法与 RSA 的位数取自公钥而不先要口令。导入对任意私钥文件的计算量是否有界？是否只会接受私钥与公钥一致的密钥？
- **SA6 ECDSA P-256 与 RSA**（2026-12-01 加入，ssh-agent.md 0.6 §3）：ECDSA 用 RFC 6979 的确定性 k；RSA 是 PKCS#1 v1.5，私钥运算盲化，按 `flags` 选择 `rsa-sha2-256` / `rsa-sha2-512`、不提供 SHA-1，模数 2048–8192 位；导入时核对私钥与公钥一致（ECDSA 的点、RSA 的 `n = p·q` 与 `iqmp`），RSA 与 ECDSA 的 PEM 只说明转换方法。mpint 的解析（拒绝负数、接受开头多余的零）与写出是否正确？签名是否总是使用请求指定的密钥与算法，并保持 RFC 6979 与盲化的前提？session-bind 新增的 ECDSA 与 RSA 主机密钥验证（RSA 主机密钥接受 1024 位起）是否合适？
  - **供应链**：这两种算法依赖 RustCrypto 的 20 个 crate，作者决定用 `cargo vet trust` 信任它们的发布者而不是逐个审计（`docs/governance.md` §4、`supply-chain/audits.toml`）。欢迎评价这个决定与它的代价；常数时间依赖上游，不必在本轮证明。

**冻结判断**：请对上表的每个对象（分组评审时为本组涉及的对象）给出"可以冻结 / 修改后可以冻结 / 暂不冻结"，并列出冻结前必须修改的条文（格式同第五轮报告 §1）。

**不必报告**：
- KeePass KDBX 4 导入暂不做；生成新的 SSH 密钥只生成 Ed25519；ECDSA P-384 / P-521、DSA 与安全密钥（`sk-*`）不支持。
- 父进程校验可被 fork→exec 绕过（ipc.md §3.2，已降为纵深防御）；CLI 不校验服务（cli.md §2）；冒充 Vault Service 的同用户进程（ipc.md §6 残余风险）。
- 输出遮蔽不是安全边界（cli.md §7）。
- 导出与导入在内存中处理、文件上限 512 MiB（export.md §6.4）。但如果能造成远超文件大小三倍的内存，请报告。
- 相似域名判断的个别漏判（它是提示，不是边界），除非能说明系统性的问题。
- 同步、设备证书与同步文件格式（M2）；Noise 依赖内部的密钥副本未清零（docs/security.md §9）。
- 前五轮处理记录中写明"暂不处理"的项。

**复现**（在 §6 之外）：

```bash
cargo test --workspace
.venv/bin/python -I spec/reference/generate_vectors.py --check   # 含 export-v2.json
scripts/build-extension.sh --test   # 需要 Chrome 与 Node.js：扩展端到端、真实浏览器、自动填充语料
scripts/package-macos.sh --verify   # 需要 macOS：打包产物的真实浏览器链路，CLI 与 Agent 的 cdhash 校验
```

## 0.1 第五轮评审（2026-11-20，已完成）：M1.5 新增的草案格式

这一轮只评审 M1.5 新增、尚未冻结的格式，以及处理不可信输入的新代码。评审通过、处理完发现后，这些草案并入冻结清单。

**结果**（2026-11-20）：正式评审之后又做了六次确认评审，每次的发现都已处理（[docs/reviews/](../docs/reviews/)）。附件（crypto §8.9、vault-format §2.5、revisions §7.3）与导出文件（export.md 1.0）已并入[冻结清单](README.md)。导出密码的强度筛选不属于格式，它是启发式的、不保证完备，作者决定不把完备性作为冻结条件（第六次确认评审的处理记录）；已知局限见 export §3。下面是这一轮开始时的评审说明，保留原样。

**预审**：正式评审之前，作者先用 Claude 子代理做了一轮预审，并修复了它发现的问题：[报告](../docs/reviews/2026-11-20-pre-review.md)，[处理记录](../docs/reviews/2026-11-20-pre-review-response.md)。子代理与作者是同一个模型，盲区相关，所以预审不能代替这一轮。请按修复之后的版本评审；也请检验这些修复是否到位，尤其是恢复（K1、K2）与附件的回收（K5、K6、K14）。§1–§7 是 1.0 冻结时的评审说明，背景与威胁模型仍然适用；§5 的"已知问题"表反映的是 1.0 冻结时的状态，以 [docs/roadmap.md](../docs/roadmap.md) 为准。

| 对象 | 规范 | 实现 | 优先级 |
|---|---|---|---|
| 附件（分块加密） | [crypto.md](crypto.md) §8.9、[revisions.md](revisions.md) §7.3（回收） | `crates/keevo-core/src/attachment.rs`（`open_parts`）、`vault.rs` 的 `add_attachment` / `attachment_data` / `collect_attachments` / `rebuild_item` / `purge_item`、`crates/keevo-store`（schema v5、`attachment_chunk`、`insert_revisions_with`）；独立实现 `spec/reference/generate_vectors.py` 与向量 `spec/test-vectors/attachment-v1.json` | **必读** |
| 条目详情 v2（附件引用） | [vault-format.md](vault-format.md) §2.5 | `crates/keevo-format`；独立实现 `spec/reference/format_vectors.py` 与向量 `spec/test-vectors/vault-format-v2.json` | **必读** |
| 导出文件 | [export.md](export.md) | `crates/keevo-crypto/src/export.rs`、`crates/keevo-core/src/export.rs`、`import/keevo.rs`、`crates/keevo-ffi/src/import.rs`（明文导出前的重新验证） | **必读** |
| 备份与恢复 | [docs/sync.md](../docs/sync.md) §2"本地备份" | `crates/keevo-core/src/backup.rs`、`crates/keevo-store/src/restore.rs`（`inspect_backup` / `restore_from`） | **必读** |
| 导入（不可信文件） | [docs/product.md](../docs/product.md) §5.7 | `crates/keevo-core/src/import/`（自带的 zip 读取、CSV、1PUX、Bitwarden JSON）、`crates/keevo-crypto/src/bitwarden.rs`（有密码保护的 Bitwarden 导出的解密） | 推荐 |
| 泄露检查（联网） | [docs/governance.md](../docs/governance.md) §5 | `crates/keevo-core/src/security.rs` 的 `Breaches`、`crates/keevo-ffi/src/security.rs`、`apps/macos/Sources/KeevoUI/SecurityCenter.swift` 的 `fetchRange` | 推荐 |
| SSH Agent 策略的存放 | [ssh-agent.md](ssh-agent.md) §4.1 | `crates/keevo-core/src/vault.rs` 的 `ssh_agent_policies` / `set_ssh_agent_policy` / `migrate_ssh_agent_policies` | 推荐 |

**这一轮最希望你回答的问题**（成立 / 不成立 / 有条件成立，并说明理由）：

- **A1 附件的绑定**：块序号在 `part_index`、总块数在 `binding`、`rev_id` 为零（附件不可变）。能写入数据库或同步文件夹、但没有密钥的攻击者，能否调换、截断、追加、重放块，把一个附件的块或元数据移植到另一个附件、另一个条目或另一个保险库，或让读取返回与写入时不同的内容而不被发现？`rev_id` 为零是否留下了问题？
- **A2 附件的回收与删除**：删除附件字段不删内容，条目永久删除或历史清理后回收。是否存在内容被提前删除（数据丢失）或永远不被删除（秘密残留）的路径？
- **V1 条目详情 v2**：版本由内容决定（有附件字段为 2，否则为 1）。接受集合与 v1 的关系是否严密：同一内容是否只有一种合法编码？v1 读取方遇到 v2 文档时的行为是否正确？合并（revisions.md）在 v1 与 v2 头修订混合时是否仍然确定？
- **E1 导出文件**：Argon2id + HKDF + XChaCha20-Poly1305，AAD 为全部头部，拒绝超出本机预算的 KDF 参数。是否足够？导出密码要求强度"很强"（zxcvbn 4 分），是否足够？导出前的重新验证是否有绕过？
- **B1 恢复与本机状态**：备份视为不可信输入：拒绝触发器、视图与虚拟表，逐行导入 Keevo 新建的数据库，头修订由修订图重算，保存时间不超过恢复前的有效时间，最后一次性换入。保留恢复前的 `meta` 与 `local_record`（配对、授权、SSH Agent 策略、设备 ID、HLC）。能改写备份文件、但没有密钥的人，还能做到什么？是否仍有已撤销的配对或授权复活、清理提前生效的路径？只接受同一账户的备份是否足够？
- **I1 不可信的导入文件**：zip（CRC、大小上限、Deflate 炸弹）、CSV、JSON、Bitwarden 加密导出的解析，能否导致 panic、过量内存或 CPU、或静默丢失字段？Bitwarden 的 KDF 参数上限是否合理？
- **H1 泄露检查**：只发送 SHA-1 的前 5 位，请求带 `Add-Padding`，响应在 Rust 中比对。对 HIBP 运营方或网络观察者，还泄露了什么（例如保险库中密码的个数、修改密码的时机）？是否需要进一步缓解？

**不必报告**：KeePass KDBX 4 导入、ECDSA 与 RSA 尚未支持；导出文件不含附件；备份内容没有认证（M2 随同步格式定义，见 docs/sync.md §2）；预审中已列出、处理记录中说明暂不处理的项。

## 1. Keevo 是什么

Keevo 是开源、本地优先的个人密码与开发者凭证保险库。首发 macOS 与 Chrome 扩展。

**核心安全目标**：
- 主密码加 128 位账户密钥，共同派生解锁密钥（2SKD）。
- 全部数据（包括元数据）端到端加密。
- 同步通过 iCloud 云盘或任意同步文件夹进行，**存储提供方以及任何能写入同步文件夹的人都被视为不可信**。

完整的威胁模型见 [docs/security.md](../docs/security.md) §1–§3。评审时最好以那里的"攻击者模型"为准：

| 在范围内 | 不在范围内（非目标） |
|---|---|
| 密文窃取者 | 已取得 root、或能注入 Keevo 进程的恶意软件 |
| 不可信的存储提供方 | 硬件键盘记录器 |
| 恶意网站 | 已解锁设备上的胁迫 |
| 其他浏览器扩展 | — |
| 本机同一用户的恶意进程（尽量提高门槛） | — |

## 2. 评审范围

| 文件 | 内容 | 优先级 |
|---|---|---|
| [crypto.md](crypto.md) | 账户密钥编码、KDF 参数、2SKD、密钥集、加密信封（AAD、长度填充） | **必读** |
| [ipc.md](ipc.md) | 浏览器扩展 ↔ native host ↔ 桌面应用：对端代码签名校验、Noise 配对（XX + 短认证串）与会话（IK）、最小披露 | **必读** |
| [revisions.md](revisions.md) | 修订图、HLC、因果优先的确定性合并、删除与修改并发 | 推荐 |
| [vault-format.md](vault-format.md) | 条目明文的 JSON 结构 | 选读 |
| `crates/keevo-core/src/url_match.rs` | 自动填充的网址匹配规则（决定密码能否被填到某个页面） | 推荐 |

**对应实现**（如果你也看代码）：
- `crates/keevo-crypto`：唯一允许调用密码学原语的 crate，也包含 Noise 封装。
- `crates/keevo-ipc`：协议状态机，不做 I/O。
- `crates/keevo-macos`：代码签名校验，也是唯一含 `unsafe` 的 crate。
- `crates/keevo-format/src/merge.rs`：合并算法。

**不在本轮范围内**：
- 同步文件格式：目前只是 [docs/sync.md](../docs/sync.md) 中的设计，尚未写成规范，M2 定稿。感兴趣的话欢迎提意见。
- 界面。
- 暂缓的自托管服务端。

## 3. 阅读顺序

1. [docs/security.md](../docs/security.md) §1–§5（约 20 分钟）：目标、攻击者模型、密钥体系、算法清单。
2. [crypto.md](crypto.md) 全文。
3. [ipc.md](ipc.md) 全文。
4. 本文 §4 的问题清单，逐条判断。
5. 如有余力：[revisions.md](revisions.md) 与 `url_match.rs`。

## 4. 我们最希望你回答的问题

每条都标了出处。你只需回答"成立 / 不成立 / 有条件成立"并说明理由；当然也欢迎指出我们没想到的问题。

### 4.1 crypto.md

**C1. 2SKD 的组合方式（§6）**

```
K_p  = Argon2id(NFKD(password), salt_p, m, t, p, 32)
K_s  = HKDF-SHA-256(IKM = SK, salt = account_id, info = "keevo/v1/secret-key", L = 32)
AUK  = HKDF-SHA-256(IKM = K_p ‖ K_s, salt = account_id, info = "keevo/v1/auk", L = 32)
```

- 用 HKDF 处理拼接，而不是像 1Password 那样做异或，是否有问题？
- `account_id` 是公开的随机值，用作 HKDF 的 salt 是否合适？
- 即使主密码很弱，2SKD 能否把离线破解难度维持在至少 2¹²⁸？这依赖于账户密钥由 CSPRNG 生成、且不与密文存放在一起。

**C2. KDF 参数的上下限与防降级（§5、§7.2）**

- **参数值**：默认 m = 256 MiB、t = 3、p = 4；硬性下限 64 MiB / 3 / 1；上限 4 GiB / 32 / 16。
- **防降级机制**：参数以明文存放，再通过密钥集 AAD 中的 `binding = SHA-256(label ‖ epoch ‖ kdf_params)` 绑定。
- **请判断**：能写入同步文件夹的攻击者，替换参数或整个账户文件时，除了让解锁失败（拒绝服务）之外，还能否得到任何东西？例如口令猜测的预言机、更弱的派生结果。
- **实现上的已知限制**：参考实现中 Argon2 的多个 lane 是串行计算的（未启用并行特性），所以解锁耗时随 p 线性增长。这影响按设备校准，但不影响安全性。

**C3. `kid(AUK)` 写在信封头部（§6）**

```
kid(AUK) = HKDF(AUK, salt = account_id, info = "keevo/v1/auk-kid", L = 16)
```

- **用途**：在解密前识别"密码错误"。
- **我们的论证**：攻击者本来就能用 AEAD 校验来验证口令猜测，而每次猜测的成本始终由 Argon2id 主导，所以它不额外降低安全性。
- **请确认**：这个论证是否成立，以及 16 字节是否引入任何多目标攻击的便利。

**C4. 加密信封与 AAD（§8）**

- **结构**：XChaCha20-Poly1305，nonce 为 192 位随机数。AAD 是定长 132 字节，包含：
  - `version`、`alg`、`kid`（与头部重复，使头部也被认证）；
  - `object_type`、`part`、`part_index`；
  - `account_id`、`vault_id`、`object_id`、`rev_id`；
  - 32 字节的类型专属 `binding`。
- **请寻找**：存储提供方能否在**不持有密钥**的情况下完成任何"移植"或"替换"攻击。例如：
  - 同一条目不同修订之间互换概要与详情；
  - 把保险库密钥的包裹信封挪给另一个保险库；
  - 把旧修订的密文冒充成新修订。
- **AAD 字段是否完整**：还有没有应该纳入 AAD 的上下文？

**C5. 长度填充（§8.3）**

- **规则**：明文先加 4 字节长度前缀，再按 max(256, Padmé(n)) 补零；解填充严格校验。
- **请判断**：泄露程度对密码管理器是否可接受，例如能否推断密码长度或备注长短。最小桶 256 字节是否合适？

**C6. 每个修订重新包裹同一把条目密钥（vault-format.md §4）**

- **做法**：条目密钥 IK 在条目创建时生成，之后每个修订都用新的 `rev_id` 上下文、新的随机 nonce 重新包裹同一把 IK，概要与详情也都用这把 IK 加密。
- **请判断**：同一把密钥在条目的整个生命周期内加密大量消息，是否有问题？例如随机 nonce 的碰撞界限，以及条目被频繁编辑的情况。

**C7. 账户密钥的编码（§4）**

- **编码**：128 位随机数，经 Crockford Base32 编码，加上 GF(32) 上的 RS(28,26) 校验符号。
- **校验的作用**：只用于检出输入错误，不提供任何安全性。
- **请确认**：编码与解析（含 NFKC 规范化、O/I/L 容错）不会损失熵，也不会让两个不同的密钥解析为同一个值。

**C8. 域分隔**

所有 HKDF `info` 与哈希标签都以 `keevo/v1/` 开头，请确认它们两两不同、不存在可被混用的上下文。

### 4.2 ipc.md

**I1. 配对的短认证串（§4.2）**

- **生成**：`SAS = HKDF(handshake_hash, info = "keevo/v1/ipc-sas", L = 6)`，即 48 位，计划映射为 6 个单词（M0 原型显示为 12 位十六进制）。用户需在两端比对一致后确认。
- **请判断**：对需要实时介入的中间人（每次配对只有一次机会），48 位是否足够？取 handshake hash 是否正确？

**I2. Noise 的用法（§4.1、§4.3）**

- **基本用法**：配对用 `Noise_XX_25519_ChaChaPoly_SHA256`，已配对后的会话用 `Noise_IK_…`。
- **prologue**：`"keevo/v1/ipc" ‖ 0 ‖ 用途 ‖ 0 ‖ 扩展来源`，用来防止一个扩展的配对被另一个扩展使用。
- **请判断**：
  - IK 第一条消息被重放会有什么后果？我们的负载为空，重放只会让服务端开始一次新握手。
  - IK 的身份隐藏性质在本场景中是否重要？
  - 扩展的静态私钥存于 `chrome.storage.local`（磁盘上不加密），这是否可接受？我们的论证是：攻击者还必须同时通过 §3 的操作系统层校验。

**I3. 最小披露与"被攻破的扩展"（§5.2）**

- **服务端规则**：只返回与 URL 匹配的条目概要；`fill` 时再次校验 URL 与条目是否匹配。
- **局限**：URL 由扩展提供。如果扩展本身被攻破，它可以谎报 URL，从而取走任意站点的密码。
- **请判断**：这个残余风险是否可以接受？在我们的威胁模型里，被攻破的扩展本就能读取页面上已填写的值。另外，填充前要求 Touch ID（规范中的可选设置）是否应改为默认开启？

**I4. 操作系统层的对端校验（§3）**

- **服务端校验 socket 对端**：通过 `LOCAL_PEERTOKEN` 取得 audit token，再按代码签名要求判定。
- **native host 校验父进程**：取父进程的 pid，再按代码签名判定是否为已知浏览器（Google Chrome，Team ID `EQHXZ8M8AV`）。
- **请判断**：基于 pid 的父进程校验是否存在可利用的竞态，例如父进程退出后 pid 被复用？

### 4.3 revisions.md（推荐）

**R1. 合并的确定性与"不丢数据"（§5）**

- **规则**：
  - 因果上更晚的版本胜出；并发版本按 `(hlc, origin_device)` 取最大；并发时非墓碑优先于墓碑；
  - 删除与修改并发时撤销删除，"并发"指既非祖先也非后代（§5.2）。
- **请判断**：能否构造出违反交换律、结合律、幂等性，或导致某个值不再存在于任何保留修订中的反例？参考实现带有 300 组多设备随机模拟测试。

**R2. 已登记设备的恶意行为**

- 记录版本里的 `rev` 与 `hlc` 由写入设备自报。一台已登记、持有密钥的设备，可以把 `hlc` 设得极大，从而赢得所有**并发**冲突；但赢不了因果上更晚的修改。
- 它还能否通过伪造 `rev`（声称在某个修订中写入）影响因果判断？
- 我们目前的立场是：同一账户的设备彼此信任，撤销设备才是对策。请判断这个立场是否合理。

### 4.4 网址匹配（推荐）

`url_match.rs` 中的规则：
- 主机相同，或页面主机是保存主机的子域（以 `.` 为界）；
- HTTPS 条目不填充到 HTTP 页面；
- IP 地址与 `localhost` 要求端口完全一致；
- 带用户名或密码的网址一律拒绝；
- 主机名由 WHATWG URL 解析器规范化。

**请寻找**能让保存为 `https://github.com` 的条目被填到非 `github.com` 页面的输入。测试中已覆盖：`@` 用户信息、同形字、`github.com.evil.example`、`javascript:`、`data:` 等。

## 5. 已知问题与未实现部分（不必报告）

| 项目 | 状态 |
|---|---|
| 附件分块加密（STREAM） | 未定义，M1 期间 |
| Ed25519 公钥派生与签名格式、同步文件格式、设备证书 | 未定义，M2 |
| IPC 会话 24 小时上限、填充前要求 Touch ID | 规范已写，**尚未实现** |
| socket 对端的代码签名要求 | 机制已实现；Keevo 不绑定开发者团队（ADR-0003），改为固定应用包内 host 与 CLI 的 cdhash，待 M1.1 打包时实现；目前开发服务只依赖目录权限（release 构建拒绝该模式） |
| 秘密跨越 Rust ↔ Swift 边界时是普通字符串 | M1 改为句柄 |
| serde_json 处理转义时的临时缓冲区不清零 | 已知，属尽力而为 |
| 短认证串单词表 | 未定稿，M0 原型以十六进制显示 |
| 浏览器白名单只有 Chrome | Edge、Brave 的 Team ID 尚未在构建机上核实 |
| 网址匹配未使用公共后缀列表（PSL） | M1.3 引入 |
| `fill` 按站点授权与频率限制（ipc.md §5.2） | 规范已写，**尚未实现**，M1.3 |
| 父进程检查可被 fork→exec 绕过（ipc.md §3.2） | 已知，已降为纵深防御；真实 Chrome 上的整链验证待 M1.3 |
| Noise 依赖内部密钥副本未清零 | 已知，M1.3 改为自定义解析器 |
| 配对记录在开发服务中是未认证的 JSON 文件 | 仅限开发，正式版本存入加密数据库 |
| 冲突面板、KDF 确认界面、精简界面 | 核心接口已有，界面待 M1.1 |
| 构建时把辅助程序 cdhash 编译进主程序（ipc.md §3.1） | 规范已写，M1.1 打包时实现 |
| 本机密钥包裹（crypto.md §8.7） | 本机格式 v1 已定稿（M1.1）；Touch ID 待在登记了指纹的 Mac 上验证 |
| 配对记录存入加密数据库、首次解锁前 IK 返回 `locked`（ipc.md §4.2） | 规范已写，M1.3 实现；开发服务仍用未认证 JSON |
| 删除成立后为残留内容写新墓碑（revisions.md §6）；因果稳定后回收墓碑（revisions.md §7.1） | 规范已写，M2 随同步实现 |
| 配对的完整多会话自适应安全证明 | 未完成，ipc.md §4.2 只给出所列情形的界限 |

## 6. 如何复现

```bash
git clone https://github.com/xiaoowen/keevo && cd keevo
cargo test --workspace                       # Rust 工具链按 rust-toolchain.toml 自动安装（1.97.1）

# 测试向量由独立的 Python 实现生成（argon2-cffi + libsodium），可单独复核
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r spec/reference/requirements.txt
.venv/bin/python -I spec/reference/generate_vectors.py --check

# 模糊测试（需要 nightly 与 cargo-fuzz）
cd fuzz && cargo +nightly fuzz run envelope_open -- -max_total_time=60
```

**关键测试位置**：

| 测试 | 位置 |
|---|---|
| RFC 已知答案测试 | `crates/keevo-crypto/src/kat.rs` |
| 跨实现向量 | `crates/keevo-crypto/src/vectors.rs` |
| 合并的随机模拟 | `crates/keevo-format/src/merge/tests.rs` |
| IPC 端到端（含窃取私钥场景） | `crates/keevo-ipc/src/tests.rs`、`crates/keevo-native-host/tests/e2e.rs` |

## 7. 反馈方式

- **可能构成漏洞的问题**：请走 [SECURITY.md](../SECURITY.md) 的私密渠道（GitHub 私密漏洞报告），不要公开。
- **其他意见**：可以提 issue，也可以直接回一份文档。

**每条发现请包含**：
1. **位置**：文件与章节，或代码路径与行号。
2. **问题**：发生了什么、在什么前提下发生。
3. **影响**：攻击者能得到什么。
4. **严重程度**：严重 / 高 / 中 / 低 / 建议。
5. **建议**（如有）。

**严重程度参考**：

| 级别 | 含义 |
|---|---|
| 严重 | 无需用户凭据即可解密保险库内容，或静默篡改数据 |
| 高 | 在威胁模型范围内泄露秘密，或绕过来源绑定 |
| 中 | 需要较强前提的攻击、元数据泄露、可利用的拒绝服务 |
| 低 | 纵深防御不足 |
| 建议 | 规范的清晰度、命名、文档 |

评审结论将连同我们的处理方式一起公开，在你同意的前提下署名致谢。
