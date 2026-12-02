> 入库说明（作者）：第六轮的第二次确认评审，由外部模型完成（与正式评审相同）。报告原样保存；交付物中的测试补丁与日志没有入库，下文指向它们的链接因此无效；补丁中的测试已并入仓库，见[处理记录](2026-12-02-model-review-round6-confirmation2-response.md)。

# Keevo 第六轮第二次确认评审

**严重／高发现：本轮没有确认此级别的发现。** 确认 **1 项中、2 项建议**。优先处理 **N2：墙钟时间不能作为不可复用的配对实例标识，时间戳重复时旧更新仍会提交**。N1 是内存预算的阶段核算与验收缺口，N3 是浏览器测试替代分支的假通过；没有据此确认秘密泄露、内核来源绑定绕过或总内存超过约 2.8 GB。

- **评审提交**：`6d8afeb9fb4eb6313efd47470d1808c7e07df0b5`。在临时副本 detached checkout，开始阅读前以 `git rev-parse HEAD` 核对，交付前再次核对。
- **范围**：`git diff adef731..6d8afeb`：`9a39884` 修复与测试、`5119689` 规范与处理记录、`6d8afeb` snow 升级。最后一项只确认握手失败后的生命周期和兼容性，不重审作者的供应链豁免决定。
- **基准**：`docs/reviews/2026-12-02-model-review-round6-confirmation.md` 及对应 `confirmation-response.md`；更早的第六轮正式报告与处理记录；范围和严重程度依 `spec/REVIEW.md` §0、§1–§7。当前规范为 ipc 2.9、export 2.2、secret-refs 0.2、cli 0.5、ssh-agent 0.7。
- **工作副本**：`/private/tmp/keevo-review6c2.dSKADA/repo`，以 `git clone --no-hardlinks /Users/xiaowen/github/keevo …` 建立，含未推送提交。未在原仓库修改、构建或运行测试。
- **方法**：先核对 diff、规范与处理记录并列候选，再执行基线、认证导入、真实 Unix socket、Noise 状态机和扩展函数测试。只使用临时目录、临时数据库、合成凭据；Cargo/npm 离线，没有访问网络服务。产品实现不变，补丁仅增加 `review6c2_` 测试。
- **位置约定**：以下产品代码、规范、原有测试行号均以评审提交为准；新增测试通过名称定位。
- **结论**：**仍不建议整体冻结。** 协议 v2 须处理 N2；导出 v2 须补齐 N1 的阶段预算论证。其余七项可以冻结。相较第一次确认评审，来源标签的乘法放大、未授权候选的使用排序、来源时点说明和普通慢读下的发送期限均已修正。

## 1. 冻结结论

| §0 对象 | 当前判断 | 冻结前还差什么 |
|---|---|---|
| 协议 v2：保存与更新 | **修改后可以冻结** | N2：用与墙钟无关、不会在撤销后复用的实例标识／代次绑定请求，补上同时间戳重配对回归。 |
| 协议 v3：搜索、打开、解锁 | **可以冻结** | 本次未改变授权、确认和限频语义；共享发送实现及 snow 升级未见相关回归。 |
| 协议 v4：上次使用、相似域名、最近使用 | **可以冻结** | M2 的最终唯一排序键已落实，排序与截断成员不再取决于使用先后。 |
| 锁定事件推送 | **可以冻结** | M5 在当前 macOS、连接内单写者、默认发送低水位的实现条件下到位；普通慢读的 5／10 秒实测通过。证据边界见 §2、§5。 |
| 导出文件第 2 版（带附件） | **修改后可以冻结** | N1：明确并核算 Builder 等临时结构的峰值，不能用两个最终结构的遍历直接证明全过程预算。无需改加密字节格式，也未发现上一轮那种无界来源名乘法放大。 |
| 密钥引用 | **可以冻结** | 本次无产品实现变更；新增的原确认回归已并入且通过，snow 不参与引用解析。 |
| 命令行协议与会话授权 | **可以冻结** | M4 的采样位置、变量含义与 cli §5 已一致；保留已接受的连接到开始处理之间的窗口。 |
| SSH Agent | **可以冻结** | 来源采样移到 handle 开头，§4.2 引用的 CLI 一致性规则同步生效；相关服务测试通过。 |
| 扩展一侧的约定 | **可以冻结** | 本次未修改扩展产品逻辑；离线契约与本机 WASM 链路通过。N3 是测试质量建议，不据此撤销已有产品判断；未运行的 Chrome／打包验收仍未计通过。 |

这些判断限于本次变更的设计与正确性确认，不替代发布验收。第六轮处理记录 §7、REVIEW §0 排除项和作者已定产品／供应链取舍不新增为冻结条件。

## 2. 逐项确认

### M1：来源标签与导入预算——部分到位

**实现：来源标签修复到位。** `import/keevo.rs:194–200,278–280` 每个保险库生成一次来源标签，按 UTF-8 边界截断名称，前缀也计入 256 字节上限。之后每条目复制的是这个有界字符串。新增测试以多字节名称、20 个向量增长边界及格式不匹配字段的说明检查这一点，来源标签为 255 字节，最终结构预算对照均通过。没有找到其他将同一无限长保险库名称按条目数／字段数重复展开的路径。

**规范：检查时点、段容量和 KDF 分阶段说明到位；全过程预算的论证仍不完整。** 文件／段检查在 KDF 前，节点检查在认证解密后、JSON 解析前；KDF 结束后释放，与后续解析峰值分开评估合理。`split_v2` 的描述向量容量按约 48 MiB 计正确。§6.1:213 仍有“约 24 MiB”，应明确它只算元素长度或同步为容量口径。

**两个遍历是否完整：** `review6_export.rs:64–144` 已遍历 `ExportFile` 和最终 `Parsed` 的全部现有堆字段：内层 sections/tags、KV/codes、附件 Box／名称／摘要、ImportedFile 向量均覆盖；附件内容另计也合理。SecretString 用长度，是已说明的按类型估算，不是 allocator／RSS 实测。不能再说它们只统计最外层向量。

但它们**没有覆盖导入过程中仍存活的全部结构**：`Builder::tag` 的去重集合另持有字符串副本；还有分区下标映射、说明构造及字段稳定排序的临时空间。最明确的反例是 N1：同一输入的“清单 + 最终 Parsed”检查通过，而构造中三份标签的内容下界已超过 `2 × 清单 + 192 × 节点`。这些是有界的线性开销，和上一轮长来源名按条目数放大不同。不能将该反例扩大为“总峰值已经超过 2.8 GB”：总式的字节项在不同阶段有余量，须按实际同时存活对象重算后判断。

### M2：同名候选的使用顺序——到位

**规范到位。** ipc §5.7:434–437 明确标题、副标题忽略大小写后，再按条目 ID 排序，先排序再截断。

**实现到位。** `keevo-ipc/src/service.rs:1324–1334` 把 `item_id` 加到排序键尾部，真实保险库中 ID 唯一，因而稳定排序不会再保留同名条目的后端使用顺序；随后清除 `last_used`，再截断 20 个。已有 `review6c_m2_equal_labels_do_not_disclose_usage` 在本轮基线通过，覆盖 21 个同名同用户名条目以及原先被截断条目的使用变化。没有发现本次修改引入新的披露。

### M3：配对实例绑定——部分到位

**实现落实了新增比较，但标识选择不足。** `prepare_write` 捕获记录中的 `paired_at_ms`（`service.rs:1391–1397`），提交点同时持有 vault／pairing 锁并比较公钥和时间（`server.rs:659–673`）。对“新配对时间不同”的原回归有效。

**规范仍需修改。** ipc §5.5:363 把“重新确认需要时间”推导为“新的配对时间必不同”，不成立。记录用 `SystemTime` 的 Unix 毫秒（`service.rs:661–664`），不是单调时钟或唯一序列；墙钟回拨、重复时间值不受确认耗时约束。提高到微秒也不能解决标识的不可复用性。

N2 的测试在实际 revoke／Bound::save／write 路径中模拟相同墙钟值的新配对，旧更新仍得到 Ok，合成密码被修改。它不改主机时钟，也不声称驱动原生 UI 或复现了真实时钟回拨；确认、撤销与重配对的并发前提仍然较强。

### M4：来源采样时点——到位

**实现到位。** CLI 的 `handling_since` 在 `handle` 一开始取得（`cli.rs:118`），早于代码签名校验（121–123）；SSH 在 `agent.rs:190` 先取得时间再调用 `peer_origin`。后者比较进程启动时间与传入界限（`origin.rs:232–239`），没有再把采样内部的 now 冒充连接建立时刻。

**规范到位。** cli §5:71–73 和 security §12:240 如实写“服务开始处理这个连接”，也明确 connect 到处理线程开始的窗口。ssh-agent §4.2 引用同一一致性规则；其中“连接建立时识别”是连接初始化阶段的概述，不另构成早于内核 connect 的时间证明。祖先重读和逐请求复核没有退化，现有正面对照及开发者服务测试通过。

### M5：整帧写入期限——到位（当前目标实现条件下）

**规范到位。** ipc §5.4 的事件语义段（257–260）明确长度和正文共享绝对期限，对端慢读不能重置整帧时限。

**实现到位的依据：** 事件（`server.rs:283–289`）与普通输出（486–499）都经同一个 DeadlineWriter；连接锁使同一发送端没有另一个写者消耗已就绪的空间。默认低水位实测为 2048 字节，单次至多 1024 字节。普通读只会释放空间；在上述配置和串行写入条件下，poll 的可写空间足以容纳当前写入，不再使用一个大阻塞 write 持续追随对端慢读。没有切换共享 fd 的阻塞模式，也没有破坏读线程或 Noise 发送顺序。

本轮未找到普通小读、停读、非对齐分批读、MSG_WAITALL 或 MSG_PEEK 能让该 1 KiB 写入持续等待并突破整帧期限的反例。补充系统探测也未在半关闭、碎片化预填充及接收缓冲调整中得到反例；这不是对所有 macOS 内核版本的证明，也不把未复现的竞态写成漏洞。

生产实现的新增回归同时要求**失败也及时返回**：40 ms 的七种读速／块大小组合约在 40–44 ms 返回 Err；真实 5 秒和 10 秒常量分别约在 5.001 秒、10.003 秒返回 Err。允许少量系统调度余量，不将“绝对期限”解释成实时调度保证。它们调用生产 DeadlineWriter 和分帧函数，但不冒充完整背压事件推送的端到端试验。

有一处核算细节应准确表述：`server.rs:722` 的 SO_SNDTIMEO 使用的是 **poll 之前**计算的 left，不是 poll 返回后的剩余时间。因此期限论证依赖小写入不会因缓冲区不足而再次等待，不能把该兜底超时另称为独立的严格剩余期限证明。后续维护可在 poll 后再次核对 deadline／重算 left；本轮没有确认它在当前单写者和默认缓冲配置下形成实际超时路径。

### snow 0.10.3：两点确认均到位

1. **握手出错后不复用状态。** 服务 `step` 先把状态替换为 Closed（`keevo-ipc/src/service.rs:716`）；XX／IK 的 hs.read／hs.write 失败通过 `?` 离开，局部握手状态随即丢弃，`fail` 保持 Closed 并输出 Close（699–708）。扩展客户端在处理 Noise 握手前同样替换为 Closed（`client.rs:189`），失败不放回 hs。JS `background.ts:147–154` 捕获错误后调用 teardown，后者断开 native port、free WASM client 并清空待处理请求（102–109）。新增 XX／IK 测试在认证失败后再次投递原合法消息，均不能恢复握手；JS 错误清理测试也通过。

   “立即关闭”应理解为立即使握手状态失效、停止复用；服务物理 socket 关闭前可以尝试发一帧控制错误，受发送期限约束。这个区别不影响处理记录据以排除“错误后继续使用同一握手状态”的前提。
2. **握手兼容性未见变化。** 本轮 `cargo test --workspace` 中 `ipc_vectors::handshakes`、commitments、8 个 Noise 测试均通过；独立 Python IPC 向量重新生成检查通过。当前提交的 WASM 重建后，本机扩展链路 15 项通过，包括配对、IK 重连、旧版本会话与未配对拒绝。没有修改向量适配新输出。供应链豁免按作者决定接受，不把这些测试称为对上游全部实现的审计。

## 3. 调整过的测试

| 调整 | 判断 | 保留的性质与限制 |
|---|---|---|
| `review6c_m5_socket_timeout_bounds_whole_frame` 经 DeadlineWriter | **合理，原断言仍不充分** | 改为调用修复后的生产入口是必要的，未改变读取速率或把失败反转为成功；原来的直接 SO_SNDTIMEO 测试确实不能检验新修复。但 `result.is_err() || elapsed <= limit * 2` 允许任意晚的 Err，不能单独证明及时释放连接。这是原断言已有的盲点，不是这次改路由才引入。新增两个 `review6c2_m5_*` 同时检查 Err 和耗时。 |
| `review6_ex4_manifest_memory_lower_bound` 改为完整遍历 | **调整合理；不能单独验收全过程峰值** | 保留原两种字段形状，补齐两个最终对象的嵌套容器与字符串，七类样例是实质改进。公式变更对应已明确的预算口径，没有隐去原样例。但仍漏掉 Builder 存活期间的额外集合，N1；最终结构计量不能代替分阶段峰值。 |
| 写请求字面量增加 paired_at_ms | **合理** | 直接测 apply 的填 0，不经过实例校验；提交点测试填真实记录时间，符合新字段含义。旧 M3 用 `+= 1` 只覆盖不同时间值，不能验证时间本身唯一。 |
| browser.mjs “搜索全部条目…”允许弹窗先领取 | **调度适配合理，替代验收有削弱** | 修复一次性领取后，不应要求测试与真实弹窗都拿到 search。但“出现新弹窗且有 #search”不能证明弹窗领取过意图：新弹窗默认就是 list。N3 的无意图对照通过了实际替代分支。末尾再取一次为空只证明此时为空，不能证明此前恰好领取一次。独立的并发领取契约测试仍保留并通过，所以不据此判产品原子性失效。 |

## 4. 新发现

### N1：最终结构遍历没有核算构造期间的第三份标签，不能独立支撑全过程预算

- **位置**：`spec/export.md:273–288`（§6.4）；`crates/keevo-core/src/import/mod.rs:638–648`；`import/keevo.rs:274–282`；预算测试 `import/review6_export.rs:64–162`。
- **问题**：标签循环期间，原 ExportItem.tags、Builder.item.tags、Builder.tag_set 同时持有标签内容。tag_set 在 finish 后释放，`manifest_heap + parsed_heap` 看不到它。以两个最终对象中字符串各一份解释 `2 × 清单`，不能覆盖这个阶段；将此测试直接用于全过程峰值论证，遗漏了实际同时存活对象。
- **前提**：用户选择的 Keevo 文件含足够多的不同长标签。Keevo 原样解析不在 Builder 中用其他来源的标签个数限制截断；后续写入是否因格式上限拒绝，不会消除前面的解析内存。复现为已认证第 2 版、仅清单，512 个各 256 字节的标签，远低于文件／节点上限。
- **影响**：声明的结构预算不能作为解析全过程的上界，验收可能假通过。实测清单 **132,784 B**、节点 **535**，结构预算 **368,288 B**；三份标签内容下界 **393,216 B**，尚未计容器、桶及分配取整；同一输入按现有两个最终对象的算法仍通过。
- **严重程度**：**建议**（阶段预算及验收的准确性）。没有证实超过 §6.4 总式，也没有再现上一轮按条目数乘以无限长来源名的放大；因此不沿用原 M1 的“中”。
- **建议**：补一份按同时存活对象分阶段的核算，计入 tag_set、分区映射、说明／排序临时区以及解密块的容器；明确哪些由字节项的阶段余量覆盖，哪些需新增预算。或避免去重集合复制标签内容，再用新的实现核算。最终对象的公式可以保留其限定含义，不能单独推出峰值结论；§6.1 的 24 MiB 同步口径。
- **复现测试**：`review6c2_m1_inflight_tag_copies_fit_structure_budget` **失败**。调用真实 Builder::exact／tag 重现 parse 中标签循环后的存活状态，以字符串内容下界断言全过程结构预算，并另用真实认证 v2 parse 和原遍历作通过对照。不是 RSS 量测，也不是整次导入成功提交的测试。

### N2：配对时间戳重复时，撤销后重新配对仍能恢复旧更新

- **位置**：`spec/ipc.md:363`；`crates/keevo-ipc/src/service.rs:656–665,1391–1397`；`crates/keevo-service/src/server.rs:664–673`；配对记录保存 `pairing.rs:532–559`。
- **问题**：身份令牌是 `(extension_public, paired_at_ms)`，但 paired_at_ms 仅取墙钟，没有唯一性或单调性保证。用户确认可以保证经过了一段真实时间，不能保证墙钟值从未重复。原 M3 回归人为 `+= 1`，正好避开这个性质。
- **前提**：同一次解锁内旧 update 等待确认；配对撤销，同一公钥重新获用户允许；系统时间重复使新记录的毫秒值恰与旧记录相同；旧更新确认随后获准。这是包含时钟异常和并发用户操作的较强前提，不是无确认写入。时钟取值失败还统一回退为 0，进一步说明它并非不可复用标识。
- **影响**：提交点错误地将两个配对实例视为一个，旧请求仍调用 apply 修改条目，违反“撤销后不会恢复”。旧 socket 被 shutdown 不阻止已经进入业务确认路径的提交。
- **严重程度**：**中**（需要较强前提的撤销边界失效）。
- **建议**：时间只用于显示；每次 save／重配对分配新的随机实例 ID，或使用在旧请求有效生命周期内不会复用、撤销后仍保留的代次。请求捕获该值，提交点比较它。不要只增加时间精度，也不要把同毫秒拒绝检查局限于仍存在的记录，否则撤销删除后失去比较基准。
- **复现测试**：`review6c2_m3_repeated_wall_clock_does_not_revive_update` **失败**。沿用实际 VaultService 夹具、生产 revoke、持久化 Bound::save 和提交点；新记录保留相同时间值、改显示名，并经过 10 ms 延迟。旧写入仍返回 Ok，合成密码改变。测试模拟时间戳重复这一存储条件，没有修改系统时间、没有自动驱动原生确认界面；不同时间值的旧回归在基线仍通过。

### N3：弹窗测试的替代分支接受“从未产生搜索意图”

- **位置**：`apps/browser-extension/test/browser.mjs:836–846`；默认状态 `src/popup.ts:164`，意图处理 `src/popup.ts:1247–1250`。
- **问题**：测试取不到 search 时，以一个新弹窗包含 `#search` 推断它领走了意图。但新弹窗默认 page 为 list，未收到意图也会显示搜索框。因而完全没有生成／交付意图，也能满足该分支和最后的 undefined 断言。
- **前提**：测试未直接领到意图，且新弹窗正常打开；未来意图写入或交付出现回归。
- **影响**：该浏览器项不能独立验证意图确实送达和“恰好一次”；可能在回归时仍通过。本轮没有发现生产队列重复领取，独立契约仍通过。
- **严重程度**：**建议**（测试验收精度）。
- **建议**：在测试侧观察实际领取响应，统计测试与弹窗两个消费者获得 search 的总次数恰为 1；或提供可区分默认 list 与消费意图的测试观测点。同时保留“没有意图”和“双消费者竞争”的负面对照。仅检查 DOM 默认页或当前存储为空不够。
- **复现测试**：`review6c2_browser_fallback_rejects_absent_intent` **失败**。从 browser.mjs 抽取实际替代断言，使用当前编译产物的默认 view，令两次 state 都无 intent；分支仍通过，所以“应拒绝该对照”的新增断言失败。这是验收条件测试，不是 Chrome UI 实测，不把 mock 的浏览器事件称为真实端到端证据。

## 5. 验证记录与附件

环境：macOS Darwin 27.0.0、arm64；Rust 1.97.1；Node.js v22.14.0；系统 Python 3.14.7。密码学参考实现使用已有临时 venv `/private/tmp/keevo-review6.B8tIG6/repo/.venv/bin/python`；只使用其中解释器与依赖。Node 依赖复制已有临时副本的 node_modules，WASM／TypeScript 从本轮提交重新构建。未下载依赖。

| 命令／检查 | 结果 |
|---|---|
| `git clone --no-hardlinks /Users/xiaowen/github/keevo <工作副本>`；`git checkout --detach 6d8afeb9fb4eb6313efd47470d1808c7e07df0b5`；`git rev-parse HEAD` | 开始前和交付前均确认完整哈希。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace`（新增测试前） | 沙箱首跑 CLI Unix socket 创建被拒，退出 101；获准离开沙箱后 **455 passed、0 failed、10 ignored，退出 0**。[完整基线](logs/baseline-cargo-unsandboxed.log)、[首跑](logs/baseline-cargo.log)。 |
| `<临时 venv>/bin/python -I spec/reference/generate_vectors.py --check` | 通过，退出 0，含 export-v2。[日志](logs/baseline-vectors.log)。 |
| `python3 -I spec/reference/format_vectors.py --check` | 通过，退出 0。[日志](logs/baseline-format-vectors.log)。 |
| `python3 -I spec/reference/ipc_vectors.py --check` | 通过，退出 0。[日志](logs/baseline-ipc-vectors.log)。 |
| `CARGO_NET_OFFLINE=true npm_config_offline=true npm_config_cache=<临时目录> scripts/build-extension.sh` | WASM／TypeScript 构建通过，退出 0。[日志](logs/build-extension.log)。 |
| `node --test apps/browser-extension/test/review6_contracts.mjs`（新增测试前） | **9 项通过**，退出 0。[日志](logs/baseline-extension-contracts.log)。 |
| `CARGO_NET_OFFLINE=true cargo build -p keevo-native-host -p keevo-service --locked`；`node apps/browser-extension/test/e2e.mjs` | 构建通过。Node 首跑同样因 Unix socket 沙箱失败，获准后 **15 项通过，退出 0**。[构建](logs/build-native-e2e.log)、[成功链路](logs/baseline-extension-e2e-unsandboxed.log)、[首跑](logs/baseline-extension-e2e.log)。 |
| `CARGO_NET_OFFLINE=true cargo test -p keevo-crypto noise -- --nocapture` | **8 项通过**，退出 0；IPC 逐字节向量测试另见完整基线。[日志](logs/snow-noise.log)。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace --lib review6c2_ --no-fail-fast -- --nocapture` | **7 项：5 passed、2 failed，退出 101**。失败为 N1／N2，保留预期失败断言；两项 deadline 测试与两项握手生命周期测试通过。[最终日志](logs/review6c2-rust-final.log)。 |
| `node --test --test-name-pattern=review6c2_ apps/browser-extension/test/review6_contracts.mjs` | **2 项：1 passed、1 failed，退出 1**。通过为扩展错误清理，失败为 N3。[日志](logs/review6c2-extension.log)。 |
| `cargo fmt --all`；`git diff --check`；在 HEAD 的干净 archive 副本 `git apply --check <补丁>` | 通过；补丁只有四个既有测试文件的新增内容，无产品／依赖修改。[交付核对](logs/delivery-checks.log)。 |

**新增合计 9 项：6 通过、3 预期失败。** 对应 N1、N2、N3 的失败分别证明阶段结构预算、配对实例标识、测试验收条件的问题，不把失败都称为产品安全漏洞。M4 以调用顺序和既有祖先复核测试确认，没有伪造 PID 重用实验。

**未运行与证据边界：**

- 没有完整运行 `scripts/build-extension.sh --test` 的 Chrome browser／corpus 阶段，也没有运行 `scripts/package-macos.sh --verify`。本机具备 macOS 和 Node，并非误报环境缺失。已知 cdp.mjs 只临时改 Chrome for Testing 的 AppleLanguages 并恢复，不动品牌版 Chrome；但它仍写临时目录之外的用户偏好，完整脚本也未建立本轮要求的外网隔离。因此只运行独立可隔离的构建、契约和本机 Unix socket 链路，不推测其他脚本结果。
- 未运行联网的 cargo deny／vet 更新，不重新获取或审计公告；本轮确认的是给定公告前提对应的 Keevo 生命周期及升级兼容性。没有把豁免当成审计通过。
- 10 个基线忽略项保持忽略；未做长期覆盖率 fuzz、所有调度穷举、真实系统时钟回拨、PID 重用、顶格内存／RSS 量测或跨 macOS 版本测试。
- 小规模 Python socket 探测仅用于筛选 M5 候选，不替代生产 DeadlineWriter 回归。尝试的半关闭／缓冲调整没有得到超期限反例；最终冻结依据以代码条件和生产入口日志为主。
- 编写短期限测试时，曾在另一端已 shutdown 后再次 shutdown 并 unwrap，产生 macOS `NotConnected` 的夹具错误；最终改为只从接收端关闭并 join，错误已消除。未将该错误计为产品发现。
- N1 使用真实 Builder 操作的存活结构下界，N2 模拟重复时间戳的存储提交，N3 检验测试谓词；各自限制已在发现中明示。没有访问任何真实密码、密钥、账号、网站或网络服务。

附件：[测试补丁](review6c2-tests.patch)。补丁直接适用于评审 HEAD；本报告、补丁及基线／新增测试日志一并交付。报告中的发现未通过修改产品实现消除，失败断言按原意保留。
