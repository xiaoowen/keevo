> 入库说明（作者）：第六轮的第三次确认评审，由外部模型完成（与正式评审相同）。报告原样保存；交付物中的候选清单、测试补丁与日志没有入库，下文指向它们的链接因此无效；补丁中的测试已并入仓库，见[处理记录](2026-12-02-model-review-round6-confirmation3-response.md)。

# Keevo 第六轮第三次确认评审

**严重／高发现：本轮没有确认此级别的发现。** 确认 **1 项中、2 项建议**。优先处理 **N4：请求生成之后才采样解锁代次，旧写请求仍可穿过锁定／解锁到配对重载之间的窗口**。N5、N6 是内存预算与验收的缺口；本轮没有证实总峰值超过约 2.8 GB，也没有确认秘密泄露或来源绑定绕过。

- **评审提交**：`400760e4c346cec6df8601c9c08a5024998ef2f5`。临时 clone 后 detached checkout，阅读前与交付前均用 `git rev-parse HEAD` 核对。
- **范围**：`git diff 6d8afeb..400760e`，包括 `e1fc6bf` 修复与测试、`400760e` 规范与处理记录。沿改动涉及的调用链核对提交时点和内存生命周期，没有重新展开九个对象的全面评审。
- **基准**：`docs/reviews/2026-12-02-model-review-round6-confirmation2.md` 及对应 `confirmation2-response.md`，并参考此前第六轮报告与处理记录；范围、排除项和严重程度依 `spec/REVIEW.md` §0、§1–§7。规范版本：ipc 2.10、export 2.3、secret-refs 0.2、cli 0.5、ssh-agent 0.7。
- **工作副本**：`/private/tmp/keevo-review6c3.VAe32C/repo`，通过 `git clone --no-hardlinks /Users/xiaowen/github/keevo …` 建立，包含本地未推送提交。未在原仓库修改、构建或运行测试。
- **方法**：先读 diff、规范与处理记录，记录[候选问题](candidates.md)，再运行基线、确定性属性对照、认证导入、真实 Noise 状态机／提交入口、Unix socket 和离线扩展函数测试。只用临时目录、临时／内存数据库和合成凭据；依赖离线使用，没有访问网络服务。
- **位置约定**：以下产品代码、规范和既有测试的行号均以评审提交为准；新增测试按 `review6c3_` 名称定位。补丁只追加测试，不修改产品实现。
- **结论**：**本次仍不能确认九个对象一起冻结。** 协议 v2、导出文件第 2 版均为“修改后可以冻结”；其余七项维持“可以冻结”。墙钟重复导致的旧更新恢复已经修好，去重结果保持一致，N3 和 M5 补充到位；尚需补齐请求解锁代次的捕获时点与内存预算论证。

## 1. 冻结结论

| §0 对象 | 最终判断 | 冻结前还差什么 |
|---|---|---|
| 协议 v2：保存与更新 | **修改后可以冻结** | N4：在产生写请求时捕获解锁代次，并在提交点比较；覆盖解锁后尚未重载配对的窗口。保留现有配对实例比较。 |
| 协议 v3：搜索、打开、解锁 | **可以冻结** | 本次未改变其授权、解锁代次或限频逻辑；配对记录新增字段和共享发送修改未见相关回归。 |
| 协议 v4：上次使用、相似域名、最近使用 | **可以冻结** | 本次未改排序、披露范围或域名判断；原同名候选与使用信息回归通过。 |
| 锁定事件推送 | **可以冻结** | M5 补充到位；真实 5／10 秒期限及 poll 后兜底超时测试通过，连接锁与 pending 交接未改变。 |
| 导出文件第 2 版（带附件） | **修改后可以冻结** | N5、N6：补齐阶段 3／5 的存活对象，按构造前状态计算条目临时空间，重新支持总预算结论。无需因此改变加密字节格式。 |
| 密钥引用 | **可以冻结** | 无相关产品变更；解析、优先级与生成规则不受此次去重或配对编号修改影响，基线通过。 |
| 命令行协议与会话授权 | **可以冻结** | 来源采样和授权逻辑未变；CLI 与开发者服务基线通过。 |
| SSH Agent | **可以冻结** | 来源会话、签名及私钥处理未变；相关服务、签名与互通基线通过。 |
| 扩展一侧的约定 | **可以冻结** | 产品改动只增加已领取意图的观测标记；离线领取、生成和填充约定回归通过，N3 验收负面对照到位。Chrome／打包验收未计为通过。 |

七项维持通过的判断是各自新增功能的评审结论，不表示可以绕过作者“九项一起冻结”的决定，也不消除 v3／v4 所包含的 v2 待修问题。第六轮处理记录 §7、REVIEW §0 排除项及作者既定产品／供应链决定不另加为冻结条件。

## 2. 逐项确认

### N1：标签去重与导入内存预算——部分到位

**去重结果到位。** `import/mod.rs:639–655,763–785` 中，规整模式仍先 trim／截断，空标签跳过，仅对已经接受的标签查重，达到 100 个后对未接受的标签记丢弃数；这与原 HashSet 只保存已接受标签的行为一致。原样模式先保留非空标签，按“内容、原下标”排序下标，相同内容只标记最小原下标，最后按原顺序 retain，因此保留第一次出现且不重排输出。`review6c3_n1_tag_dedup_matches_previous_semantics` 的 **1,024 组确定性对照**通过，覆盖两种模式、重复、空白、多字节、截断碰撞及数量上限，同时比较丢弃／截断计数与生成的说明。

**移除第三份内容到位，但构造前后的形状不同。** 不再有 tag_set 字符串副本；排序下标与标记按原样模式**去重前**的标签数分配。重复内容在 finish 之前也还全部留在 Builder 中，finish 后才释放。不能以最终 `Parsed.tags.len()` 推回这段存活空间。详见 N6。

**五阶段核算仍不完整。** `export.md:274–305` 的阶段拆分有帮助，段描述约 48 MiB 已同步；但不能从当前表格推出其全部峰值公式：

| 阶段 | 本轮确认 |
|---|---|
| 1. 读入／切段 | 文件与段描述的两项正确；64 位下描述元素 24 B，最多 2²⁰ + 1 项会使容量增长到 2²¹，约 48 MiB。 |
| 2. KDF | KDF 结束后释放，与解析分开计算正确。本机自动预算的 Argon2 内存至多 1 GiB；加文件和段描述仍小于文中全局约 2.8 GB 的数值。 |
| 3. 解密 | 漏掉 `Vec<SecretBytes>` 的槽位、解密缓冲保留的认证标签容量及分配取整。认证小块的上限样例按规范同一计量口径超过阶段 3 式，见 N5。 |
| 4. 解析／构造 | 已拼好的附件和未取走的块总有效载荷仍受文件约束，另计当前附件至多 50 MiB合理；但块容器一直保留到 IntoIter 释放。S 的测试也漏掉去重前重复标签及 `keevo.rs:204` 原样模式仍使用的 `Vec<Option<usize>>` 分区下标表。它不同于有界的规整模式分区名 HashMap。尚未证明这些额外量由 192 B／节点项全部覆盖。 |
| 5. 写入 | 实际还构造 ItemDoc／记录映射、序列化缓冲、累计的 RevisionRow 密文和附件行／容器。S 定义为清单、Parsed 和 Builder 空间，不能直接代替这些对象的预算。一个合法小样例已超过 `3F + S`，见 N5。实际 FFI 还在 `crates/keevo-ffi/src/import.rs:130` 显式 `drop(data)`，因此此阶段继续算 F 可以是保守余量，却不是“文件仍同时存活”的事实；需要说明余量怎样覆盖新增对象。 |

**约 2.8 GB 的算术与上界证明须区分。** 将 F=512 MiB、M=256 MiB、N=400 万代入 `3F + 2M + 192N` 得到 2,915,483,648 B，即约 2.92 GB／2.72 GiB；“约 2.8 GB”是粗略说法。更关键的是阶段 3／5 的公式不成立，最终峰值必在阶段 5也尚无完整依据。本轮反例证明的是阶段公式和验收不完备，**没有实测或证明总峰值超过约 2.8 GB**，不能把它升级为新的资源耗尽漏洞。

### N2：配对实例与请求生命周期——部分到位

**原 N2 的墙钟问题已经修好。** `pairing.rs:29–33` 的生产分配器是进程级 AtomicU64；`load:120–151` 对实际接受的记录分配新值，跳过记录不重置计数器；`Bound::save:538–564` 覆盖调用方传入的 instance，在数据库成功后才把记录放进缓存。分配发生在尝试持久化之前，失败只会消耗一个编号，不会暴露一个成功的新实例，也不会回退计数器。`RecordJson` 不含 instance，数据库格式未变。

`prepare_write` 从当前配对记录捕获 instance（`keevo-ipc/src/service.rs:1400–1406`），提交点同时持有 vault／pairing 锁后比较（`server.rs:659–674`）。已有同墙钟重配对、撤销再配对回归通过。新增 `review6c3_n2_load_skip_failure_pending_and_repair_never_reuse` 通过，覆盖重新读入、新缓存对象、格式错误的跳过记录、锁定中保存失败、待提交撤销先被新配对替换、待撤销正常重试落盘及不持久化 instance。没有在这些生产路径中发现编号复用。

**MemoryPairingStore 的范围更窄。** `keevo-ipc/src/service.rs:218–250` 使用对象自己的计数器；同一对象撤销不会重置，但两个 `default()` 对象首次保存都会分配 1。`review6c3_n2_memory_store_scope_and_replacements` 验证了两者。因此“进程内唯一”不能字面套用于所有 PairingStore 实现。当前仓库中它的实际使用在 IPC 测试，VaultService 及开发服务使用 PairingCache／Bound；没有生产提交点把两个 MemoryPairingStore 的编号混用。建议在测试存储注释／trait 契约中明确命名空间，或统一分配器，不把这个测试夹具事实另报成生产撤销绕过。

生产 `fetch_add` 到 u64 上限会回绕，MemoryPairingStore 的 `saturating_add` 到上限会重复；实现没有数学意义上的无限序列。没有将不可实际达到的 2⁶⁴ 次分配作为漏洞或冻结阻断；严格表达“不重复”时可以采用耗尽即拒绝。此限制与本轮可复现的 N4 不同。

**“只在内存中也够用”的设计可以保留，但跨锁定的论据尚未完整成立。** 重启会消灭进程内请求和连接，旧请求没有持久化恢复路径，编号无需为了重启而写数据库。已经进入 `write`、正在等更新确认的请求也受该函数捕获的解锁代次保护。然而从状态机产生 WriteRequest 到 `write` 开始之间还有窗口；后者把重新解锁后的代次当成请求原代次，缓存重载前仍能匹配旧 instance。N4 的真实状态机／提交入口测试确认旧 save 成功。问题是代次捕获过晚，不是需要把 instance 改回持久字段，也不是本次计数器又与墙钟相撞。

### N3：浏览器“恰好领取一次”的验收——到位

`popup.ts:1249` 只在 state 响应含 intent 时写 `body.dataset.intent`，并且早于 `apply(r.state)` 渲染。默认 list 页面不会凭空产生 search 标记。`browser.mjs:837–857` 对测试直接领取与新弹窗标记计数，要求恰为 1，末尾仍验证再次领取为空。

`review6c3_n3_claim_truth_table_uses_real_acceptance` 直接运行 browser.mjs 的实际验收片段，四种对照均符合预期：

| 测试领取 | 新弹窗领取 | 验收 |
|---|---|---|
| 无 | 无 | 拒绝 |
| search | 无 | 通过 |
| 无 | search | 通过 |
| search | search | 拒绝 |

`review6c3_n3_popup_marks_claim_before_render` 运行当前编译产物的 update 函数，确认无意图不标记，search／generate 正确标记，标记早于渲染。已有实际后台函数的并发领取与过期回归也通过。这足以拒绝本次要求的两个负面对照；DOM 标记不是所有弹窗、重复轮询和所有异步调度的完整事件日志。本轮未运行 Chrome，不把函数／谓词测试说成真实浏览器端到端通过。

### M5 补充：poll 后的 SO_SNDTIMEO——到位

`server.rs:724–733` 在 poll 返回后重新计算剩余时间，已到期即 TimedOut，否则再设置 write timeout；保留每次最多 1 KiB、连接内单写者和原发送顺序。

新增 `review6c3_m5_fallback_timeout_uses_post_poll_time` 在真实 Unix socket 制造背压，poll 等待约 **105 ms** 后，500 ms 期限对应的 SO_SNDTIMEO 约为 **395 ms**，不是原来的 500 ms；到期后完全不写入的对照也通过。已有 `review6c2_m5_*` 重跑通过：七组短期限失败约 **40–42 ms**，生产常量分别约 **5.002 s、10.002 s** 失败返回。保留系统调度余量，不解释成实时调度保证，也不外推到未经测试的内核／缓冲配置。

## 3. 调整过的测试

| 调整 | 判断 | 保留的性质与限制 |
|---|---|---|
| `review6c2_m1_inflight_tag_copies_fit_structure_budget` | **合理的结构适配，没有削弱这个样例原来的预算断言** | 已删除 tag_set，继续虚算第三份内容会测错对象。现改为实际构建阶段标签数的下标／标记空间，512 个不同长标签仍使用原结构预算和认证导入对照。本例无重复，去重前后数量相同；不能据其通过推断通用 item_transient 已覆盖全部形状。旧“三份标签”的两处说明文字应顺手更新。 |
| `review6c2_browser_fallback_rejects_absent_intent` | **合理，拒绝零领取的性质保留** | 新计数断言在最后一次 state 前拒绝，替身 send 从两次变成一次符合控制流。eval 返回 true 不等于字符串 search，仍表示没有领取标记。新增四格真值表和正面对照确认拒绝确实来自“合计恰好一次”，不是片段执行错误。 |
| 预算检查加入 `item_transient` | **方向合理，尚不能作为全过程峰值验收** | “逐条构造，临时空间取最大项”正确；字段排序用整段字段元素大小保守合理。但按最终去重后的标签数计量会漏掉已释放的重复内容和更长的临时数组，N6；原样模式分区下标表也未计入。不能仅称为完整遍历的结构适配。 |
| 写请求字面量从 `paired_at_ms` 改为 `pairing_instance` | **合理** | 直接测试 apply 的填 0；经过提交点的测试取当前记录 instance；新保存覆盖传入值，符合新字段含义。同时间戳回归现在确实覆盖原 N2。 |

## 4. 新发现

编号延续第二次确认报告的 N1–N3。

### N4：请求生成之后才捕获解锁代次，缓存重载前仍可提交旧写请求

- **位置**：`spec/ipc.md:363`（提交点）；`crates/keevo-ipc/src/service.rs:1400–1406`；`crates/keevo-service/src/server.rs:431–446,638,666–674`；解锁／重载的间隔见 `crates/keevo-ffi/src/lib.rs:1135–1137,1851–1855`。
- **问题**：WriteRequest 捕获 pairing_instance，却没有捕获产生请求时的 unlock_epoch。`handle` 释放处理帧时的 vault 锁后才进入 emit／write，`write:638` 此时才采样 epoch。FFI 解锁和 load_pairings 又是两个分开的加锁区间，因此旧缓存并不保证在新代次可被写线程观察到之前替换。
- **前提**：合法配对的写请求已在旧解锁代次通过状态机检查；线程调度使其进入 write 的时间落在重新解锁之后、配对缓存重载之前。需要并发锁定／解锁与该调度窗口。无需时间戳重复或计数器复用。
- **影响**：提交比较的是新的 epoch 和仍在缓存的旧 instance，允许锁定前请求继续写入，违反“解锁代次与请求到达时相同”。复现为 save 成功且新建 1 个合成条目；没有据此声称无需配对、绕过用户解锁或泄露秘密。此时点缺口原已存在，本轮确认它仍使修订后的保证不完整。
- **严重程度**：**中**（需要较强并发前提的锁定失效边界）。
- **建议**：在 `prepare_write` 仍与处理帧共持 vault 锁时，把 backend 的解锁代次写入 WriteRequest，提交时比较该原始值；不要在 write 开头重新定义请求代次。保留 instance 比较。若改成解锁与缓存重载原子化，还必须覆盖重载失败；直接绑定请求原代次更清晰。
- **复现测试**：`review6c3_n2_old_save_cannot_cross_unlock_before_reload` **失败**，实际结果 `Ok`、条目数 1。测试从真实 Noise 会话的 `on_frame` 取得 Output::Write，在生产代码释放 vault 锁的边界安排锁定／解锁，再调用实际提交入口；没有手工伪造请求编号。对照 `review6c3_n2_old_save_rejected_after_reload` **通过**。它是确定性调度测试，不冒充原生 UI 端到端测试。

### N5：阶段 3／5 的存活对象不完整，峰值公式仍不能支持最终预算

- **位置**：`spec/export.md:281–303`；`crates/keevo-crypto/src/export.rs:289–305`；`crates/keevo-core/src/vault.rs:1261–1266,1306–1325,2219–2282`。
- **问题**：阶段 3 只列字节内容和段描述，遗漏块槽位及缓冲容量／取整；阶段 5 未单独核算 ItemDoc、序列化缓冲和累积修订密文，把只为清单／Parsed／Builder 定义的 S 直接拿来覆盖写入结构。
- **前提与证据**：两个样例都经真实 v2 认证解密。

  | 样例 | 文中阶段公式 | 实际同时存活量的计量／下界 |
  |---|---:|---:|
  | 阶段 3：2²⁰ 个 1 B 块，F=47,186,075 B，M=73 B | `2F + M + 48 MiB` = **144,703,871 B** | **156,238,075 B**：F + 描述容量 50,331,648 B + 块槽位 25,165,824 B + 按 16 B 取整的解密缓冲 33,554,528 B。 |
  | 阶段 5：一个含 2,048 个短名称分区的条目，F=8,441 B，M=8,359 B，N=2,071 | `3F + 2M + 192N` = **439,673 B** | 仅记录键／值元素 **458,976 B** + 修订密文 **328,366 B** = **787,342 B**。尚未算树的闲置容量、名称、排序键、序列化临时区、输入文件或附件。 |

  阶段 3 的样例会在后续清单／块对应检查被拒绝，但段数、长度和认证均通过，确实先经过被核算的解密阶段；不能拿后续拒绝排除其峰值。该计量使用规范同一“16 B 分配取整”的类型估算，不是 RSS。阶段 5 样例的 ItemDoc 语义校验与生产 `item_revision_row` 均成功；它是合法结构，并未靠超限条目才制造下界。
- **影响**：当前各阶段公式和“最坏情况在阶段 5”的推导尚不可靠；总上界需要重新论证。上述结果**不证明总峰值超过约 2.8 GB**，也不是加密格式或导入原子性问题。
- **严重程度**：**建议**（预算条文及论证的准确性，沿用上一轮 N1 的尺度）。
- **建议**：用块数 C、已消耗／未消耗的附件量、当前 ItemDoc 和累计 RevisionRow 分别计量；显式计入容量和分配取整。说明 FFI 已释放输入文件、清单已释放等余量，证明它们足以覆盖新增对象，或调整阶段式／总上界。补充实际写入阶段样例；不要把最终两种解析结构遍历作为写入阶段的上界。
- **复现测试**：`review6c3_n1_decryption_stage_counts_chunk_storage`、`review6c3_n1_write_stage_counts_document_and_revision_rows` 均 **失败**。前者使用真实 split／seal／open 并依据实际容量核算循环末尾的存活对象，debug 下本轮约 168 秒；后者调用 import_items 实际使用的两个生产 helper，不包括数据库提交，也不假称测量了整个进程。

### N6：item_transient 用最终标签数，漏掉 finish 前仍存活的重复内容与数组

- **位置**：`crates/keevo-core/src/import/review6_export.rs:149–172`；构造与去重 `import/mod.rs:644–646,772–785`；`spec/export.md:295–300`。
- **问题**：原样模式现在先把所有非空标签加入 Builder，finish 才去重。最终 Parsed 只有唯一标签的内容，且 item_transient 按这个较小的 len 算下标／标记；因而既漏掉 finish 前的重复字符串，又少算临时数组。向量保留原容量只能覆盖 String 槽位，不能覆盖已经释放的各字符串堆内容。
- **前提**：清单中一个条目有大量重复标签。本轮认证 v2 样例为 4,096 个相同的 256 B 标签，完成后仅 1 个标签。
- **影响**：原遍历加 item_transient 估计 **1,248,320 B**，但构造阶段保守下界已为 **2,331,312 B**，验收仍通过。两者都未超过该样例 S=**2,912,928 B**；这证明的是估算漏项，**不证明 S 数值本身已被反例推翻**。
- **严重程度**：**建议**（预算测试不能承担所声称的全过程验收）。
- **建议**：从清单／实际 Builder 的去重前形状计算当前条目的峰值，计入将被丢弃的标签内容和下标／标记；同时补上原样模式分区下标表。或者在测试中记录 Builder 构造时的容量／存活量。保留最终 Parsed 遍历，但明确它只覆盖最终保留结构。
- **复现测试**：`review6c3_n1_transient_estimator_covers_pre_dedup_tags` **失败**；它先确认现有预算检查及实际构造下界都未超 S，再断言验收估计至少覆盖该存活下界。不是通过把内存预算调小制造失败。

## 5. 验证记录

环境：macOS Darwin 27.0.0、arm64；Cargo 1.97.1；Node.js v22.14.0。Python 加密向量使用已有临时 venv `/private/tmp/keevo-review6.B8tIG6/repo/.venv/bin/python`，只复用解释器和依赖；Node 依赖从前次临时副本复制，WASM／TypeScript 从本轮 HEAD 重新构建。未下载依赖。

| 命令／检查 | 结果 |
|---|---|
| `git clone --no-hardlinks /Users/xiaowen/github/keevo <临时副本>`；`git checkout --detach 400760e4c346cec6df8601c9c08a5024998ef2f5`；`git rev-parse HEAD` | 开始前和交付前均确认完整哈希。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace`（新增测试前） | 沙箱首跑 CLI 临时 Unix socket 被拒，退出 101；获准离开沙箱后 **463 passed、0 failed、10 ignored，退出 0**。[完整基线](logs/baseline-cargo-unsandboxed.log)、[首跑](logs/baseline-cargo.log)。 |
| `<临时 venv>/bin/python -I spec/reference/generate_vectors.py --check` | 通过，含 export-v2。[日志](logs/baseline-vectors.log)。 |
| `python3 -I spec/reference/format_vectors.py --check`；`python3 -I spec/reference/ipc_vectors.py --check` | 均通过。[格式／合并](logs/baseline-format-vectors.log)、[IPC](logs/baseline-ipc-vectors.log)。 |
| `CARGO_NET_OFFLINE=true npm_config_offline=true npm_config_cache=<临时目录> scripts/build-extension.sh` | 当前提交 WASM／TypeScript 构建通过。[日志](logs/build-extension.log)。 |
| `node --test apps/browser-extension/test/review6_contracts.mjs`（新增测试前） | **11 项通过**。[基线日志](logs/baseline-extension-contracts.log)。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace --lib review6c3_ --no-fail-fast -- --nocapture` | 当时已添加的 **9 项：6 passed、3 failed，退出 101**。失败为旧 save、重复标签估算、解密阶段预算；上限块测试约 168 秒。[日志](logs/review6c3-rust.log)。 |
| `CARGO_NET_OFFLINE=true cargo test -p keevo-core --lib review6c3_n1_write_stage -- --nocapture` | 后补的写入阶段测试 **1 failed，退出 101**。[日志](logs/review6c3-write-stage.log)。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace --lib review6c3_ --no-fail-fast -- --nocapture --skip review6c3_n1_decryption_stage_counts_chunk_storage` | 最终补丁短组重跑 **9 项：6 passed、3 failed，退出 101**。只跳过已经完成、随后仅排版的上限解密测试；不是将其失败算作通过。[日志](logs/review6c3-rust-final-fast.log)。 |
| `CARGO_NET_OFFLINE=true cargo test -p keevo-service --lib review6c2_m5_ -- --nocapture` | **2 项通过**，包含真实 5 秒与 10 秒期限，总运行约 15 秒。[日志](logs/m5-production.log)。 |
| `node --test --test-name-pattern=review6c3_ apps/browser-extension/test/review6_contracts.mjs`；最终完整契约重跑 | 新增 **2 项通过**；完整 **13 项通过**。[新增](logs/review6c3-extension.log)、[完整](logs/extension-contracts-final.log)。 |
| 仅格式化追加的 Rust 测试；`git diff --check`；在 HEAD 干净 archive 上 `git apply --check <补丁>` | 通过。七个文件只追加测试，原 HEAD 内容逐字节保留；没有产品／依赖修改。[交付核对](logs/delivery-checks.log)。 |

**新增合计 12 项：8 通过、4 预期失败**（Rust 10 项为 6 通过／4 失败，JS 2 项通过）。四个失败分别支持 N4、N5 的两个阶段反例和 N6，失败断言保持原意，未修改产品代码使其变绿。完整基线与新增失败的日志分开交付。

**未运行与证据边界：**

- 没有运行 `scripts/build-extension.sh --test` 的完整 Chrome／corpus 链路，也没有运行 `scripts/package-macos.sh --verify`。本机具备 macOS、Node；不是环境缺失的推测。当前 cdp.mjs 会暂写 Chrome for Testing 的用户语言偏好，完整链路没有建立本轮所需的仅临时目录／无外部网络隔离，所以只执行可隔离的构建与契约测试。不推测未运行结果。
- 十个基线忽略项保持忽略；未作长期覆盖率 fuzz、真实系统时钟回拨、所有线程调度穷举或跨内核版本验证。标签验证是确定性属性对照，不称为长期模糊测试。
- 内存测试是对象容量／元素大小及注明的分配取整核算，没有进行顶格总内存或 RSS 测量。阶段 3 样例达到块数上限，不代表同时达到文件、清单、节点等全部上限。
- 本轮没有重新访问供应链公告、联网更新 vet／deny 数据或改变作者豁免决定。

附件：[测试补丁](review6c3-tests.patch)。补丁直接适用于评审 HEAD；报告、候选清单、补丁与全部日志一并交付。
