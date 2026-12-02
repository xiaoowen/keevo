> 入库说明（作者）：第六轮的确认评审，由外部模型完成（与正式评审相同）。报告原样保存；交付物中的测试补丁与日志没有入库，下文指向它们的链接因此无效；补丁中的测试已并入仓库，见[处理记录](2026-12-02-model-review-round6-confirmation-response.md)。

# Keevo 第六轮处理确认评审

**严重／高发现：本轮没有确认此级别的发现。** 确认 5 项剩余问题：**3 中、1 低、1 建议**。优先处理 **M1（导入来源标签放大）、M2（未授权候选仍泄露使用顺序）、M3（重新配对使旧更新恢复）**；M5 是写入总期限不足，M4 是来源采样时点的说明不准确。没有确认无需凭据解密、突破 AEAD 或绕过内核来源绑定的路径。

- **评审提交**：`adef731bf50ffc51c0d9eaec3f62a84eaa9bff6a`。开始阅读前 detached checkout，执行 `git rev-parse HEAD` 确认；交付前再次确认。
- **范围**：`git diff 1f998c6..adef731` 的五个提交，按 `spec/REVIEW.md` §0 的 9 个对象确认；背景、严重程度按 §1–§7。最后一个提交去掉 Udemy 语料，只核对范围，不计为第六轮修复或本轮测试通过证据。
- **基准**：`docs/reviews/2026-12-01-model-review-round6.md` 与 `2026-12-01-model-review-round6-response.md`。当前规范：ipc 2.8、export 2.1、secret-refs 0.2、cli 0.4、ssh-agent 0.7。
- **工作副本**：`/private/tmp/keevo-review6c.r2lr2y/repo`，从本机原仓库以 `git clone --no-hardlinks` 建立，包含未推送提交。原仓库只读核对，未修改、未在其中构建或测试；结束时原仓库 HEAD 相同且工作区干净。
- **方法**：先对照 diff、规范和处理记录，再用基线测试、真实本机 Noise/socket、认证导入清单、边界组合和进程表模型验证候选。只使用合成凭据、临时文件和临时数据库；Cargo/npm 离线，不访问网络服务。没有修改产品实现；补丁只增加 `review6c_` 测试及测试模块。
- **位置约定**：产品代码、规范和原测试行号均以评审提交为准；不以新增测试所在行号指代产品位置。
- **结论**：**仍不建议整体冻结。** 多数修复有效，但 L2、L4、L9、L15 尚有实质缺口；L14 的复核有效，文档需要准确描述时间界限。作者三项产品决定均可继续作为前提，不要求重新决策。

## 1. 冻结结论

| §0 对象 | 当前判断 | 冻结前还差什么 |
|---|---|---|
| 协议 v2：保存与更新 | **修改后可以冻结** | M3：绑定配对实例／撤销代次，确保重新配对不恢复旧更新。共享写入期限见事件行 M5。 |
| 协议 v3：搜索、打开、解锁 | **可以冻结** | 本对象的授权、确认披露与限频修复未发现新增阻塞；共享发送时限单列在 M5，不把本判断视为全协议已通过。 |
| 协议 v4：上次使用、相似域名、最近使用 | **修改后可以冻结** | M2：未授权候选的排序必须有与使用无关的最终排序键，截断成员也不能泄露使用。 |
| 锁定事件推送 | **修改后可以冻结** | ConnGuard 交接与断开处理到位；M5：将 socket 每次写入的超时改为整帧绝对期限。 |
| 导出文件第 2 版（带附件） | **暂不冻结** | 封装、附件成员约束和块数门有效；M1：新内存预算仍不成立，需要限制来源标签扩张并重算、验证预算。无需改变加密字节格式。 |
| 密钥引用 | **可以冻结** | 选定的 ID／名称语义、解析、生成核对与连接串修复到位；边界组合未发现错指或可表示字段的误拒绝。 |
| 命令行协议与会话授权 | **修改后可以冻结** | M4：把“连接建立之前”改为真实的采样界限，或实现对应的更早界限；会话授权范围和冷却修复到位。 |
| SSH Agent | **修改后可以冻结** | M4：同步来源说明；签名入口的逐请求检查已覆盖。保留已接受的转发识别和会话范围限制。 |
| 扩展一侧的约定 | **可以冻结** | 本轮变更的离线契约、锚点检查和本机端到端测试通过；未将未运行的 Chrome／打包测试算作通过，见 §5。 |

“可以冻结”是本轮变更范围内的设计与实现判断，不替代发布验收。处理记录 §7 和 REVIEW §0 的已接受未决项不新增为冻结条件。

## 2. 逐项确认

### C1–C10 条文

| 条文 | 判断 | 依据与剩余条件 |
|---|---|---|
| C1 版本协商 | **到位** | ipc §5.5、§6 区分本次版本认证与最高版本选择；按服务公钥记最高已认证版本，明确用户重新配对的重置和首次连接的限制。扩展文案含 `version_downgrade`。 |
| C2 写入提交点 | **到位（条文）** | ipc §5.5 明确同时持有 vault／pairing 锁、同解锁代次、按连接的一次一个、撤销后重新配对不得恢复。实现只落实了其中部分，M3。 |
| C3 v4 披露 | **到位（条文）** | ipc §5.7、§6 明确按站点允许使用信息、排序在截断之前、recent 额外披露及搜索确认；http(s) 限定和 lookalike 的残余风险齐全。实际同名排序仍违反条文，M2。 |
| C4 事件语义 | **到位（条文）** | ipc §5.2:253–259 与 §7 将状态定义为取得连接发送权后的采样，允许已在传输中的旧事件随后被新事件纠正，规定失败断开、不用事件作授权。整帧 5／10 秒实现仍有 M5。 |
| C5 扩展约定 | **到位** | ipc §5.7 明确串行领取、负年龄失效、锚点连接性和表单身份、无表单仅填锚点、未知不当通过、DOM 非保密边界；security §12 同步未知检查后果。 |
| C6 导出 v2 | **部分到位** | export §6.1／§6.3 正确补入块数和成员存在性规则；§6.4 的字符串两倍、段描述约 24 MiB 及全流程预算缺乏成立依据，M1。节点计数实际上在解密后，不能将全部上限统称为失败时不做 Argon2id。 |
| C7 名称与生成 | **到位** | secret-refs §1–§3、§5 明确 32 位小写十六进制只作 ID、NFC 后小写名称比较、KV 精确比较、生成后定位同一目标、不可表示时报错；稳定性说明准确。 |
| C8 连接串 | **到位** | secret-refs §4／§6、cli §6／§7 明确主机与端口约束、原文参数逐项编码和冲突拒绝、秘密空白保留、`invalid_field` 及退出码 6。 |
| C9 CLI | **部分到位** | cli §5／§7／§8 已写全会话读写、排队冷却、期限、lock 代价和 fd 权限；“对端早于连接建立”的时点强于实现，M4。 |
| C10 SSH | **部分到位** | ssh-agent §4.1–§5 的应用祖先范围、无绑定不证明本地、session-bind 的有限含义、unlocked 范围和界面措辞均到位；引用 CLI 的一致性条款需随 M4 修正。 |

### L1–L15 修复

| 发现 | 规范 | 实现 | 依据 |
|---|---|---|---|
| L1 降级 | **到位** | **到位** | `background.ts:79–96,173–177,203–214` 读写服务公钥对应的 floor，已认证会话不退到 floor 下，显式配对可重置。原测试及新增单调性／重配对对照通过。不重新报告首次连接限制。 |
| L2 撤销后更新 | **到位** | **部分到位** | `server.rs:640,661–672` 能拒绝配对仍不存在、锁定及锁定再解锁；原两项回归通过。但同公钥重配对使 find 再次成功，旧请求恢复，M3。 |
| L3 非 http(s) 限流旁路 | **到位** | **到位** | `service.rs:898–937` 的 v4 分派对无站点返回 bad_request；相似域名计算使用规范化 site，与配额一致。旧版本无 lookalike，保留旧行为可接受。 |
| L4 pending 交接 | **到位** | **部分到位** | `server.rs:120–146,249–301,419,430` 的普通取锁都经 ConnGuard；原短锁回归及新增失败断开测试通过。不存在已确认的交接死锁／永久悬置；整帧总期限仍未实现，M5。 |
| L5 意图消费 | **到位** | **到位** | `background.ts:439–453` 用 intentQueue 串行 get/remove，拒绝负年龄；双领取、过期与未来时间测试通过。 |
| L6 无表单锚点 | **到位** | **到位** | `content.ts:147–160,548–565,733,856` 记录和复核表单身份、连接性、password 类型；无 form 仅锚点。同表单之外不写，新添移动锚点对照通过。 |
| L7 检查失败 | **到位** | **到位** | `background.ts:422–436,531–536,716–721` 明分未知与旧版 unavailable；查询失败不生成保存提示，在线未知不发 save。`popup.ts:693–696,1225` 禁用新建。原失败查询测试通过。 |
| L8 attachment null | **到位** | **到位** | `import/keevo.rs:65–85,211–233` 用存在标志区分缺席／null；null 一律失败、v2 attachment kind 缺对象失败；写出端对应 Some(Some(Box))，向量与导入回归通过。 |
| L9 内存预算 | **部分到位** | **部分到位** | `crypto/export.rs:172,229` 的块数检查有效，Box 缩小字段结构。边界测试确认最多 2²⁰ 块且超限在 KDF 前拒绝；新预算及其测试不足，M1。 |
| L10 名称遮蔽 | **到位** | **到位** | `secret_ref.rs:291–333,451–493` 按形式区分 ID、统一忽略大小写名称集合计数，KV 与字段联合判歧义。新增精确名称不能静默遮蔽旧大小写匹配。 |
| L11 生成／解析 | **到位** | **到位** | `secret_ref.rs:735–896` 逐候选调用 SecretRef::parse、locate_item、locate_field，并比较字段 ID／KV 下标；普通字段最终有 ID 候选，heads 有全 ID 回退。基线分区／KV 往返和新增 100 个边界目标核对通过。 |
| L12 URI 结构／空白 | **到位** | **到位** | `secret_ref.rs:573–725` 结构字段有校验，用户名／密码／数据库名不 trim，查询键和值分别编码，重复／SSL 管理参数冲突失败。基线结构及空白测试通过。 |
| L13 排队拒绝冷却 | **到位** | **到位** | `developer.rs:230–270,300–325` 排到 prompting 后用当前时间重新检查拒绝，deadline 不再从排队结束重置。原并发冷却回归通过。 |
| L14 来源采样 | **部分到位** | **部分到位（时点说明）** | `origin.rs:181–226` 的链重读、父不晚于子、pid/start_us 复核有效；CLI 全部分派入口和 Agent 签名入口已加检查。`connected_us` 实际是开始采样的时间，M4；不把这一定义差异升级为已复现内核绕过。 |
| L15 使用披露 | **到位** | **部分到位** | `pairing.rs:262–270` 的站点允许门、清除 last_used、recent 搜索允许和 UI 披露有效；稳定排序的同键残留仍泄露使用顺序和截断成员，M2。 |

**L4 的取锁与 Drop 细查。** 在本次提交的生产 `server.rs` 中，阻塞取锁只有 `conn()` 内的 `lock(&slot.conn)`，调用点为读取 pairing_deadline 的短锁和处理完整帧的长锁。另一个入口是 `push_pending` 自身的 try_lock；循环结束前释放 guard，再重新检查 pending。裸锁还见于 `server.rs:873,933` 的原测试，不是生产旁路。ConnGuard::drop 先释放连接 mutex，才调用 push_pending；后者的 raw guard 在错误返回时释放，之后 shutdown 不再持有该 mutex。生产调用点也没有把 vault/pairing guard 带入 ConnGuard 的 Drop。新增测试强制事件 socket 写失败，验证 Drop 返回、mutex 可再取、读端也被关闭。失败事件可能没有交付，但伴随断连；它不是连接仍可用时静默丢失的保证违约。此结论不消除 M5，也不是对全部线程调度的形式证明。

**L9 的预算细查。** 2²⁰ 指块数，清单另占一段；门限的 off-by-one 正确。测试实际切出 1,048,577 个描述，Vec 容量为 2,097,152，每项 24 字节，**分配 50,331,648 字节（48 MiB）**，不是 24 MiB。再加一个块时 `split_v2` 和空口令 `open_export_v2` 都先报 Malformed，证明不是先做 KDF。节点预算的 192 字节系数尚无全面验证，不能用两个字段形状推成全部清单结构的证明；更严重的是字符串扩张不受其线性公式控制，M1。

**L10／L11 的可表示性。** 普通字段最终全 ID 路径可绕过空名、控制字符、长名、ID 形名称和大小写碰撞；两级 heads 回退也处理总引用长度。已标明分区的 KV 按分区定位，默认分区没有专用段，沿用全字段范围；相同范围中键与字段名冲突时，选定语法确实无法唯一表示，明确 ambiguous 合理。新增测试覆盖空串、大小写对、NFD／NFC 对、保留字符、C1 控制字符、257 字节、256 个需编码字符、32 位小写十六进制，逐一验证定位身份和解析值。未发现生成后错指或本可表示却失败的反例；这不是穷尽所有 Unicode 输入的证明。

**L14 的请求覆盖。** CLI 在 `cli.rs:145–149` 的统一入口核对，故 status、lock、resolve、items、item、totp、create、edit 均覆盖；CLI 的 read／inject／run 使用 resolve。Agent 在 `agent.rs:203–214` 的唯一 Sign 分支核对，覆盖本地、声明转发、全部算法和策略。Identities、SessionBind、不支持消息不检查 still_running：SSH 规范 §4.2 的承诺是每个**签名**请求，不是所有报文，这些路径不会绕过检查去签名。它不是签名期间持续监控或等待确认后第二次来源证明；本轮不把已有明确说明的采样竞态重新列为漏洞。进程表模型新增 22 个变更组合（链上不同成员的 ppid/start/tty/消失，两个 anchor 模式）均被拒绝。

**作者三项决定及两处偏离建议。**

1. 32 位小写十六进制只作 ID：实现与 secret-refs 一致，生成自动回退 ID；没有必要为本轮强加显式 ID 前缀。界面的复制动作走同一生成入口。security §12 没有另作相反的名称稳定性承诺，这一引用语义的权威说明在 secret-refs §2／§5。
2. 使用信息按站点允许：规范和 security §12 如实写明跨渠道使用、recent 排序及 lookalike 的披露代价；`BrowserSupport.swift:403` 中英确认文案说明最近 5 个登录按使用先后。M2 属于执行不完整，不要求改变决定。
3. 全会话 CLI 读写：`DeveloperSupport.swift:386–399` 已从“读取”改为“访问”，说明所有程序、keevo run 及脚本可读写全部条目；cli §5／§8、security §12 一致。unlocked 选项改为“解锁期间任何程序都可以使用”，ssh-agent 说明其同用户范围和转发限制。已接受的一行风险提示延期不重报。
4. 仅 v4 对非 http(s) candidates 返回 bad_request：**可接受**。v1–v3 不提供 lookalike；保留已冻结 v1 行为不会保留 L3 的新增域名返回路径。v4 的入口、配额和相似判断使用同一 site。
5. 不采用未公开 SDK 的进程唯一 ID：**可接受**。本轮不要求依赖私有接口，也不把有界重读等同于原子快照；需要修正的是现有代码声称取得“连接建立时间”的部分，M4。

## 3. 调整过的测试

| 调整 | 判断 | 保留的性质与限制 |
|---|---|---|
| `review6_sr1_id_and_title_collision_must_be_explicit` | **合理** | 新语义以形式排除名称候选；“解析到 ID”替换 ambiguous 是所选语义的直接结果，并新增无该 ID 时不回退标题。没有放宽到任选目标。 |
| `review6_sr2_kv_reference_is_not_shadowed_by_casefolded_label` | **合理** | 冲突 KV 没有独立 ID 语法，允许明确 ambiguous，仍禁止成功结果指向错误值。单靠这个断言可能掩盖全拒绝生成，基线分区／KV 正例和本轮边界生成测试提供正面对照。 |
| `review6_ex4_manifest_memory_lower_bound` | **不足以接受为预算验收** | 放弃“三倍”并采用明确新预算本身合理；但函数只加总 vault/items/fields 与 Imported/items/fields 的 capacity×size_of。没有遍历 sections、tags、KV／codes 内层、附件 Box／files、Builder 临时集合、段描述、字符串容量、KDF 或重加密存活期。两个样例都是单保险库、v1、无附件；临时加入的附件又被 pop。它保留了原形状的下界抽样，**不能承担新声称的全量上界检验**，M1。 |
| `review6_ip6_deadline_lock_schedule_needs_pending_handoff` | **合理** | 从手写裸锁模型改用生产 conn()，正是在检验新增自动交接入口。取锁路径审查排除了生产裸锁遗漏；新增失败 Drop 测试补上断开侧。此测试从未证明整帧期限，M5 需另补。 |
| L1 扩展 floor 夹具 | **合理** | 给出“曾以 v4 认证”实际对应的持久 floor，抽取新增生产函数；原不降级断言未变，新增无 floor 的兼容对照。本轮另测 floor 单调性与显式配对重置。 |
| L5 意图队列夹具 | **合理** | 提供模块级 intentQueue、执行生产 takePopupIntent；异步 get/remove 和两个并发请求仍保留，未把存储替换成同步原子操作以消除竞态。 |
| L6 锚点夹具 | **合理** | 补 type/isConnected/anchorForm 和生产 formOf，符合新增前置检查；保留“别的表单不被填”并增加锚点自身被填，避免因早退假通过。本轮再测锚点移表单时拒绝。 |

扩展原 6 项契约测试全部通过。`scripts/build-extension.sh --test` 的接入确实位于 e2e/browser/corpus 之前。Udemy 的移除与上述 4 项断言、3 项夹具调整分开：只是清单去掉不含必要脚本的快照，不能用识别率分母变化证明任何第六轮修复。

## 4. 新发现

### M1：来源标签复制使新的导入内存预算仍不成立

- **位置**：`spec/export.md:261–276`；`crates/keevo-core/src/import/keevo.rs:269–270`；`crates/keevo-core/src/import/mod.rs:494–496,638–651`；预算测试 `crates/keevo-core/src/import/review6_export.rs:44–94`。
- **问题**：清单有多个保险库时，每个条目都会新增 `Keevo · <vault.name>` 标签。exact 模式不截断此字符串，每个 Imported 独立保留副本。因此源清单中只出现一次的长名称可以按条目数扩张；“字符串不超过清单的两倍”和由此推得的约 2.8 GB 最坏值均不成立。块数限制和字段装箱不处理这一放大。
- **前提**：用户选择一个包含至少两个 vault 元素、其中一个名称较长且含多个条目的导出文件；v2 需要正确的导出密码认证。无需真实凭据或改动现有密文，测试只用自建清单。第二个 vault 可以为空。
- **影响**：导入进程内存压力／拒绝服务；即使后续写入阶段因条目格式上限拒绝，解析阶段已分配并保留这些字符串。此路径早已存在，但新 §6.4 正在为包含它的解析流程建立上界，故属于 L9 的未完成项。
- **严重程度**：**中**。
- **建议**：在展开来源标签之前按真实保留字节计数并设累计预算，或限制／共享派生的来源元数据；不能只限制输入长度。重算阶段峰值，包含容器 capacity、嵌套结构、字符串扩张、段描述和 KDF 存活期；将“全部限制在 KDF 前”改为文件／段边界在 KDF 前、JSON 节点在认证解密后。段描述按本机 Vec 容量实测为 48 MiB，不能只算 len。增加多 vault、长来源名及各嵌套结构的预算回归。
- **复现测试**：`review6c_m1_source_labels_obey_manifest_memory_budget` **失败**。200 条目、64 KiB 名称的合法认证 v2 夹具：文件 **75,324 B**，清单 **75,242 B**，计数 **1,633**；仅结果标签内容 **13,109,000 B**，已超过 `3×文件 + 2×清单 + 192×实际节点 = 689,992 B`。测试不是 RSS 测量，且故意只算保留下界。相同代码随条目数乘名称长度增长；例如 10,000 条目乘 1 MiB 名称就会产生约 10 GiB 标签，输入及节点仍远小于限额（推导，未实际分配）。因此不能用固定 768 MB 的节点余量挽救全局最坏值。

### M2：未授权站点的同名候选仍保留使用顺序，并改变截断成员

- **位置**：`crates/keevo-ipc/src/service.rs:1318–1325`；`crates/keevo-service/src/backend.rs:92–123`；`spec/ipc.md` §5.7 “last_used”及 `docs/security.md` §12 “最近使用的条目”。
- **问题**：后端先按使用时间排序；未获站点授权时，协议层用稳定的 `sort_by_cached_key((title.lowercase, subtitle.lowercase))` 排序。相同排序键继续保留后端的使用顺序。清除 last_used 字段不能消除排序这个信号；排序后截断 20 个也会随使用改变成员。
- **前提**：已配对但未获该站点填充授权的客户端；站点有两个以上标题、用户名相同或转小写后相同的登录。重复导入、手工创建等可形成这些条目。
- **影响**：在没有站点允许的情况下披露本机使用的相对顺序；超过 20 个时还影响返回集合。相同站点重复查询不消耗新的 distinct-site 配额。没有证明秘密值泄露。
- **严重程度**：**中**（元数据泄露）。
- **建议**：在与使用无关的排序键末尾加入稳定且唯一的 item_id；在截断前排序。回归应比较改变 record_use 前后的完整 ID 序列和成员集合，覆盖相同／大小写等价的显示字段。
- **复现测试**：`review6c_m2_equal_labels_do_not_disclose_usage` **失败**。真实临时 Vault、21 个相同标题／用户名登录、真实 Noise/socket；配对未获站点允许，前后 last_used 均为空。只给原来被截断的条目记一次使用，返回的 ID 顺序和成员集合都变化。

### M3：同一公钥重新配对会恢复已撤销配对的待确认更新

- **位置**：`crates/keevo-service/src/server.rs:640,661–672`；`crates/keevo-service/src/pairing.rs:532–555`；`spec/ipc.md:360` 的“不会因之后重新配对或解锁而恢复”。
- **问题**：提交前比较解锁代次，但配对只检查 `find(extension_public).is_some()`，没有比较配对实例。撤销后以同一扩展静态公钥重新配对，find 再次成功；原 update 的确认返回 true 后仍调用 apply。关闭旧 socket 只能阻止后续传输，不能取消已进入 write() 的业务提交。
- **前提**：同一次解锁内，更新确认尚未返回；该配对被撤销，再批准使用同一静态公钥的新配对，然后旧确认返回接受。是较强的并发／用户操作前提，不是无确认写入。
- **影响**：撤销的请求可以在新配对下修改旧条目，违反新承诺；客户端可能因旧 socket 已关闭看不到成功结果，但数据已经修改。
- **严重程度**：**中**。
- **建议**：请求绑定配对实例／不可复用的撤销代次，在收到请求时捕获，提交时与当前值比较；撤销必须使旧令牌永久失效。不要只比较静态公钥存在性，也不要依赖 UI 不显示旧确认或 socket shutdown 取消提交。
- **复现测试**：`review6c_m3_repairing_does_not_revive_pending_update` **失败**。沿用原 L2 服务夹具，confirm_update 中先调用生产 revoke，再经生产 Bound::save 模拟完成用户允许的新配对（同公钥、更新 paired_at_ms／名称）；旧确认返回后 write 得到 Ok，条目密码变为合成的新值。测试精确复现存储／提交语义，未声称自动驱动原生 UI 完成这一调度。

### M4：“连接建立前启动”实际上只检查“开始采样前启动”

- **位置**：`crates/keevo-service/src/origin.rs:216–226`；调用点 `cli.rs:116–123`、`agent.rs:168–175,188–189`；`spec/cli.md:69–72`、`spec/ssh-agent.md` §4.2、`docs/security.md` §12 来源一致性说明。
- **问题**：connected_us 是 peer_origin 被调用时的 SystemTime::now，不是 connect、accept 或内核记录的连接建立时间。CLI 在它之前还做代码校验，服务也先 spawn 处理线程。真实连接建立与开始采样之间存在窗口；此变量不能证明对端早于真实连接建立。
- **前提**：处理线程或代码校验有延迟。若讨论 PID 复用，窗口还要求原对端退出、实例变化及通信端点仍可用；本轮没有实机复现这些额外条件。
- **影响**：规范和代码注释把有界防护说得更强，妨碍正确评估剩余窗口。没有据此确认绕过来源绑定，父链重读和后续 still_running 的实质改进仍成立。
- **严重程度**：**建议**（时点／保证范围的清晰度）。
- **建议**：可接受地收窄为“不得晚于本次来源采样开始”，变量改为 sampled_before_us，并同步规范、security；若要承诺更早的界限，应在相应时点取得并传递证据，不能把处理时刻叫连接建立时刻。无需为了本项采用非公开进程唯一 ID。
- **复现测试／证据**：静态可直接定位 now 的取样位置和调用顺序；没有提供伪称能够复现真实 PID 重用的测试。`review6c_l14_rechecks_every_sampled_ancestor` 是通过的正面对照，验证祖先重读而不验证真实连接时点。

### M5：相对 socket 超时不能兑现整帧 5／10 秒完成期限

- **位置**：`crates/keevo-service/src/server.rs:284–292,485–498`；`crates/keevo-ipc/src/frame.rs:14–18`；`spec/ipc.md:257–258`。
- **问题**：发送前设置一次 SO_SNDTIMEO，随后 write_socket_frame 对长度和内容调用 write_all。底层一次 write 只完成部分内容时，write_all 会继续下一次 write，而每次调用重新获得相对超时。持续缓慢读取的对端可以使整帧超过所写的 5／10 秒仍成功，ConnGuard 在普通回复期间继续被占用。
- **前提**：发送缓冲区有背压，对端按小批次继续读，导致分次写入；不需要停止读取到触发 socket 单次超时。
- **影响**：新总时限承诺不成立，pending 事件交接和处理线程释放可以被延后。单帧长度有限，不据此声称逻辑死锁、无限数据放大或锁定后取密。
- **严重程度**：**低**（资源／时限防御不足）。
- **建议**：每帧使用固定的 Instant deadline，在每次底层 write 前重算剩余时长，期限已到即关闭；头与正文共用同一期限。普通响应和事件走同一实现，保留部分发送失败后关闭 Noise 连接的处理。
- **复现测试**：`review6c_m5_socket_timeout_bounds_whole_frame` **失败**。真实 UnixStream、生产 write_socket_frame、65,519 B payload，先填满发送缓冲区，再让读取方持续小批量读。为避免长测，将相同机制的超时缩为 40 ms；整帧在 **316.5 ms** 后仍返回 Ok。断言还允许两倍时限的调度余量。此测试证明配置机制没有整帧期限，不冒称已直接跑过生产 10 秒边界或完整事件背压场景。

## 5. 验证记录与附件

环境：macOS（Darwin）、Rust 1.97.1、Node.js v22.14.0、Python 3.12.4。Cargo 依赖使用本机缓存；Python 使用已有临时 venv `/private/tmp/keevo-review6.B8tIG6/repo/.venv/bin/python`（只运行解释器和依赖，不读取旧评审结论）；Node 依赖复制该临时副本的 node_modules，再由当前提交构建 WASM／TypeScript。未下载依赖。

| 命令／检查 | 结果 |
|---|---|
| `git clone --no-hardlinks /Users/xiaowen/github/keevo repo`；`git checkout --detach adef731bf50ffc51c0d9eaec3f62a84eaa9bff6a`；`git rev-parse HEAD` | 成功，哈希完全一致。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace`（新增测试前） | 沙箱首跑因 CLI 本机 Unix socket 的 Operation not permitted 失败，退出 101；获准重跑后 **446 passed、0 failed、10 ignored，退出 0**。[完整基线](logs/baseline-cargo-unsandboxed.log)、[首跑](logs/baseline-cargo.log)。 |
| `<venv>/bin/python -I spec/reference/generate_vectors.py --check` | 通过，退出 0；包含 export-v2。[日志](logs/baseline-vectors.log)。 |
| `python3 -I spec/reference/format_vectors.py --check` | 通过，退出 0。[日志](logs/baseline-format-vectors.log)。 |
| `<venv>/bin/python -I spec/reference/ipc_vectors.py --check` | 通过，退出 0；这是现有 IPC 向量，不冒充 v3／v4 的独立跨实现证明。[日志](logs/baseline-ipc-vectors.log)。 |
| `CARGO_NET_OFFLINE=true npm_config_offline=true npm_config_cache=<临时目录> scripts/build-extension.sh` | 当前提交扩展构建通过，退出 0。[日志](logs/build-extension.log)。 |
| `node --test apps/browser-extension/test/review6_contracts.mjs`（新增测试前） | 原 6 项通过，退出 0。[日志](logs/baseline-extension-contracts.log)。 |
| `CARGO_NET_OFFLINE=true cargo build -p keevo-native-host -p keevo-service --locked`；`node apps/browser-extension/test/e2e.mjs` | 构建通过。Node 首跑因 socket 沙箱失败；获准后本机链路 **15 项通过，退出 0**。[成功日志](logs/baseline-extension-e2e-unsandboxed.log)、[首跑](logs/baseline-extension-e2e.log)。 |
| `CARGO_NET_OFFLINE=true cargo test --workspace --lib review6c_ --no-fail-fast -- --nocapture` | 在加入最后的 M5 测试前，7 项：**4 passed、3 failed，退出 101**。失败分别为 M1／M2／M3，非编译或环境失败。[日志](logs/review6c-rust-final.log)。 |
| `CARGO_NET_OFFLINE=true cargo test -p keevo-service --lib review6c_m5 -- --nocapture` | 最后新增的时限测试 **1 failed，退出 101**。[日志](logs/review6c-timeout.log)。合计新增 Rust **8 项：4 通过、4 预期失败**。 |
| `node --test --test-name-pattern=review6c_ apps/browser-extension/test/review6_contracts.mjs` | 新增 3 项均通过，退出 0。[日志](logs/review6c-extension.log)。 |
| `cargo fmt --all`；`git diff --check`；在 HEAD 的干净 git archive 副本执行 `git apply --check <补丁>` | 全部通过；补丁只增加测试，无产品行为修复或依赖修改。 |
| 原仓库 `git status --short`；`git rev-parse HEAD` | 干净，仍为评审提交。 |

**新增合计 11 项：7 通过、4 预期失败。** M4 是文档时点发现，无失败测试；其余四项均有可复现失败断言。失败保留为失败，没有修改产品逻辑或倒置断言。

**未运行／证据边界：**

- 没有完整运行 `scripts/build-extension.sh --test` 的 Chrome browser/corpus 阶段，也没有运行 `scripts/package-macos.sh --verify`。本机有 Node、macOS、Chrome，并非误报环境缺失：当前 `cdp.mjs:84–96` 会临时改写用户级 Chrome for Testing AppleLanguages 后恢复，仍会写临时目录之外；完整浏览器／系统集成脚本也未建立符合本次要求的外网阻断和系统写入隔离。本轮遵守“只在临时目录、不访问网络服务”，执行可独立隔离的构建、契约和本机 e2e 部分；不推测剩余脚本结果，不沿用作者的通过记录作为本轮实测。
- 基线的 10 个忽略项维持原状，不计通过；没有断电验收、长期覆盖率模糊测试、Loom／调度穷举、真实 PID 重用实验或 2.8 GB 顶格内存测试。
- M1 量测保留字符串下界，M5 是同机制的缩短时限验证，M3 模拟重新配对完成的存储提交；各自证据范围已在发现中说明。
- 编写 L4 测试时，第一次使用对端 SHUT_RD 未能在 macOS 上可靠制造写失败，第二次在已关闭 socket 上设置读超时得到 EINVAL；最终改为发送端 SHUT_WR，提前设置读超时，验证生产 Drop 的错误处理。它最终通过，不将这些夹具错误计为产品缺陷。
- 全程不访问真实账号、密码、密钥、网站或网络服务。没有执行外部审计／下载命令；没有把函数 mock 当作 Chrome UI 实测。

附件：[测试补丁](review6c-tests.patch)。补丁直接适用于评审 HEAD；完整报告、补丁及上述原始日志一并提供。只增加测试，未修复产品实现。
