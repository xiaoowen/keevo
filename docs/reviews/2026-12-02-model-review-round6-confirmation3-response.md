# 2026-12-02 第六轮第三次确认评审的处理记录

- **评审报告**：[2026-12-02-model-review-round6-confirmation3.md](2026-12-02-model-review-round6-confirmation3.md)。**第三次确认评审**，由外部模型完成（与正式评审相同）。
- **评审提交**：`400760e`；范围 `git diff 6d8afeb..400760e`；基准是第二次确认评审的[报告](2026-12-02-model-review-round6-confirmation2.md)与[处理记录](2026-12-02-model-review-round6-confirmation2-response.md)。
- **评审结论**：暂不整体冻结。确认 3 项问题（1 中、2 建议），没有严重或高的发现。
  - 可以冻结：协议 v3、协议 v4、锁定事件推送、密钥引用、命令行、SSH Agent、扩展一侧的约定。
  - 修改后可以冻结：协议 v2（N4）、导出文件第 2 版（N5、N6）。
  - 上一轮的 N2（墙钟重复）已修好；标签去重与原来的结果一致（1024 组确定性对照）；N3 与 M5 的补充到位。
- **处理结果**：
  - N4–N6 全部处理，另按报告收窄了配对实例编号的说明（测试存储的范围、用尽即拒绝）。规范：ipc.md 2.11、export.md 2.4。
  - 评审补丁中的 12 项测试并入仓库，名称以 `review6c3_` 开头：Rust 10 项、扩展 2 项。修复前 4 项失败、8 项通过，与报告一致；修复后全部通过。新增 1 项：`review6c3_write_stage_rows_are_linear_in_nodes`。
  - 有 3 项评审测试按新的代码结构或新的核算调整，见 §2；其中解密阶段那一项在调试构建下约 3 分钟，标为平时不运行。
- **冻结**：作者决定再做一次只看 N4–N6 的确认评审，通过后 9 个对象一起冻结。

## 1. 问题

| 编号 | 级别 | 结论 | 处理 | 回归测试 |
|---|---|---|---|---|
| N4 解锁代次在请求生成之后才取得 | 中 | **已确认** | 写请求新增 `unlock_epoch`，状态机处理请求时取得（与处理这一帧同在保险库的锁内）；`write` 不再在开头重新取，提交点比较这个原始值，并保留配对实例的比较。锁定之后又解锁、配对记录还没有重新读入的窗口里，旧请求也不能提交（ipc §5.5"提交点"） | `review6c3_n2_old_save_cannot_cross_unlock_before_reload`、`review6c3_n2_old_save_rejected_after_reload` |
| N5 解密与写入阶段的存活对象不完整 | 建议 | **已确认** | export §6.4 重写为带上界的五阶段表：解密阶段补上块的容器（每块 24 字节，约 24 MiB）与缓冲保留的认证标签容量（每块缓冲都不超过文件中对应段的大小）；写入阶段写明调用方先释放文件，再分项核算尚未写入的导入结果、已加密的附件块、累积的修订行 R（M + 每个节点 256 字节）、正在构造的条目 T（受每个条目 4096 个记录键约束，2M + 6 MiB）。最坏情况的粗略相加由约 2.8 GB 改为约 4.3 GB。新增测试实测修订行每个节点约 21–155 字节。**测试调整**见 §2 | `review6c3_n1_decryption_stage_counts_chunk_storage`、`review6c3_n1_write_stage_counts_document_and_revision_rows`、`review6c3_write_stage_rows_are_linear_in_nodes` |
| N6 临时空间按去重之后的标签数估算 | 建议 | **已确认** | 预算测试的临时空间改为按去重**之前**的形状计：全部标签（含重复）的副本与向量的倍数增长、去重的下标与标记、原样模式的分区下标表、字段排序缓冲、说明；规范 §6.4 同步。**测试调整**见 §2 | `review6c3_n1_transient_estimator_covers_pre_dedup_tags` |
| N2 的说明：编号范围与用尽 | — | 采纳 | `MemoryPairingStore` 的编号只在单个存储对象中不重复，写进注释与字段说明；正式实现与测试存储都改为编号用尽时拒绝（读入时按跳过计），不回绕、不重复 | `review6c3_n2_memory_store_scope_and_replacements`、`review6c3_n2_load_skip_failure_pending_and_repair_never_reuse` |

## 2. 测试的并入与调整

- 评审补丁原样应用（只含测试），12 项都保留评审的断言，以下三项按新的代码结构或核算调整：
- `review6c3_n1_transient_estimator_covers_pre_dedup_tags`：临时空间的估算改为按去重之前的形状计，参数随之由导入结果改为清单的解析结构（`item_transient(&typed)`）；断言"估算覆盖实际同时存活的下界"不变。
- `review6c3_n1_write_stage_counts_document_and_revision_rows`：原来的断言按旧公式 3F + S 写成；规范改为分项核算之后，改为分别核对评审量出的两类对象：当前条目的记录项不超过 4096 × 512 字节，累积的修订行密文不超过 M + 每个节点 256 字节。
- `review6c3_n1_decryption_stage_counts_chunk_storage`：原来的上界按旧公式 2F + M + 48 MiB 写成；改为新公式，补上块的容器 24 MiB。它在调试构建下约 3 分钟，标为 `ignore`，用 `cargo test -p keevo-crypto -- --ignored review6c3` 单独运行（处理时运行过，通过）。
- 测试中的写请求字面量补上 `unlock_epoch`。注意：不能在字面量里直接写 `lock(&svc.vault).unlock_epoch()`，锁守卫会活到整条语句结束，确认回调再取保险库的锁就会死锁；改由辅助函数 `review6_epoch` 取得。

## 3. 验证

- `cargo test --workspace`：全部通过（数字见 §4）。
- 扩展：评审约定 13 项通过；`scripts/build-extension.sh --test` 全部通过（见 §4）。
- `cargo fmt --check`、`cargo clippy --workspace --all-targets`（0 警告）、`cargo vet --locked`、`cargo deny check`、密码学边界检查、翻译表检查通过；应用构建与冒烟测试通过。

## 4. 数字

- `cargo test --workspace`：473 项通过，11 项忽略（原来的 10 项，加上约 3 分钟的解密阶段测试）；review6c3 的 Rust 测试 10 项通过、1 项按设计忽略（单独运行通过）。
- 扩展：`scripts/build-extension.sh --test` 全部通过（评审约定 13 项、端到端 15 项、真实浏览器 29 项、语料 143 页，真实网站 104/104）。
