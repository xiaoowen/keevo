# 2026-12-02 第六轮第二次确认评审的处理记录

- **评审报告**：[2026-12-02-model-review-round6-confirmation2.md](2026-12-02-model-review-round6-confirmation2.md)。**第二次确认评审**，由外部模型完成（与正式评审相同）。
- **评审提交**：`6d8afeb`；范围 `git diff adef731..6d8afeb`；基准是第一次确认评审的[报告](2026-12-02-model-review-round6-confirmation.md)与[处理记录](2026-12-02-model-review-round6-confirmation-response.md)。
- **评审结论**：仍不建议整体冻结。确认 3 项问题（1 中、2 建议），没有严重或高的发现。
  - 可以冻结：协议 v3、协议 v4、锁定事件推送、密钥引用、命令行、SSH Agent、扩展一侧的约定。
  - 修改后可以冻结：协议 v2（N2）、导出文件第 2 版（N1）。
  - M2、M4、M5 到位；M1、M3 部分到位，剩余问题即 N1、N2。`snow` 升级的两点（握手出错后不再使用同一个握手状态；握手行为不变）都确认到位。
- **处理结果**：
  - N1–N3 全部处理，另按报告对 M5 的说明调整了兜底超时。规范：ipc.md 2.10、export.md 2.3。
  - 评审补丁中的 9 项测试并入仓库，名称以 `review6c2_` 开头：Rust 7 项、扩展 2 项。修复前 3 项失败、6 项通过，与报告一致；修复后全部通过。新增 1 项：`review6c2_exact_tags_dedup_keeps_first_in_order`。
  - 有 2 项评审测试按新的代码结构调整，见 §2。
- **冻结**：作者决定再做一次只看 N1–N3 的确认评审，通过后 9 个对象一起冻结（配对实例这一性质已经改过两次，每次确认都在上一次的修改中发现了问题）。

## 1. 问题

| 编号 | 级别 | 结论 | 处理 | 回归测试 |
|---|---|---|---|---|
| N1 最终结构的遍历没有核算构造期间的第三份标签 | 建议 | **已确认** | 构建器去掉以标签内容为键的去重集合：规整模式最多 100 个标签，线性查重；原样模式的标签个数没有上限，先全部加入，`finish` 中按下标排序去重、保留第一次出现的，只用下标与标记（每个标签约 9 字节），不另存内容。export §6.4 改为按导入的五个阶段逐项核算同时存活的数据（文件、段描述、KDF、清单明文、块明文、正在拼接的附件、解析结构、重新加密的块），解析结构计入正在构造的那一个条目的临时空间；§6.1 段描述同步为约 48 MiB。预算测试加上最大条目的临时空间（标签下标、字段排序缓冲、说明），实测每个节点约 8–111 字节。**测试调整**见 §2 | `review6c2_m1_inflight_tag_copies_fit_structure_budget`、`review6c2_m1_source_utf8_and_capacity_boundaries`、`review6c2_exact_tags_dedup_keeps_first_in_order` |
| N2 配对时间重复时旧更新仍会提交 | 中 | **已确认** | 配对记录新增 `instance`：记录进入内存时（解锁后读入，或新的配对保存成功）由存储分配，进程内单调递增、不会重复，不写入数据库（持久格式不变）。写请求带上 `pairing_instance`，提交点比较它。配对时间只用于显示。等待中的请求跨不过锁定与重启（解锁代次与进程），所以编号只在内存中也够用 | `review6c2_m3_repeated_wall_clock_does_not_revive_update`、`review6c_m3_repairing_does_not_revive_pending_update` |
| N3 浏览器测试的替代分支接受"从未产生意图" | 建议 | **已确认** | 弹窗领到意图时在 `body` 上记下 `data-intent`；`browser.mjs` 统计测试与新打开的弹窗领到 `search` 的总次数，断言恰好一次：测试没有取到时，弹窗必须领到；测试取到时，弹窗显示出列表之后不应也领到。连续运行三次都通过。**测试调整**见 §2 | `review6c2_browser_fallback_rejects_absent_intent`、`browser.mjs` 的"搜索全部条目…"一项 |
| M5 的说明：兜底超时用的是 poll 之前的剩余时间 | — | 采纳 | `poll` 返回之后重新计算剩余时间，期限已到即失败，再设 `SO_SNDTIMEO` | `review6c2_m5_*` |

## 2. 测试的并入与调整

- 评审补丁原样应用（只含测试），9 项都保留评审的断言，以下两项按新的代码结构调整：
- `review6c2_m1_inflight_tag_copies_fit_structure_budget`：原来读取构建器的 `tag_set`，修复后这个集合不存在；改为计入去重时的临时空间（每个标签一个下标与一个标记），断言"标签循环期间同时存活的数据不超过结构预算"不变。
- `review6c2_browser_fallback_rejects_absent_intent`：它从 `browser.mjs` 按文本截取片段运行。修复后片段在最后一次 `state` 之前就按"恰好领到一次"失败，因此替身 `send` 只被调用一次（原来断言两次）；替身的 `eval` 对任何表达式都返回 `true`，读不到 `data-intent` 的值，正好代表"弹窗没有领到"。断言"没有任何领取时应拒绝"不变。
- `review6c2_m5_production_time_limits` 用真实的 5 秒与 10 秒期限，使服务层的测试多用约 10 秒；它检验的就是生产常量，保留。

## 3. 验证

- `cargo test --workspace`：463 项通过，10 项照旧忽略；review6c2 的 8 项（评审 7 项、新增 1 项）全部通过。
- 扩展：`scripts/build-extension.sh --test` 全部通过（评审约定 11 项、端到端 15 项、真实浏览器 29 项、语料 143 页，真实网站 104/104）；真实浏览器测试另外单独连续运行三次，都通过。
- `cargo fmt --check`、`cargo clippy --workspace --all-targets`（0 警告）、`cargo vet --locked`、`cargo deny check`、密码学边界检查、翻译表检查通过；应用构建与冒烟测试通过。
