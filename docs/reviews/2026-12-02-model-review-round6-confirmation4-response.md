# 2026-12-02 第六轮第四次确认评审的处理记录

- **评审报告**：[2026-12-02-model-review-round6-confirmation4.md](2026-12-02-model-review-round6-confirmation4.md)。**第四次确认评审**，由外部模型完成（与正式评审相同）。
- **评审提交**：`15650db`；范围 `git diff 400760e..15650db`；基准是第三次确认评审的[报告](2026-12-02-model-review-round6-confirmation3.md)与[处理记录](2026-12-02-model-review-round6-confirmation3-response.md)。
- **评审结论**：8 个对象可以冻结（协议 v2 这次也通过）；导出文件第 2 版修改后可以冻结。确认 3 项问题，都是"建议"，都在导入写入阶段的内存分项上界（N7–N9）。没有严重、高、中、低级的发现。N4、N2 的说明与 N6 到位。
- **冻结**（作者决定）：先冻结评审已通过的 8 个对象——浏览器协议 v2、v3、v4（连同锁定事件推送的语义与扩展的约定，ipc.md 3.0），密钥引用、命令行、SSH Agent 三份规范（各 1.0）。冻结清单见 `spec/README.md`。导出文件第 2 版按评审的建议补上分项上界，再做第五次确认。
- **处理结果**：
  - N7–N9 全部处理；N8 中"4096 个记录键在构造之后才检查"是实现缺陷，已修复。规范：export.md 2.5。
  - 评审补丁中的 9 项测试并入仓库，名称以 `review6c4_` 开头。修复前 4 项失败、5 项通过，与报告一致；修复后全部通过。
  - 4 项评审测试的上界按新公式调整，1 项改为断言构造即被拒绝，见 §2。

## 1. 问题

| 编号 | 级别 | 结论 | 处理 | 回归测试 |
|---|---|---|---|---|
| N7 修订行 R 漏计概要中复制的内容 | 建议 | **已确认** | 概要复制标题、副标题、网址与标签，内容按两份计；信封按保险库信封的 Padmé 计算：明文 L 字节的信封不超过 L + ⌈L/16⌉ + 320 字节（Padmé 对超过 256 字节的长度多出的部分小于 n/16）。R 改为 2.125M + 每个节点 384 字节（含行结构） | `review6c4_n5_revision_bound_includes_overview_content`、`review6c3_write_stage_rows_are_linear_in_nodes` |
| N8 当前条目 T 漏计填充加密缓冲；4096 键在构造之后才检查 | 建议 | **已确认** | T 计入文档的内容、详情与概要的规范编码、各自的填充加密缓冲，改为 5.125M + 每个节点 800 字节 + 3 MiB。`template_doc` 在分配任何记录之前按将生成的键数（标题、每个分区、每个字段、每个不同的标签各一个，其他编辑至多各一个）检查 4096 的上限，超过即返回 `TooManyKeys`；计数只借用标签名，不复制内容 | `review6c4_n5_current_item_includes_seal_work_buffer`、`review6c4_n5_document_key_limit_precedes_budgeted_allocation` |
| N9 已加密的附件漏计 Padmé | 建议 | **已确认** | 已加密的附件 B 改为 1.0625F + 每块 344 字节 + 每个附件 512 字节（含块的容器、包裹密钥的信封与元数据），附件数不超过 N/9 | `review6c4_n5_attachment_bound_includes_envelope_padding` |

export §6.4 的阶段 5 因此为 F + S + B + R + T，峰值的粗略相加为 2.0625F + 9.25M + 1433N + 344C + 3 MiB，各项同时接近上限时约 9.7 GB（原来写约 4.3 GB）。这是上界的相加：条目逐个写入，尚未写入的导入结果在缩小、修订行在增长，很长的字符串与很密的节点也不能同时用满清单，实际远小于此。占大头的是与节点数成正比的部分，改成流式读写之后可以降到与单个条目成正比（第六轮处理记录 §7 的未决项）。

## 2. 测试的并入与调整

- 评审补丁原样应用（只含测试）。新增的 9 项中，以下 4 项按新的公式或修复后的行为调整，各自在测试中注明原来的断言与理由：
  - `review6c4_n5_revision_bound_includes_overview_content`：上界由 M + 256N 改为 2.125M + 384N，断言不变。
  - `review6c4_n5_current_item_includes_seal_work_buffer`：上界由 2M + 6 MiB 改为 5.125M + 800N + 3 MiB，断言不变。
  - `review6c4_n5_attachment_bound_includes_envelope_padding`：上界由 F + 64C 改为 1.0625F + 344C + 512A，断言不变。
  - `review6c4_n5_document_key_limit_precedes_budgeted_allocation`：原来先构造文档、再量它的记录项；修复后构造在分配之前就被拒绝，改为断言 `template_doc` 返回 `TooManyKeys`。
- 上一轮的 `review6c3_write_stage_rows_are_linear_in_nodes` 与 `review6c3_n1_write_stage_counts_document_and_revision_rows` 中的 R 改为新公式；前者另计入行结构本身的大小。

## 3. 验证

- `cargo test --workspace`：482 项通过，11 项忽略（原来的 10 项，加上约 3 分钟的解密阶段测试）；review6c4 的 9 项全部通过。
- 扩展：`scripts/build-extension.sh --test` 全部通过（评审约定 13 项、端到端 15 项、真实浏览器 29 项、语料 143 页，真实网站 104/104）。
- `cargo fmt --check`、`cargo clippy --workspace --all-targets`（0 警告）、`cargo vet --locked`、`cargo deny check`、密码学边界检查、翻译表检查通过；应用构建与冒烟测试通过。
