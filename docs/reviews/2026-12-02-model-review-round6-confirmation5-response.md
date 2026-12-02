# 2026-12-02 第六轮第五次确认评审的处理记录

- **评审报告**：[2026-12-02-model-review-round6-confirmation5.md](2026-12-02-model-review-round6-confirmation5.md)。**第五次确认评审**，由外部模型完成（与正式评审相同）。
- **评审提交**：`3b111b1`；范围 `git diff 15650db..3b111b1`；基准是第四次确认评审的[报告](2026-12-02-model-review-round6-confirmation4.md)与[处理记录](2026-12-02-model-review-round6-confirmation4-response.md)。
- **评审结论**：导出文件第 2 版修改后可以冻结。确认 2 项问题，都是"建议"，都在导入写入阶段的内存分项上界（N10、N11）；没有严重、高、中、低级的发现。N8（键数检查的时点）到位；保险库信封"不超过 L + ⌈L/16⌉ + 320 字节"经 0 到 16 MiB 的全部明文长度核对成立。已冻结的 8 个对象，冻结条文与第四次确认评审的判断一致。
- **冻结**（作者决定）：按评审"修改后可以冻结"的判断，处理完 N10、N11 后即冻结导出文件第 2 版（export.md 3.0，§6.1–§6.3 的文件格式；§6.4 的资源上限与内存预算不属于格式），不再做第六次确认。第六轮评审的 9 个对象至此全部冻结。
- **处理结果**：
  - N10、N11 处理完毕。规范：export.md 2.6（内存预算），随即升到 3.0（冻结）。
  - 评审补丁中的 7 项测试并入仓库，名称以 `review6c5_` 开头。修复前 2 项失败、5 项通过，与报告一致；修复后全部通过。
  - 这两项及此前相关测试的上界按新系数调整，见 §2。

## 1. 问题

| 编号 | 级别 | 结论 | 处理 | 回归测试 |
|---|---|---|---|---|
| N10 概要的副标题与网址可以来自同一字段 | 建议 | **已确认** | `purpose` 为用户名的网址字段既是概要的副标题、又在网址列表中，加上详情中的一份，内容按三份计。修订行 R 改为 3.1875M + 每个节点 384 字节 | `review6c5_revision_bound_covers_overlapping_overview_roles` |
| N11 空附件与小附件的信封与容器 | 建议 | **已确认** | 每个附件计入两个信封（包裹密钥 320 字节、元数据不超过 464 字节）与附件行、外层向量的保留容量（不超过 224 字节）；每块计入信封与块向量的保留容量。已加密的附件 B 改为 1.0625F + 每块 384 字节 + 每个附件 1024 字节 + 512 字节（附件只有一到三个时外层向量的最小容量） | `review6c5_attachment_bound_covers_empty_files_and_capacity` |

export §6.4 另写明这一阶段其余的辅助对象由哪一项的余量覆盖（导入结果向量的原容量、新条目 ID 的向量、附件元数据 JSON 与单块的加密工作缓冲、最后写入时附件引用的向量），以及 T 中的临时概要对象。峰值的粗略相加改为 2.0625F + 10.3125M + 1490N + 384C + 4 MiB，各项同时接近上限时约 10.2 GB（原来约 9.7 GB）。

## 2. 测试的并入与调整

- 评审补丁原样应用（只含测试）。7 项中 5 项按原样通过（键数上限的边界与去重标签、构造前拒绝、导入时的来源标签边界、T 的各个时点、信封长度的穷举）。
- 两项失败的测试，以及此前涉及同一公式的测试，上界换成新系数，断言不变：
  - R：`review6c5_revision_bound_covers_overlapping_overview_roles`、`review6c4_n5_revision_bound_includes_overview_content`、`review6c3_write_stage_rows_are_linear_in_nodes`、`review6c3_n1_write_stage_counts_document_and_revision_rows`，由 2.125M + 384N 改为 3.1875M + 384N。
  - B：`review6c5_attachment_bound_covers_empty_files_and_capacity`、`review6c4_n5_attachment_bound_includes_envelope_padding`，由 1.0625F + 344C + 512A 改为 1.0625F + 384C + 1024A + 512。
- 调整后最紧的样例：网址兼作副标题 406,144 ≤ 429,662；一个空附件 1,088 ≤ 1,430。

## 3. 验证

- `cargo test --workspace`：489 项通过，11 项忽略（原来的 10 项，加上约 3 分钟的解密阶段测试）；review6c5 的 7 项全部通过。
- 扩展：`scripts/build-extension.sh --test` 全部通过（评审约定 13 项、端到端 15 项、真实浏览器 29 项、语料 143 页，真实网站 104/104）。
- `cargo fmt --check`、`cargo clippy --workspace --all-targets`（0 警告）、`cargo vet --locked`、`cargo deny check`、密码学边界检查、翻译表检查通过；应用构建与冒烟测试通过。
