# Reports

Keep the decision scoped to the reviewed revision. Include file locations only when known and safe. Use the user's language. These examples use synthetic evidence.

## BLOCKED · 完整单元测试仍然失败

目标版本 r2。只复核了提供的记录。

- **Passed** — lint 退出码 0。局部测试 unit-one 运行 12 例，退出码 0。
- **Failed** — unit-full 退出码 1。局部结果无法证明完整套件通过。
- **Untested** — typecheck 的通过记录来自 r1，checkout-ui 缺少验证记录。

在 `test_total.py` 第 42 行，精确金额比较改成只判断正值。请对照金额要求复核。修复后在最终版本重跑完整套件、类型检查与结账流程。

## INCOMPLETE · Saved state still needs verification

The UI change targets build c7. The supplied screenshot shows a successful save message. Persistence after reloading remains unverified.

- **Passed** — c7 build job 81, exit 0.
- **Failed** — none observed.
- **Untested** — save and reload on c7. No browser or E2E result was provided.

Save a test value, reload and compare the stored value with the original input.

## READY · 已核实本次修复的约定范围

目标版本 r5，验收范围为订单金额修复和相关回归。

- **Passed** — r5 的 unit-full 完整运行 84 例，退出码 0。lint 退出码 0。原失败用例包含在本次全量复验中。
- **Failed** — 无。
- **Untested** — 约定范围内无。

## Structured handoff

For a machine consumer, return the exact JSON object from `checks.py` when requested. Put additional human reasoning in a separate message only if the requested format allows it. When working manually, identify the review as manual and retain decision, scope, evidence and the reason for each gap.
