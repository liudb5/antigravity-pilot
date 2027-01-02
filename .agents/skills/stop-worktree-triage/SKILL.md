---
name: stop-worktree-triage
description: >-
  AGY Pilot 仓库维护专属：当排查或修改 Stop 交付门禁误拦、compactDetected/CHECKPOINT、
  priorFailure 超集消解、core/worktree.py 跨平台摘要、热路径性能或 Windows/Python 3.8 回归测试时使用。
  不适用：常规 UI、文档、意图路由改动或与 Stop/worktree/热路径性能无关的问题不要加载。
---

# Stop 误拦与跨平台工作树排查清单

## 1. 先查证据再改码
1. 运行 `python3 scripts/pilot_cli.py --verification <conv_id>`，并核查 `sessions/<id>.json` 中的 `compactCarryoverDirty`、`priorFailure`、`hardBlock`、`treeStatus`/`treeDigest`、`pendingReconciles`。
2. 对照 `transcript.jsonl` 尾部步号，确认是否存在宿主 `CHECKPOINT`、`Tool execution was canceled` 或滚出旧窗口的延迟结果（`reconcile_pending` 须用 1MB 兜底尾读与共享 `tail_cache`）。

## 2. Stop 误拦与热路径红线
- **压缩判定（`hooks/transcript_tail.py`、`hooks/engine.py`）**：`USER_INPUT` 仅认 `<USER_REQUEST>` 首行 `/compact`；`GENERIC` 与后台任务通知绝不触发压缩；宿主 `CHECKPOINT` 必须按 `compact_since_step` 递增去重。
- **取消与超集消解（`core/failure_tracker.py`、`core/verification.py`）**：覆盖英美拼写 `cancell?ed` 及宿主任务取消文案，绝不误伤业务单测名；全量超集仅消解**更早修订的非必需局部失败**，严守 8 条红线（必需项、跨运行器、局部互不消解、禁参数降级如 `-race`、同修订防 flaky、`discover -p` 匹配、禁 `pytest -o` 冒充、Go `-tags` 精确相等）及根作用域防子目录冒充。
- **门禁与提示隔离**：含 `cd`/`export`/`pushd`/`popd` 的链式 `deliveryTestCmd` 不拆根目录伪必需项；溢出/截断/撤销兜底/损坏恢复保持 `hardBlock=True`；Stop 拉回防重复建议提示绝不写入 `audit.jsonl`；盲审结构化通过须返回严格纯 JSON 对象（无围栏，含 `verdict: "PASS"` 与整型 `unresolvedCount`）。
- **热路径与多锚点防退化（`core/execution_receipt.py`、`hooks/transcript_tail.py`、`hooks/results.py`、`hooks/guards.py`）**：
  - `compute_build_identity` 缓存须严守 2 秒 Racy-Git 保护窗（`max_mtime_ns < computedAtNs - 2s`）与 `OSError`/`can_cache=False` 清槽防脏读；
  - 多锚点核验与 `_reconcile_settled_conflicts` 复用单次 `_probe_official_transcript_stat` + 本轮 `tail_cache` 冲突索引，杜绝 128 锚点循环触发 O(N³) 解析与百万次 `realpath`；
  - 敏感路径模式展开缓存键须用 `env.get(k)` 区分 `None` 与 `""`，且 `_expand_norm` 须捕获 Windows 缺失家目录时的 `expanduser()` `RuntimeError` 保留 `~/` 尾段兜底拦截。

## 3. 跨平台工作树与 CI 兼容红线
- **统一生效摘要（`core/worktree.py`）**：按 `ls-files` + `wt_differs`（`xy == "??"` 或 `xy[1] != " "`）+ 声明输入建模，确保纯 `git add`/`commit`/`--amend` 不改摘要；真实内容、删除、切提交及非 Windows 可执行位变更必须失效。
- **行尾规范化与防撕裂读**：仅脏/声明普通文件含 CR 或存在 `.gitattributes`/`.git/info/attributes` 时批量只读 `git hash-object` 对齐 `core.autocrlf`（纯 LF 无 attributes 零额外子进程）；前后必须复核 `lstat` 签名，并发改盘一律返回 `unstable`（`concurrent_change`）。
- **Windows 与 Python 3.8 兼容（`.github/workflows/ci.yml`）**：测 `.git` 消失须 `rename` 移出目录（禁 `shutil.rmtree` 撞只读 Git 对象）；盘符/反斜杠/`file://` 按绝对路径匹配；禁带括号多 `with` 及 `str.removeprefix`/`removesuffix`；`.git/info/{exclude,attributes}` 归非源码，`.git/{config,config.worktree,hooks}` 与裸 `.git` 指针受自保护。

## 4. 变更后必跑复验
1. 定向回归：`python3 -m unittest tests/test_stop_pullback_and_dedup.py tests/test_parallel_runner.py -v`
2. 快速多核全量：`python3 scripts/run_tests_parallel.py --workers 4`（CI 矩阵使用 `--workers 4` 且自动设 `AGY_PILOT_LAYER2_WORKERS=1`）
3. 交付全量门禁：`python3 -m unittest discover -s tests -p "test_*.py" -v`
