# 发送前选型助手

要直接使用 Antigravity 输入框，请看下方的[原生试验](#native)。该试验只在本机 agy-pilot 项目的新对话尝试切换模型和推理强度。模式需手选，Codex 原生输入框尚未接入。0.6 离线分类器在全新中英文盲测中命中 96/100，Antigravity 有 13 条自动候选。这个分数只对应任务分类。请在发送前核对原生选择器。

独立窗口与命令行仍可用于两端的手动建议。它们不读取原窗口、不自动切档、不修改配置、不发送任务或调用模型。AGY Pilot 侧栏的「判断下一步」复用离线推荐函数与目录，独立窗口和原生试验无需启动。发送由侧栏按用户选择单独处理。

## macOS 窗口

打开已构建的 PilotAdvisor.app，选择目标工具，输入或主动粘贴一条任务，点击“获取建议”或按 ⌘↩。更改目标或输入会清除上次结果。关闭窗口会清空文本并取消未完成的请求。

从仓库根目录自行构建时，使用装有 Swift 编译器、macOS 15 或更新 SDK 和可用 `/usr/bin/python3` 的 Mac。构建产物面向本机架构和 macOS 13 及以上版本。目标目录需存在，应用名需未被占用。

```sh
advisor/macos/build.sh "$HOME/Desktop/PilotAdvisor.app"
```

## 命令行

在仓库根目录选择一条命令，输入任务，换行后按 Ctrl+D。需要 Python 3.8 或更新版本，运行引擎仅使用标准库。第二条输出 JSON，含可供离线核验的 `family` 字段。

```sh
python3 -I -B advisor/advisor.py --host codex
python3 -I -B advisor/advisor.py --host antigravity --json
```

任务只通过标准输入传给引擎。请勿把真实任务作为命令行参数或写进 shell 历史。输入须为非空 UTF-8 纯文本，上限 32 KiB。窗口读取引擎结果的上限为 64 KiB，超时为 3 秒。程序没有任务历史、剪贴板监听、遥测、网络请求或宿主写入通道。用户手动复制、粘贴和终端滚屏受系统及终端自身设置影响。

## 如何使用结果

| 任务示例 | 工作方式 | Codex | Antigravity |
|---|---|---|---|
| 只提取日志字段 | 普通会话 | Luna · High | Helium · 低 |
| 增加页面搜索功能 | 普通会话 | Sol · Medium | Helium · 中 |
| 验收截图布局 | 普通会话，先确认能看到图片 | Terra · Medium | Helium · 中 |
| 跨模块联动开发 | 先对齐接口 | Sol · Medium | Orchestrator，分别核对规划与执行角色 |
| 跨仓迁移只给方案 | /plan，等审核 | Astra · High | Neon · 高 |
| 只读排查偶发重复发奖 | 只读诊断 | Astra · High | Neon · 高 |
| 继续、权限不足 | 保留会话或先解决阻塞 | 保持当前 | 保持当前 |

“只读诊断”“先澄清”等是工作建议。即使客户端支持 `/plan`，仍需自行选择并保留原文中的授权限制。工具无法读取当前会话、账号、附件、真实可用档位或实际调用回执。若显示“保持当前”，请保留原有约束，必要时在目标端确认。

[候选目录](catalog.json) 是带日期的本地快照。引擎只显示快照与内置支持表的交集，缺少首选时可能提供备选。明确识别的锁定条件存在冲突时会退回手选。描述复杂、否定、多层引用或缺上下文时，关键词规则可能误判。推荐组合是待验证的起点，未对真实模型的速度、成本或质量作保证。

## 验证

运行 `python3 -B -m unittest discover -s tests -p 'test_advisor.py' -v`。日常测试覆盖 40 条调试样例、120 条历史回归样例和独立边界断言。单独运行 Python 只有规则判断。原生程序使用 macOS NaturalLanguage 的离线上下文向量和随包权重，再由规则判断是否允许自动操作。用于 0.6 的 100 条[新留出样例](holdout-v6.json)不进入训练。评分及个人对照试用方式见[试用预登记](trial.md)。

<a id="native"></a>

## Antigravity 原生输入框试验（0.6.1）

原生试验使用独立的 macOS 菜单栏程序 AGY Pilot Native。它没有任务窗口，不依赖上面的手动窗口。只支持当前验证目标 Antigravity 2.43.1 的 macOS 中文界面。未安装登录项，重启后默认暂停，不处理 Codex。macOS 的辅助功能授权本身覆盖面很广，请只将权限授予经核对的本机产物，试验结束后可在系统设置中撤回。

```sh
advisor/macos/build.sh --native "$HOME/Desktop/AGY Pilot Native.app"
```

在菜单栏中请求辅助功能授权。用户授权后，保留“仅限 agy-pilot 新对话”，开启试验。在该项目打开空白新对话，稍等片刻再输入一条独立任务，停顿至少 1.8 秒。适配器使用本地引擎和可访问的菜单控件。观察原生模型选择器，发送操作始终由用户决定。程序不会拦截回车，无法保证抢在快速发送之前完成判断。

- 检查前台应用路径、签名、版本、窗口、本机 agy-pilot 项目名称及项目 ID、消息框。其他同名项目不会启用。只在先看到空草稿后工作。若输入过程中正文与发送按钮未同步，最多等 1.2 秒再从完整读数重新计算稳定时间。不能匹配、进入历史会话、识别到手调、输入未稳定、已有附件或选区等情况均应保留原选择。复杂输入法和附件状态依赖宿主暴露的字段，不能保证识别全部情况。
- 仅对有明确文本信号的普通任务考虑 Helium 或 Neon。识别到继续上轮、阻塞、显式锁定、组合冲突、目录超过 30 天、需要切换计划模式或多角色时，不产生自动切换候选。规则可能误判。程序不会代输 `/plan`，不会设置权限预设或发送任务。
- 需要规划时菜单栏显示 `AGY /plan`，菜单第一行显示建议组合和“未切换”。按需在原生输入框用 `/plan` 明确发起规划。切走或修改草稿会清除提示。菜单栏没有出现提示也不代表任务已准备好发送。
- 自动操作需要语义分类与规则同意，并且得分和前两名的差距足够大。使用 macOS 14 及以上已安装的指定中英文模型，缺少资源、版本不符、超过 1024 字符、向量被截断、信号弱或有冲突时不改档。助手没有下载模型的逻辑。首次加载模型有额外延迟，输入稳定时间不包含分类和界面操作时间。
- 需要调整力度时，程序把焦点放在原生模型菜单项，核对前台进程与焦点后，只向该进程投递一次方向右键，展开并读取力度子菜单，再按选项名称操作。没有键盘监听、全局事件或回车。若中途切走、编辑或菜单状态改变，程序会停下。此时可能需要你自行关闭已展开的菜单。
- 候选需与菜单标签、可用动作匹配。力度不同且未暴露可展开子菜单时放弃操作。若原生选择器回读失败请自行核对，不能据此推断已设置或已恢复。一次草稿最多尝试一次。菜单恢复只对同一项目、窗口、未变化的原文和刚才回读的设置有效。暂停或退出后清除临时状态。
- 文本仅在内存和子进程标准输入传递。稳定判断暂存当前输入，恢复操作暂存本次草稿，失焦或切换后会丢弃。程序不记任务日志、不联网、不监听按键。自签名采用本机临时签名，重建后 macOS 可能要求重新授权。

运行原生状态与引擎联合测试时无需辅助功能授权，在仓库根目录使用新建临时目录存放产物。

```sh
workdir="$(mktemp -d)"
xcrun swiftc -D NATIVE_AGENT -D GATE_TEST -parse-as-library -module-cache-path "$workdir/modules" advisor/macos/AdvisorWindow.swift advisor/macos/Intent.swift advisor/macos/NativePilot.swift tests/NativeGate.swift -o "$workdir/gate-check"
"$workdir/gate-check" "$PWD/advisor/advisor.py"
```

该测试覆盖状态机和引擎进程，真实控件兼容性需另测。应用直接启动时默认暂停。使用 `--trial` 启动会在已授权时启用 180 秒受控试验，只输出固定状态、已核实的模型与档位。超时自动退出。请将本版限制在受监督试验中。

## 分类权重复现

原生分类器使用离线语句的上下文向量均值，分中英文归一化、去中心并训练十类岭回归。训练语句均为合成数据。只有分类权重、规则和目录随包分发，不读历史对话作为训练数据。使用已安装的相同模型资源可在临时目录重建。若离线服务不可用，这组检查会中止。

```sh
workdir="$(mktemp -d)"
xcrun swiftc -O -D TRAIN_INTENT -parse-as-library advisor/macos/Intent.swift -o "$workdir/vectors"
python3 -I -B advisor/training/fit.py "$workdir/vectors" "$workdir/intent.json"
cmp advisor/intent.json "$workdir/intent.json"
```

## Codex 原生界面状态

[CodexProbe.swift](macos/CodexProbe.swift) 是独立只读诊断程序，不包含在 Antigravity 的应用中。默认不运行检查。启动检查时只允许前台、指定路径、版本和签名的 Codex，测试标记长度、光标和原文均须匹配。仅返回固定状态、有限的控件角色和预定义标签匹配，不输出草稿。标签命中本身不能证明项目或控制权。它不能修改模型、推理强度或模式，不请求系统权限，也没有发送功能。

在已授权的本机执行以下命令可做一次限时检查。平时不需要启动。切换到 Codex 的 `agy-pilot` 空白新对话，只输入 `PILOT-AX-5719`，不发送、不选中文本，光标停在末尾。使用 `--check-test-marker` 可改成只查一次。

```sh
trial_dir="$(mktemp -d)"
xcrun swiftc -parse-as-library advisor/macos/CodexProbe.swift -o "$trial_dir/codex-read"
sleep 5 && "$trial_dir/codex-read" --check-empty-home
"$trial_dir/codex-read" --wait-test-marker
```

`--check-empty-home` 可单独执行一次，无需先输入标记。上例留出 5 秒切回 Codex。只读检查针对本机 Codex 26.1218.51550 中文版，核对新聊天页专用的输入框结构、项目切换控件、窗口位置和遮挡。已有对话的空回复框会返回 `not-new-chat`。`new-chat project-unverified visible` 说明识别到新聊天页，没在项目控件上读到精确匹配的项目标签。`obscured` 代表有前置窗口的边界与控件相交，仅凭它无法断定锁屏。程序坞可能有整屏大小的透明窗口，探针仅在核实系统 Dock、层级与显示器后排除其可用桌面内侧的区域。只有项目标签精确匹配且窗口可见、控件空闲才核对空白值。标签相同仍有同名项目风险，探针不会因此执行写操作。版本或页面结构变化时，须重新验证。

`--wait-test-marker` 每 2.5 秒核对一次，匹配成功或约 180 秒后退出。只检查获得焦点的 AXTextArea，要求输入框所属窗口与当前窗口一致。字符数、选区或光标不符时不取值。只接受完整标记或附带一个末尾换行的标记。`at-start-short` 表示光标在开头且系统报告零或一个字符，不能由此断定输入框为空。`marker-match` 只证明读到了预定标记。没有匹配时不会枚举邻近选择器。

离线检查不需要辅助功能权限，可在同一终端运行。

```sh
xcrun swiftc -parse-as-library -D CODEX_GATE_TEST advisor/macos/CodexProbe.swift tests/CodexMarker.swift -o "$trial_dir/codex-gate"
"$trial_dir/codex-gate"
```
