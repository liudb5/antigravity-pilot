# AGY Pilot

[English](README.en.md) · [配置与数据](docs/configuration.md) · [开发与验收](docs/validation.md) · [更新记录](CHANGELOG.md)

AGY Pilot 是一个在本地运行的 Google Antigravity 插件。交付前，打开侧栏就能看出哪些检查通过了、哪些失败了、哪些需要在最后一次改动后重跑。它还能提醒你复核测试里的断言变化、处理反复失败，并把当前进度导出成交接卡。

<p>
  <img src="docs/screenshots/overview.png" width="315" alt="总览显示当前会话的版本、失败数和本地活动">
  <img src="docs/screenshots/verification.png" width="315" alt="交付验收按命令展示过期、失败、通过和未执行的项目">
</p>

上图来自随包面板，使用模拟订单项目的 Hook 事件。[查看深色模式](docs/screenshots/verification-dark.png)

## 三分钟上手

需要支持本地插件的 Antigravity 和 Python 3.8+。分发包已包含面板，安装和日常使用无需 Node.js、联网服务或 API 密钥。

**1. 安装插件。** 可直接使用官方 Antigravity CLI 原生安装，或在解压目录 / 源码根目录运行本地安装脚本。升级会替换原有的 `~/.gemini/config/plugins/agy-pilot` 目录，自定义改动请先备份。会话和配置单独保存。

官方 Antigravity CLI（跨平台，推荐）

```bash
agy plugin install https://github.com/liudb5/antigravity-pilot
# 或在本地克隆/解压后的插件目录执行：
agy plugin install .
```

macOS 或 Linux（脚本安装 / 本地软链开发）

```bash
bash scripts/install.sh
python3 scripts/pilot_cli.py --privacy-audit
```

Windows PowerShell（若本机仅有 `python` 命令，脚本会自动适配副本入口）

```powershell
.\scripts\install.ps1
python scripts\pilot_cli.py --privacy-audit
```

开发者可用 `git clone https://github.com/liudb5/antigravity-pilot.git` 获取仓库，再进入 `antigravity-pilot`。macOS 和 Linux 也可运行 `bash scripts/install.sh --link` 进行本地联调。

**2. 打开面板。** 重载 Antigravity，在右侧栏 `+` 中选择 **AGY Pilot**，或请求“打开 AGY Pilot 右侧控制面板”。在「护栏」页按行填入项目实际使用的检查命令。需要在交付前提醒补测时，开启「交付测试门禁」。新安装默认关闭此开关。

**3. 在一个项目中试用。** 也可以仅在该仓库创建 `.agents/agy-pilot.json`，例如下面的 Node.js 项目。

```json
{
  "deliveryTestGate": true,
  "requiredChecks": ["npm run typecheck", "npm test", "npm run lint", "npm run test:e2e"]
}
```

请让 Agent 按项目要求执行检查，再打开「验收」。Pilot 读取宿主报告的执行结果，不会自行运行配置中的命令。无侧栏时可以在插件目录运行 `python3 scripts/pilot_cli.py --verification`。

## 一个会误判的交付场景

以截图为例，第一版代码的类型检查已经通过。随后修改了订单金额计算的测试，来源版本从 r0 变成 r1。

| 记录 | 面板显示 | 下一步 |
| --- | --- | --- |
| r0 的 `npm run typecheck` 曾通过 | 已过期 | 在 r1 重跑 |
| r1 的 `npm test` 返回 1 | 失败 | 查看失败用例，修复后复验 |
| r1 的 `npm run lint` 返回 0 | 通过 | 保留这个结果，单测仍需处理 |
| 没有 `npm run test:e2e` 的记录 | 未执行 | 补跑或在交付时说明原因 |

如果日志里找不到对应调用的结果，面板会标注结果不明。只跑一个测试文件也无法关闭整个测试套件的失败记录。把 `assert amount == 100` 改成 `assert amount > 0` 会留下复核提示，是否合理由你结合需求和最终差异判断。

## 日常任务直接发送

在 Antigravity 对话里直接发任务。个人自动选型支持低、中、高、极高四档，默认全档统一 `Gemini Helium` 以减少跨模型破缓存（个人 `pro_ultra` 极高档升 `Gemini Neon`）。新会话按首题选档，已有会话仅按需升档，尽量复用缓存；跨模型族升极高时，简短论证追问可在高缓存命中下沿用原模型族极高档。macOS 中文桌面端启用快速发送后可直接粘贴并回车。个人选项 `desktopPreselectRouting` 可在草稿稳定时提前选档。已经选好的请求可直接运行。发送时仍需换档则在后台切换，确认同一会话已排入短续接指令后才停止原请求。若窗口已最小化或切走对话而无法确认，原任务沿用提交档位继续。插件按当轮要求提示模型遵守字数与格式。详见[自动选型的适用范围](docs/configuration.md#自动选型)。

## 下一步要换会话吗？

在当前对话的侧栏打开 **总览 → 判断下一步**。输入准备做的事，点击「本地分析并预览」。例如，继续排查同一个问题时保留会话，历史较长时可复制 `/compact`，进入独立阶段时可带摘要续接。预览会显示本地意图路由建议（命令、模型与思考力度）和实际要发送的首条消息；也可直接使用首页常驻「发前任务导航」随时分析。

默认「智能辅助」要点击「新建并发送」才会启动同一项目的后台会话。「仅提醒」只给建议。选「自动续接」后，可在当前任务仍在执行时，为一条独立任务授权等待。插件不会重发已经输入原对话的指令。宿主或会话身份无法核实时，请手动复制并新建。详见[会话建议](docs/configuration.md#会话建议)。

## 另外三个常用场景

- **先审批再动手**。发送“先制定详细计划，等我审核后再开始”。有待审批计划时，单独回复“确认”即可批准。发送“本轮只读”可以限制本轮写入，“这次不要使用子 Agent”可以限制本轮委派。L2 徽章代表规划建议，实际审批状态请看计划锁提示。
- **卡在同一个错误**。连续失败默认达到 3 次后，下次符合其他限制的写入需要宿主确认。批准计划会保留熔断。明确需要同时解锁时可回复“批准计划并解除熔断”。取消、限流和没有新动作等情况会抑制自动重试。
- **换会话继续**。从「会话」导出交接卡，补上目标、批准内容和关键决策。未指定会话时，CLI 会选择最近的有效记录。指定的会话损坏时会显示提示。隐藏路径的源码编辑仍计入验收。

## 使用边界

- 运行时使用 Python 标准库和内置单文件面板，通过本地 stdio MCP 传递数据。插件不采集遥测，不启动 HTTP 服务。Antigravity、模型服务和项目命令有各自的网络行为。远程执行环境需另行核对插件是否可用。
- `rN` 是会话中观察到的源码编辑序号。外部编辑、终端脚本写入、子任务及宿主省略的事件可能无法计入。正式发布前仍应在最终工作树运行完整 CI。
- 工作区可以声明检查，锁内运行仍由内置规则和全局授权判断。项目测试脚本本身可能有副作用，请先核对不熟悉的仓库。详见[配置与数据](docs/configuration.md)。
- L0–L4 预判和命令识别使用规则，断言审计使用语法树和启发式比对。请保留宿主沙箱与原生审批。静态隐私自检检查插件自身。报告可能包含会话 ID、普通文件路径和命令标签，分享前请复核。

## 更新、卸载与验证

在源码根目录运行 `python3 scripts/package.py` 打包，再运行 `python3 scripts/verify_package.py` 验证散列和解压后的入口。已安装 `agy` 时，可在分发包所在目录运行 `agy plugin validate --strict ./agy-pilot-v1.5.1.zip`。详细步骤见[验收指南](docs/validation.md)。

通过安装脚本安装的副本，可从原始源码或解压目录运行 `bash scripts/install.sh --uninstall` 或 `.\scripts\install.ps1 -Uninstall` 卸载。单个会话的 Pilot 数据可在卸载前从面板清理。卸载时保留全局配置和会话数据。
