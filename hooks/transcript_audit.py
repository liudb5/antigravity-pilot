"""AGY Pilot 本地会话日志离线周度体检模块（纯 Python 标准库、100% 离线零外联、只读脱敏）。"""

from __future__ import annotations

import json
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.redaction import command_label, redact
from hooks.config import resolve_data_dir
from hooks.state import read_audit, MAX_AUDIT_LINES

# 默认扫描的 Antigravity 多端脑目录（按需自动跳过不存在或无权限的目录）
DEFAULT_BRAIN_SOURCES: tuple[tuple[str, Path], ...] = (
    ("App", Path.home() / ".gemini" / "antigravity" / "brain"),
    ("CLI", Path.home() / ".gemini" / "antigravity-cli" / "brain"),
    ("IDE", Path.home() / ".gemini" / "antigravity-ide" / "brain"),
)

# 常见密钥/凭据脱敏模式，防止体检摘要泄露任何敏感片段
_SECRET_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z_\-]{20,}"
    r"|ghp_[A-Za-z0-9]{20,}|(?:api[_-]?key|token|secret|password)\s*[:=]\s*\S+)"
)
_USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
_CMD_EXIT_FAIL_RE = re.compile(r"Command exited with code ([1-9]\d*)")
_TRUNCATED_BYTES_RE = re.compile(
    r"<truncated\s+(\d+)\s+bytes>|<truncated\s+(\d+)\s+of\s+(\d+)\s+bytes"
)
_CORRECTION_RE = re.compile(
    r"(不对|错了|不是这个|别改|回滚|撤销|搞错了|重新来|停一下|怎么又|别用|不要|wrong|revert|undo|stop)",
    re.IGNORECASE,
)


def _redact_snippet(text: str, max_len: int = 72) -> str:
    """提取脱敏后的用户诉求摘要，去除系统包装标签与潜在密钥。"""
    if not text:
        return "(无文本)"
    match = _USER_REQ_RE.search(text)
    core = match.group(1) if match else text
    core = re.sub(r"<[A-Z_]+>.*?</[A-Z_]+>", " ", core, flags=re.DOTALL)
    core = redact(_SECRET_RE.sub("[REDACTED]", core))
    core = " ".join(core.split())
    if len(core) > max_len:
        return core[: max_len - 1] + "…"
    return core or "(无文本)"


def _extract_cmd_prefix(raw_args: Any) -> str:
    """Never include arbitrary positional arguments in the weekly report."""
    if not isinstance(raw_args, dict):
        return ""
    cmd = raw_args.get("CommandLine") or raw_args.get("commandLine") or raw_args.get("command")
    return command_label(str(cmd or ""))


def _parse_iso_ts(ts_str: str | None) -> float | None:
    if not ts_str:
        return None
    try:
        return datetime.fromisoformat(str(ts_str).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def analyze_transcript(
    surface: str,
    conv_id: str,
    path: Path,
    cutoff_ts: float,
) -> dict[str, Any] | None:
    """解析单条会话的 transcript.jsonl，返回窗口期内的核心统计指标。"""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None

    planner_calls = 0
    total_input = 0
    total_cache_read = 0
    total_output = 0
    first_baseline_tokens: int | None = None

    models_counter: Counter[str] = Counter()
    model_tokens: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "input": 0, "cache": 0, "output": 0}
    )
    tool_counter: Counter[str] = Counter()
    failed_cmds: Counter[str] = Counter()

    prev_model: str | None = None
    model_switches = 0
    cmd_failures = 0
    truncated_steps = 0
    user_turns = 0
    correction_signals = 0
    first_prompt = ""
    is_subagent_session = True
    last_cmd_prefix = ""
    last_ts = mtime

    try:
        with path.open("r", encoding="utf-8", errors="replace") as fp:
            for line in fp:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(rec, dict):
                    continue

                rec_type = str(rec.get("type") or "")
                if rec_type == "USER_INPUT":
                    is_subagent_session = False

                rec_ts = _parse_iso_ts(rec.get("created_at"))
                if rec_ts is not None and rec_ts < cutoff_ts:
                    if not first_prompt and rec_type == "USER_INPUT":
                        first_prompt = _redact_snippet(str(rec.get("content") or ""))
                    continue

                if rec_ts is not None and rec_ts > last_ts:
                    last_ts = rec_ts

                content = str(rec.get("content") or "")

                if rec_type == "USER_INPUT":
                    user_turns += 1
                    snippet = _redact_snippet(content)
                    if not first_prompt:
                        first_prompt = snippet
                    elif _CORRECTION_RE.search(snippet):
                        correction_signals += 1

                elif rec_type == "PLANNER_RESPONSE":
                    planner_calls += 1
                    model = str(rec.get("model") or "unknown")
                    inp = int(rec.get("input_tokens") or 0)
                    cache = int(rec.get("cache_read_tokens") or 0)
                    out = int(rec.get("output_tokens") or 0)

                    total_input += inp
                    total_cache_read += cache
                    total_output += out

                    step_idx = rec.get("step_index")
                    if (
                        first_baseline_tokens is None
                        and (inp + cache) > 0
                        and isinstance(step_idx, int)
                        and step_idx <= 3
                        and not is_subagent_session
                    ):
                        first_baseline_tokens = inp + cache

                    models_counter[model] += 1
                    mt = model_tokens[model]
                    mt["calls"] += 1
                    mt["input"] += inp
                    mt["cache"] += cache
                    mt["output"] += out

                    if prev_model is not None and model != prev_model:
                        model_switches += 1
                    prev_model = model

                    tool_calls = rec.get("tool_calls")
                    if isinstance(tool_calls, list):
                        for tc in tool_calls:
                            if not isinstance(tc, dict):
                                continue
                            tname = str(tc.get("name") or "unknown")
                            tool_counter[tname] += 1
                            if tname == "run_command":
                                prefix = _extract_cmd_prefix(tc.get("args"))
                                if prefix:
                                    last_cmd_prefix = prefix
                else:
                    if _CMD_EXIT_FAIL_RE.search(content):
                        cmd_failures += 1
                        failed_cmds[last_cmd_prefix or "(unknown_cmd)"] += 1
                    if rec.get("truncated_fields") or _TRUNCATED_BYTES_RE.search(content):
                        truncated_steps += 1
    except OSError:
        return None

    if planner_calls == 0:
        return None

    denom = total_input + total_cache_read
    cache_rate = (total_cache_read / denom * 100.0) if denom > 0 else 0.0
    primary_model = models_counter.most_common(1)[0][0] if models_counter else "unknown"
    hotspot_score = (
        (total_input + total_output) / 10000.0
        + cmd_failures * 3.0
        + model_switches * 5.0
        + truncated_steps * 1.5
        + correction_signals * 4.0
    )

    if is_subagent_session and not first_prompt:
        top_tool = tool_counter.most_common(1)[0][0] if tool_counter else "subagent"
        first_prompt = f"[子Agent会话 · 主工具 `{top_tool}`]"

    return {
        "surface": surface,
        "conversationId": conv_id,
        "isSubagent": is_subagent_session,
        "firstPrompt": first_prompt or "(无首条摘要)",
        "primaryModel": primary_model,
        "models": dict(models_counter),
        "modelTokens": {k: dict(v) for k, v in model_tokens.items()},
        "plannerCalls": planner_calls,
        "userTurns": user_turns,
        "inputTokens": total_input,
        "cacheReadTokens": total_cache_read,
        "outputTokens": total_output,
        "baselineTokens": first_baseline_tokens,
        "cacheHitRate": round(cache_rate, 1),
        "modelSwitches": model_switches,
        "cmdFailures": cmd_failures,
        "failedCmds": dict(failed_cmds),
        "truncatedSteps": truncated_steps,
        "correctionSignals": correction_signals,
        "toolCounts": dict(tool_counter),
        "lastActive": datetime.fromtimestamp(last_ts, tz=timezone.utc)
        .astimezone()
        .strftime("%Y-%m-%d %H:%M"),
        "hotspotScore": round(hotspot_score, 1),
    }


def _analyze_pilot_audit(cutoff_ts: float, data_dir: Path) -> dict[str, Any]:
    """统计近 N 天 AGY Pilot 脱敏审计日志中的护栏拦截、重试与熔断次数。"""
    audit_path = data_dir / "audit.jsonl"
    result: dict[str, Any] = {
        "available": audit_path.is_file(),
        "totalEvents": 0,
        "byEventAction": {},
        "topReasons": [],
    }
    if not audit_path.is_file():
        return result

    ev_counter: Counter[str] = Counter()
    reason_counter: Counter[str] = Counter()
    for rec in read_audit(data_dir, MAX_AUDIT_LINES):
        ts = _parse_iso_ts(rec.get("ts") or rec.get("timestamp"))
        if ts is not None and ts < cutoff_ts:
            continue
        ev = str(rec.get("event") or "unknown")
        action = str(rec.get("action") or rec.get("decision") or "unknown")
        tool = str(rec.get("tool") or "").strip()
        reason = str(rec.get("reason") or "").strip()
        key = f"{ev}:{action}" + (f" ({tool})" if tool else "")
        ev_counter[key] += 1
        if reason:
            reason_counter[reason[:90]] += 1
        result["totalEvents"] += 1

    result["byEventAction"] = dict(ev_counter.most_common(12))
    result["topReasons"] = reason_counter.most_common(6)
    return result


def collect_transcript_audit(
    days: int = 7,
    top_n: int = 5,
    brain_sources: list[tuple[str, Path]] | tuple[tuple[str, Path], ...] | None = None,
    data_dir: str | Path | None = None,
    exclude_conv_id: str | None = None,
) -> dict[str, Any]:
    """汇总近 N 天多端本地会话日志与 AGY Pilot 审计日志统计（只读零外联）。"""
    safe_days = max(1, min(90, int(days)))
    safe_top = max(1, min(20, int(top_n)))
    now = time.time()
    cutoff_ts = now - safe_days * 86400
    resolved_data = resolve_data_dir(data_dir)
    sources = DEFAULT_BRAIN_SOURCES if brain_sources is None else brain_sources
    skip_cid = (
        exclude_conv_id.strip()
        if isinstance(exclude_conv_id, str)
        else os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "").strip()
    )

    sessions: list[dict[str, Any]] = []
    scan_errors: list[str] = []

    for surface, root in sources:
        root_path = Path(root)
        if not root_path.exists():
            continue
        try:
            entries = list(root_path.iterdir())
        except OSError as exc:
            scan_errors.append(f"{surface} ({root_path}): {exc}")
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            cid = entry.name
            if skip_cid and cid == skip_cid:
                continue
            tp = entry / ".system_generated" / "logs" / "transcript.jsonl"
            try:
                if not tp.is_file() or tp.stat().st_mtime < cutoff_ts:
                    continue
            except OSError:
                continue
            item = analyze_transcript(surface, cid, tp, cutoff_ts)
            if item:
                sessions.append(item)

    agg_models: dict[str, dict[str, int]] = defaultdict(
        lambda: {"calls": 0, "input": 0, "cache": 0, "output": 0}
    )
    agg_tools: Counter[str] = Counter()
    agg_failed_cmds: Counter[str] = Counter()
    baselines: list[int] = []

    total_calls = 0
    total_input = 0
    total_cache = 0
    total_output = 0
    total_switches = 0
    total_cmd_failures = 0
    total_truncated = 0
    total_corrections = 0

    for sess in sessions:
        total_calls += sess["plannerCalls"]
        total_input += sess["inputTokens"]
        total_cache += sess["cacheReadTokens"]
        total_output += sess["outputTokens"]
        total_switches += sess["modelSwitches"]
        total_cmd_failures += sess["cmdFailures"]
        total_truncated += sess["truncatedSteps"]
        total_corrections += sess["correctionSignals"]
        if isinstance(sess["baselineTokens"], int):
            baselines.append(sess["baselineTokens"])
        for model_name, stats in sess["modelTokens"].items():
            am = agg_models[model_name]
            am["calls"] += stats["calls"]
            am["input"] += stats["input"]
            am["cache"] += stats["cache"]
            am["output"] += stats["output"]
        agg_tools.update(sess["toolCounts"])
        agg_failed_cmds.update(sess["failedCmds"])

    denom = total_input + total_cache
    overall_cache_rate = round((total_cache / denom * 100.0), 1) if denom > 0 else 0.0
    avg_baseline = int(sum(baselines) / len(baselines)) if baselines else 0
    xhigh_calls = sum(v["calls"] for k, v in agg_models.items() if "xhigh" in k.lower())
    xhigh_ratio = round((xhigh_calls / total_calls * 100.0), 1) if total_calls > 0 else 0.0

    main_sessions = [s for s in sessions if not s.get("isSubagent")]
    subagent_sessions = [s for s in sessions if s.get("isSubagent")]
    top_hotspots = sorted(main_sessions, key=lambda x: x["hotspotScore"], reverse=True)[:safe_top]
    top_subagents = sorted(
        subagent_sessions, key=lambda x: x["inputTokens"] + x["outputTokens"], reverse=True
    )[:3]

    window_start = (datetime.now().astimezone() - timedelta(days=safe_days)).strftime("%Y-%m-%d")
    window_end = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")

    return {
        "window": {"days": safe_days, "start": window_start, "end": window_end},
        "scanErrors": scan_errors,
        "summary": {
            "activeSessions": len(sessions),
            "mainSessions": len(main_sessions),
            "subagentSessions": len(subagent_sessions),
            "totalPlannerCalls": total_calls,
            "totalInputTokens": total_input,
            "totalCacheReadTokens": total_cache,
            "totalOutputTokens": total_output,
            "overallCacheHitRatePct": overall_cache_rate,
            "avgFirstTurnBaselineTokens": avg_baseline,
            "xhighCallSharePct": xhigh_ratio,
            "midSessionModelSwitches": total_switches,
            "failedCommandEvents": total_cmd_failures,
            "truncatedToolOutputs": total_truncated,
            "userCorrectionSignals": total_corrections,
        },
        "models": {
            k: {
                **v,
                "cacheHitRatePct": round(v["cache"] / (v["input"] + v["cache"]) * 100.0, 1)
                if (v["input"] + v["cache"]) > 0
                else 0.0,
            }
            for k, v in sorted(agg_models.items(), key=lambda kv: kv[1]["calls"], reverse=True)
        },
        "topTools": agg_tools.most_common(10),
        "topFailedCommands": agg_failed_cmds.most_common(8),
        "topHotspotSessions": top_hotspots,
        "topSubagentSessions": top_subagents,
        "pilotAudit": _analyze_pilot_audit(cutoff_ts, resolved_data),
    }


def _fmt_num(num: int) -> str:
    if num >= 1_000_000:
        return f"{num / 1_000_000:.2f}M"
    if num >= 1_000:
        return f"{num / 1_000:.1f}K"
    return str(num)


def render_audit_markdown(report: dict[str, Any]) -> str:
    """将结构化体检结果渲染为紧凑的 Markdown 周报文本。"""
    w = report["window"]
    s = report["summary"]
    lines: list[str] = [
        f"# AGY Pilot 本地会话离线体检（{w['start']} ~ {w['end']}，近 {w['days']} 天）",
        "",
    ]
    if report["scanErrors"]:
        lines.append("> ⚠️ 部分本地日志目录访问受限：")
        for err in report["scanErrors"]:
            lines.append(f"> - {err}")
        lines.append("")

    lines.extend(
        [
            "## 1. 核心健康度指标",
            "| 指标 | 数值 |",
            "| :--- | :--- |",
            f"| 活跃会话数（主会话 / 子Agent） | {s['activeSessions']}（{s['mainSessions']} / {s['subagentSessions']}） |",
            f"| 模型调用总次数 | {s['totalPlannerCalls']} |",
            f"| 新增输入 Token（未命中缓存） | {_fmt_num(s['totalInputTokens'])} ({s['totalInputTokens']:,}) |",
            f"| 缓存命中读取 Token | {_fmt_num(s['totalCacheReadTokens'])} ({s['totalCacheReadTokens']:,}) |",
            f"| 输出 Token | {_fmt_num(s['totalOutputTokens'])} ({s['totalOutputTokens']:,}) |",
            f"| 全局 Prompt Cache 命中率 | **{s['overallCacheHitRatePct']}%** |",
            f"| 新会话首轮平均固定基线 Token | {_fmt_num(s['avgFirstTurnBaselineTokens'])} ({s['avgFirstTurnBaselineTokens']:,}) |",
            f"| `xhigh` 档位调用占比 | **{s['xhighCallSharePct']}%** |",
            f"| 会话中途切换模型/档位次数 | {s['midSessionModelSwitches']} |",
            f"| 终端命令报错次数 | {s['failedCommandEvents']} |",
            f"| 大输出被截断次数 | {s['truncatedToolOutputs']} |",
            f"| 疑似人工纠偏/打断信号 | {s['userCorrectionSignals']} |",
            "",
            "## 2. 模型与思考档位分布",
            "| 模型 / 档位 | 调用次数 | 新增输入 | 缓存命中 | 缓存率 | 输出 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for model_name, st in report["models"].items():
        lines.append(
            f"| `{model_name}` | {st['calls']} | {_fmt_num(st['input'])} | {_fmt_num(st['cache'])} | {st['cacheHitRatePct']}% | {_fmt_num(st['output'])} |"
        )
    if not report["models"]:
        lines.append("| (无数据) | 0 | 0 | 0 | 0% | 0 |")

    lines.extend(["", "## 3. 高频工具与失败命令特征"])
    if report["topTools"]:
        lines.append("- **Top 10 工具调用**：" + "、".join(f"`{k}` ({v})" for k, v in report["topTools"]))
    if report["topFailedCommands"]:
        lines.append(
            "- **高频报错命令前缀**：" + "、".join(f"`{k}` ({v}次)" for k, v in report["topFailedCommands"])
        )
    else:
        lines.append("- **高频报错命令前缀**：无")

    audit = report["pilotAudit"]
    lines.extend(["", "## 4. AGY Pilot 护栏审计汇总"])
    if audit["available"]:
        lines.append(f"- 近 {w['days']} 天共记录 `{audit['totalEvents']}` 条护栏事件")
        if audit["byEventAction"]:
            lines.append(
                "- **事件分布**：" + "、".join(f"`{k}` ({v})" for k, v in audit["byEventAction"].items())
            )
        if audit["topReasons"]:
            lines.append("- **高频原因**：")
            for reason, cnt in audit["topReasons"]:
                lines.append(f"  - ({cnt}次) {reason}")
    else:
        lines.append("- 暂无本地护栏审计记录。")

    lines.extend(
        [
            "",
            "## 5. Top 热点主会话（优先用于复盘与 `/learn` 提炼）",
            "| 会话 | 端 | 主模型 | 调用 | 新增输入/输出 | 缓存率 | 失败/切模/截断/纠偏 | 首条诉求摘要 |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |",
        ]
    )
    for item in report["topHotspotSessions"]:
        cid = item["conversationId"]
        short = cid[:8]
        io_str = f"{_fmt_num(item['inputTokens'])} / {_fmt_num(item['outputTokens'])}"
        flags = f"{item['cmdFailures']}/{item['modelSwitches']}/{item['truncatedSteps']}/{item['correctionSignals']}"
        lines.append(
            f"| [{short}](conversation://{cid}) | {item['surface']} | `{item['primaryModel']}` | {item['plannerCalls']} | {io_str} | {item['cacheHitRate']}% | {flags} | {item['firstPrompt']} |"
        )
    if not report["topHotspotSessions"]:
        lines.append("| (无数据) | - | - | 0 | 0 | 0% | 0/0/0/0 | - |")

    if report.get("topSubagentSessions"):
        lines.extend(
            [
                "",
                "## 6. Top 后台 / 子 Agent 会话消耗",
                "| 子会话 | 主模型 | 调用 | 新增输入/输出 | 缓存率 | 截断次数 | 特征 |",
                "| :--- | :--- | ---: | ---: | ---: | ---: | :--- |",
            ]
        )
        for item in report["topSubagentSessions"]:
            cid = item["conversationId"]
            short = cid[:8]
            io_str = f"{_fmt_num(item['inputTokens'])} / {_fmt_num(item['outputTokens'])}"
            lines.append(
                f"| [{short}](conversation://{cid}) | `{item['primaryModel']}` | {item['plannerCalls']} | {io_str} | {item['cacheHitRate']}% | {item['truncatedSteps']} | {item['firstPrompt']} |"
            )

    return "\n".join(lines) + "\n"
