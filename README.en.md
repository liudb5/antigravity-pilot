# AGY Pilot

[简体中文](README.md) · [Configuration](docs/configuration.md) · [Validation](docs/validation.md) · [Changelog](CHANGELOG.md)

AGY Pilot is a local Google Antigravity plugin for reviewing what an agent actually verified. It tracks each check across edits, flags changes to tests, and helps you resume a task after a failed attempt or a long session. The panel and generated reports currently use Chinese.

<p>
  <img src="docs/screenshots/overview.png" width="315" alt="Current session, delivery status and active controls">
  <img src="docs/screenshots/verification-dark.png" width="315" alt="Dark verification view listing four checks and an assertion review">
</p>

The screenshots show the bundled panel populated with synthetic checkout events.

## Quick start

Use a local Antigravity installation with plugin support and Python 3.8 or later. The panel is prebuilt. Only contributors rebuilding it need Node.js.

1. Install directly with the official Antigravity CLI (`agy plugin install https://github.com/liudb5/antigravity-pilot` or `agy plugin install .` inside the extracted/cloned folder), or extract the release ZIP / clone the repository and use the local scripts below. Back up any local edits to `~/.gemini/config/plugins/agy-pilot` before replacing the installed copy.
2. For script installation: on macOS or Linux run `bash scripts/install.sh`; on Windows run `.\scripts\install.ps1` in PowerShell (automatically adapts `python3` to `python` when needed). Run `python3 scripts/pilot_cli.py --privacy-audit` to check the local plugin files, and optionally `agy plugin validate --strict .` to validate the plugin manifest.
3. Reload Antigravity and select **AGY Pilot** in the side pane's **+** menu. Choose **护栏** to set required checks, one per line. The delivery reminder is off by default.
4. To scope these settings to one project, create `.agents/agy-pilot.json` at its root. Use the actual checks for that project.

```json
{
  "deliveryTestGate": true,
  "requiredChecks": ["npm run typecheck", "npm test", "npm run lint"]
}
```

Ask the agent to perform the checks. Pilot records the results reported by the host. Configuration alone never executes a command.

### Automatic model selection

Send the task once in your normal Antigravity chat. With a lightweight default and the personal `autoModelRouting` preference enabled, the main model handles simple work directly. For harder tasks it can request Medium, High or Extra High in one call. Each turn starts fresh. The main conversation handles tools and verification. Model availability and billing depend on the host.

The optional `desktopMainRouting` preference uses a macOS local global-plugin sidecar with an authorized Cua Driver installation and the Chinese Antigravity desktop UI. New chats choose one of four effort levels on `Gemini Helium` by default (with personal `pro_ultra` upgrading Extra to `Gemini Neon`). Existing chats retain the current model unless an upgrade is needed, and brief proofs on warm cache can stay within the same family at Extra effort. With `desktopSubmitRouting`, submit immediately. The personal `desktopPreselectRouting` option can preselect a model during a pause in typing. Preselected requests run directly. For a mismatch the hook switches models in the background and stops the original request only after observing a visible continuation queued in the verified chat. If the window is already minimized or the chat has changed, the original request continues at the submitted level. Per-turn instructions reinforce output limits without a second inference. See [configuration](docs/configuration.md#自动选型) for limitations.

### Deciding when to start a new conversation

In the current conversation's side panel open **总览 → 判断下一步**. Enter the next task and preview the recommendation, local command & model suggestion, and first message locally. The default assisted mode waits for a click before requesting a new background conversation in the same project. Reminder mode only offers a preview and copy. Automatic mode lets you authorize one independent task to start after the current turn ends normally and all work is idle. Keep the overview open. Unverified hosts offer manual copy. Pilot never resubmits an existing chat message.

In 1.4.1, repository settings can name checks. Built-in rules and user-level permissions independently determine which commands can run under a lock. Review scripts in unfamiliar projects before running them. A rejected, skipped or cancelled call cannot certify a check.

## Review a delivery

A type check passed, then the agent edited a test. The old type check becomes **stale**. On the new revision, `npm test` fails and `npm run lint` succeeds. The failure remains open until the full test command passes. Running a single test file covers a different scope. A missing required check is **untested**. A result that cannot be matched to the supplied log is **unknown**.

Open **验收** to inspect those results and export Markdown. Review changes to assertions, expectations, removed test cases and newly skipped tests against the final diff. The reminders are heuristic. A changed expectation may be a valid part of a feature.

- **Plan approval**. Say “Wait for my approval before editing”. A standalone “OK” approves a pending plan. “Review only” limits writes for the current turn. A request to work alone disables delegation for that turn.
- **Recovery**. Three consecutive failures trigger confirmation by default. Approving a plan leaves the circuit breaker active. Use “unlock the circuit breaker” to clear it, or “approve the plan and unlock the circuit breaker” to request both actions.
- **Continuity**. Export a seven-part handoff from **会话**. Add the goal and key decisions yourself. The plugin keeps local summaries and leaves those fields open.
- **Privacy**. The runtime uses the Python standard library, local stdio MCP and an embedded HTML panel. It starts no HTTP server and sends no telemetry. The host, model provider and your project commands have separate network policies.

## CLI and limits

Run these from the plugin directory. For a specific session, add its ID after `--verification` or `--export-handoff`.

By default the CLI selects the most recently modified valid session. Explicit IDs stay selected even when their records are missing or damaged. The report explains the problem. Changes to source files still require verification when the paths are hidden for privacy.

```bash
python3 scripts/pilot_cli.py --status
python3 scripts/pilot_cli.py --verification --json
python3 scripts/pilot_cli.py --export-handoff
python3 scripts/pilot_cli.py --weekly-audit --days 7
```

The JSON report uses `passed: true`, `false` or `null`. The CLI exit code indicates whether the report was produced. The revision belongs to the observed session. Edits made by shell scripts, other sessions and external tools may be invisible. Keep host approvals and run your project CI on the final revision. Review session IDs and file paths before sharing reports. The static privacy check only inspects Pilot's code.

To remove a script installation, run `bash scripts/install.sh --uninstall` or `.\scripts\install.ps1 -Uninstall` from the original source or extracted folder. Data under `PLUGIN_DATA` or `~/.gemini/antigravity/plugin_data/agy-pilot` remains available. For a single session, the panel's **清理** action removes Pilot's state and associated Pilot audit rows. Host transcripts remain under the host's control.
