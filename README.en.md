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

1. Extract the release ZIP or clone `https://github.com/liudb5/antigravity-pilot.git`. Open a terminal in the extracted folder or repository root. Back up any local edits to `~/.gemini/config/plugins/agy-pilot` before replacing the installed copy.
2. On macOS or Linux run `bash scripts/install.sh`. On Windows run `.\scripts\install.ps1` in PowerShell. Run `python3 scripts/pilot_cli.py --privacy-audit` to check the local plugin files. On Windows use `python` if needed.
3. Reload Antigravity and select **AGY Pilot** in the side pane's **+** menu. Choose **护栏** to set required checks, one per line. The delivery reminder is off by default.
4. To scope these settings to one project, create `.agents/agy-pilot.json` at its root. Use the actual checks for that project.

```json
{
  "deliveryTestGate": true,
  "requiredChecks": ["npm run typecheck", "npm test", "npm run lint"]
}
```

Ask the agent to perform the checks. Pilot records the results reported by the host. Configuration alone never executes a command.

## Review a delivery

A type check passed, then the agent edited a test. The old type check becomes **stale**. On the new revision, `npm test` fails and `npm run lint` succeeds. The failure remains open until the full test command passes. Running a single test file covers a different scope. A missing required check is **untested**. A result that cannot be matched to the supplied log is **unknown**.

Open **验收** to inspect those results and export Markdown. Review changes to assertions, expectations, removed test cases and newly skipped tests against the final diff. The reminders are heuristic. A changed expectation may be a valid part of a feature.

- **Plan approval**. Request a plan before edits. Explicit approval releases the plan lock. A request to work alone disables delegation for that turn.
- **Recovery**. Repeated errors or edits prompt a change of approach. By default, three consecutive failures trigger confirmation before another write. Cancellation, rate limits and lack of new actions suppress repeated retries.
- **Continuity**. Export a seven-part handoff from **会话**. Add the goal and key decisions yourself. The plugin keeps local summaries and leaves those fields open.
- **Privacy**. The runtime uses the Python standard library, local stdio MCP and an embedded HTML panel. It starts no HTTP server and sends no telemetry. The host, model provider and your project commands have separate network policies.

## CLI and limits

Run these from the plugin directory. For a specific session, add its ID after `--verification` or `--export-handoff`.

```bash
python3 scripts/pilot_cli.py --status
python3 scripts/pilot_cli.py --verification --json
python3 scripts/pilot_cli.py --export-handoff
python3 scripts/pilot_cli.py --weekly-audit --days 7
```

The JSON report uses `passed: true`, `false` or `null`. The CLI exit code indicates whether the report was produced. The revision belongs to the observed session. Edits made by shell scripts, other sessions and external tools may be invisible. Keep host approvals and run your project CI on the final revision. Review session IDs and file paths before sharing reports. The static privacy check only inspects Pilot's code.

To remove a script installation, run `bash scripts/install.sh --uninstall` or `.\scripts\install.ps1 -Uninstall` from the original source or extracted folder. Data under `PLUGIN_DATA` or `~/.gemini/antigravity/plugin_data/agy-pilot` remains available. For a single session, the panel's **清理** action removes Pilot's state and associated Pilot audit rows. Host transcripts remain under the host's control.
