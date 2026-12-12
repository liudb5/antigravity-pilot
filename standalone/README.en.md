# Pilot Release Check

[简体中文](README.md) · [Skill instructions](pilot-release-check/SKILL.md) · [Validation notes](VALIDATION.md)

**Know which checks still count after the last edit.** Pilot Release Check helps an engineering agent review release evidence, spot weakened tests and identify the smallest remaining verification step before merge.

Imagine a full suite fails. One test file passes on a retry, then lint turns green. The original failure remains open. If someone edits the code again, earlier results are marked stale. Each check stays tied to its own suite, platform and revision.

## Install for one project

Extract `pilot-release-check-v0.1.0.zip` into the project's `.agents/skills/` directory. The ZIP already contains the named folder. Alternatively, copy the `pilot-release-check/` source directory to that location. Check for a customized version before replacing any files.

The entry should be `.agents/skills/pilot-release-check/SKILL.md`. Start a new project session. See the workspace documentation for [Codex](https://developers.openai.com/codex/skills) and [Antigravity](https://antigravity.google/docs/skills/).

> Use $pilot-release-check to decide if this fix is ready to merge. Use the supplied CI history and diff only. Identify stale or missing checks, unresolved failures, and any weakened assertions.

> Check readiness against the approved requirements. You may run existing local tests. Verify that changing the shipping address survives a reload.

## What you get

- **READY** when the known requirements are covered on the final revision and no important issues remain unresolved.
- **BLOCKED** when a check on the target revision fails or a confirmed defect prevents acceptance.
- **INCOMPLETE** when evidence is missing, stale or uncertain, or a finding needs review.

Reports group the evidence under Passed, Failed and Untested. [See example reports](pilot-release-check/references/report-examples.md) and [the JSON contract](pilot-release-check/references/evidence-format.md).

## Product listing draft

**Pilot Release Check — Verify AI coding work before merge**

Reconcile local and CI results with the final change. Identify test failures hidden by partial retries, unexpected skips, weakened expectations and missing runtime coverage. Get a clear readiness decision with concrete follow-up actions.

**Best for** developers reviewing bug fixes, release managers reconciling CI jobs and teams handing off AI-assisted changes. Includes project guidance for JavaScript, TypeScript, Python, Go, Rust and general build targets.

**Requirements and privacy** — The agent can review supplied evidence without additional commands. Two optional Python 3.8+ helpers process sanitized JSON locally using the standard library. They read no project files, write no logs and make no network calls. The agent needs separate authorization for project inspection, tests and browser use. The host and any commands it runs have their own data policies.

**Scope** — This standalone skill does not require the AGY Pilot plugin or a server. It relies on supplied evidence and agent observations. It cannot monitor changes in the background, prove the origin of logs or authorize a release. Where helpers are unavailable, it marks the review as manual. Platform support is limited to the [checks actually performed](VALIDATION.md).
