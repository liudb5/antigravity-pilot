# Project and UI checks

## Pick the required scope

Use the target branch or release candidate specified by the user. For a working tree, combine committed changes in scope with the index, tracked edits and relevant new files. Review generated artifacts only when they affect delivery. A monorepo may need downstream consumers as well as the edited package.

| Project | Look for | Evidence to capture |
| --- | --- | --- |
| JavaScript or TypeScript | package manager lockfile, workspace filters, package scripts, CI matrix | Exact package, task, browser and runtime |
| Python | pyproject.toml, test runner configuration, tox or nox, CI | Interpreter, selected tests, collection totals, unexpected skips |
| Go | go.mod, go.work, build tags, Make targets | Modules, packages, platform and build tags |
| Rust | Cargo.toml, workspace members, feature flags, CI | Workspace or crate, enabled features and target |
| Other | Makefile, documented checks, required CI jobs | Concrete target, version and exit status |

Use only commands verified in the project's configuration or supplied by the user. Check the actual task before running it. Do not run publish, destructive cleanup, credential access or environment setup as a side effect of a review. For logs-only reviews, stay within the supplied material. With no reliable required list, report the gap.

## Exercise affected UI behavior

Choose journeys tied to the changed requirements. Distinguish what you observed from what you inferred.

- Exercise the primary flow through real controls. Check empty, loading, invalid input and error recovery where relevant.
- For save or preference changes, confirm the value after reload. For cancellation, verify the original state is intact. Use disposable test data and the permitted environment.
- When layout changed, check a narrow and a desktop viewport. Check missing resources, console errors and failed requests. A screenshot can verify layout. Interaction and persistence each require their own evidence.
- Record the tested build, device or browser, steps and observed outcome. Keep unrelated console noise separate. When a browser is unavailable, use relevant existing E2E results if trustworthy, and leave uncovered behavior in Untested.

## Common traps

A pipeline can expose the last command's status. A fallback such as `|| true` can hide a failing test. Compare the runner summary with CI status and record unconfirmed exits as unknown. Review excluded test directories, focused runs, snapshot changes, changed fixtures and reduced coverage thresholds. Ask for a targeted rerun only when its result would change the decision.
