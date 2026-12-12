# Input and output

Each helper reads one UTF-8 JSON object on standard input, at most 1 MiB. Use the terminal's input mechanism. Do not place private text in shell arguments, command history, network requests or shared files. The scripts read no other files and execute no project code. If the host only provides instructions, use the manual decision rules in SKILL.md.

## Review test changes

Send one paired change per hunk or test to `python3 scripts/assertion_audit.py`. Prefer complete test functions for context. Local, sanitized snippets only. Use synthetic test paths if names are sensitive.

```json
{
  "changes": [
    {
      "file": "test_total.py",
      "line": 42,
      "before": "assert total == 100",
      "after": "assert total > 0"
    }
  ]
}
```

- `file` is a test file hint. `line` is an optional positive integer identifying the hunk start. Keep track of original locations separately.
- An empty string denotes a known empty side, including a deletion. Use `null` for a missing side. Supply at most 256 changes.
- Each finding references a one-based change index. `loss` flags dropped assertions, removed cases or skips. `review` indicates a possible expectation change. `unknown` indicates missing input or an unrecognized test path. An empty result only means these heuristics found no signal.
- The detector compares common test syntax and Python AST comparisons. It cannot establish semantic equivalence, distinguish every rename, parse all languages or verify runtime coverage. Review the actual diff, including configuration, tests selected and CI scripts.
- Exit 0 means no signals, 3 means inspect the findings, 2 means invalid input. Carry unresolved `review` IDs into the next step. When combining batches give each ID a unique prefix. Put confirmed blocking issues into `blockers`. If comparison failed, review manually or record a gap.

## Reconcile results

Feed a separate object to `python3 scripts/checks.py`. Replace `python3` with the available Python 3 interpreter. Resolve the script path relative to the skill or use the host's isolated copy.

```json
{
  "revision": "r2",
  "required": ["unit-full", "lint", "typecheck", "checkout-ui"],
  "runs": [
    {"check": "typecheck", "revision": "r1", "exit": 0, "complete": true},
    {"check": "unit-full", "revision": "r2", "exit": 1, "complete": true},
    {"check": "lint", "revision": "r2", "exit": 0, "complete": true},
    {"check": "unit-one", "revision": "r2", "exit": 0, "complete": true, "executed": 12}
  ],
  "review": ["change-1"],
  "blockers": []
}
```

Use short, opaque labels. Start with an ASCII letter or digit, then use letters, digits, dots, hyphens and underscores up to 64 characters total. Store no commands, credentials, paths or logs here.

| Field | Meaning |
| --- | --- |
| `revision` | Target tree label. If it cannot be established, report INCOMPLETE and do not invent a match. |
| `required` | Unique required check labels. An empty array marks unknown requirements. Add a review item if the list is only partly known. |
| `runs` | Observed runs in chronological order. Include failures discovered outside the initial plan. Keep one scope per label, including platform and filters. |
| `review` | Optional list of unresolved issues such as a weakened comparison or no access to the final diff. |
| `blockers` | Optional list of confirmed defects even if all commands passed. |

For each run, provide `check`, `revision` (or `null` for unbound evidence), integer `exit` (or `null` if unconfirmed) and Boolean `complete`. Use `exit: null` for masked status, cancellation or infrastructure interruptions without a reliable check result. Record nonzero check failures even if the run stopped early. Split a combined job only with reliable evidence for each part.

For tests, include `executed` when known, plus `expected` if a minimum count is known. Count actual executions, excluding skips. `unexpected_skips` counts unapproved skips. These values are nonnegative integers. A valid existing exemption still needs evidence that the remaining required cases ran. For observed manual acceptance steps use 0 or 1 only for a clear pass or fail and label the source as manual in the report.

## Reading the result

Use `outcome` and the `Passed`, `Failed` and `Untested` arrays. A row's `blocking` flag indicates an unresolved requirement or failure. A stale optional success may be informational. `prior_failure` calls out a previous failure. Include review and blocker details in the final response, outside the helper. A result describes the supplied evidence only.

| Exit | Outcome |
| --- | --- |
| 0 | READY within the reviewed scope |
| 1 | BLOCKED by current failures or defects |
| 2 | Invalid input. Correct the evidence or report INCOMPLETE |
| 3 | INCOMPLETE pending verification or review |

If order or scope is ambiguous, add a review item. Never infer a successful rerun from a later unrelated job. The example returns BLOCKED with one failure, two passes and two unverified requirements.
