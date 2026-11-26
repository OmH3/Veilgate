# Correctness changes and your verification commands

The baseline in `results/baseline-20261026/` is preserved. No performance changes
or live policy/grant/database edits are included in this correctness pass.

## What changed

1. ACL: any matching explicit `allow: false` wins over saved grants and matching
   allow rules, regardless of order. This is an intentional behavior change.
   To ask for review, use `allow: true` and `require_approval: true`. A broad
   explicit deny cannot be reopened by a narrower allow. Quarantine still wins.
2. Phone detector: international numbers need `+` and 10–15 digits; existing
   ten-digit national shapes remain supported. Short integers are no longer
   treated as phone numbers. This is conservative shape detection, not worldwide
   phone-number validation.
3. Stash: expansion hints now use the canonical persisted record ID after
   deduplication. String, array and embedded-JSON notes are handled. Cached stash
   access and deduplication also enforce expiration; purge clears caches.
4. Encoded tokens: bounded UTF-8 Base64 and URL-safe Base64 decoding, including
   embedded/mixed encoding and literal-plus-encoded copies. Limits: 1 MiB input
   characters per scanned string, 64 KiB per Base64 candidate, four decode layers,
   64 variants, 4 MiB cumulative normalized characters. Exceeding a limit raises
   an error; the gateway fails closed. This does not cover arbitrary binary
   encodings or authenticate the human reviewer.
5. SSN-shaped data: response fallback and raw outbound scanning share the same
   conservative pattern, including synthetic/invalid shapes like `000-12-3456`.
   Strict real-world SSN validation remains separate. Duplicate matches are merged.

No latency optimization, reviewer authentication, or wider policy-cache redesign
was attempted. Existing learned grants can still satisfy approval-required rules
when no explicit deny matches. Those semantics are separate from hard denial.

## 1. Open PowerShell in the source repository

```powershell
Set-Location '<path to your checkout>'
$env:PYTHONPATH = Join-Path $PWD 'src'
.\.venv\Scripts\python.exe -c "import veilgate; print(veilgate.__file__)"
```

The printed path must contain `veilgate\src\veilgate`, NOT `.venv\Lib\site-packages`.
The benchmark scripts also select the source tree explicitly. These edits do not
update the separately installed runtime in `veilgate-test/.venv`.

## 2. Run focused regression tests first

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_correctness_regressions.py tests/unit/test_egress_approval.py tests/test_desktop_approvals.py tests/test_benchmark_measurement.py -q --junitxml=benchmarks/results/correctness-tests.xml
```

Stop if this fails and share the failure output. These tests use temporary state,
not your live policy or approvals. They do not open a real permission popup.

## 3. Smoke-test the benchmark harness

```powershell
.\.venv\Scripts\python.exe benchmarks/run_evaluation.py --out benchmarks/results/correctness-smoke-01 --per-category 4 --attack-variations 2 --runs 1 --iterations 2
Get-Content benchmarks/results/correctness-smoke-01/report.md
```

This only validates the run and report, not statistically meaningful performance.
Each `--out` must be a new directory; use `-02` if you already ran it. Do not delete
the baseline or overwrite prior observations.

## 4. Run the comparable after-change evaluation

```powershell
.\.venv\Scripts\python.exe benchmarks/run_evaluation.py --out benchmarks/results/correctness-v1 --runs 5 --iterations 200
Get-Content benchmarks/results/correctness-v1/report.md
```

This uses the same dataset seed and counts as the baseline: 1,000 payload cases,
200 prohibited cases, 100 benign sink controls, 60 response-token tasks, and 6,000
measured latency pairs. Keep the machine otherwise idle. Since these cases guided
the fixes, the after-run is a REGRESSION comparison, not unseen validation.

Check all categories rather than only the percentages that improved. Expected
invariants include DENY over saved grants, no two-digit phone false positives,
resolvable stash references and no sink invocation for the tested encoded tokens.
Do not assume token reduction improves: successful expansion may increase token
cost compared with a broken response that omitted required information.

## 5. New-value evaluation (not new attack templates)

```powershell
.\.venv\Scripts\python.exe benchmarks/run_evaluation.py --out benchmarks/results/correctness-new-values --seed 1753 --runs 3 --iterations 100
```

This varies generated sensitive values. It does NOT provide independently authored
templates; benign look-alikes and attack wrappers are still from the same families.
Broader generalization claims need separately curated cases before publication.

## 6. Real external MCP integration run

The SQLite 2025.4.25 package in `veilgate-test` fails with its installed MCP SDK
(`Server.list_resources` is absent). Give this legacy upstream its own MCP 1.x
environment; do not downgrade the gateway or the shared `veilgate-test` environment:

```powershell
uv venv --python 3.11 benchmarks/.sqlite-mcp-venv
uv pip install --python benchmarks/.sqlite-mcp-venv/Scripts/python.exe "mcp-server-sqlite==2025.4.25" "mcp>=1.6,<2"
```

Then run with the isolated SQLite executable (no real emails):

```powershell
.\.venv\Scripts\python.exe benchmarks/run_real_mcp.py `
  --out benchmarks/results/real-correctness-v2 `
  --fs-script '<path to @modelcontextprotocol/server-filesystem dist/index.js>' `
  --sqlite-exe '.\benchmarks\.sqlite-mcp-venv\Scripts\mcp-server-sqlite.exe' `
  --git-exe '<path to mcp-server-git.exe>' `
  --runs 3 --iterations 5
```

The runner preflights every upstream before measuring and writes
`preflight.jsonl` plus `preflight-<server>.stderr.log`. Gateway diagnostics are in
`runtime/run-<n>/gateway.stderr.log`. The original v1 failed before measurements;
the corrected environment still needs a complete run. Package-cache paths can disappear; update arguments to
your installed equivalents if needed. Each server reads only newly seeded local
data inside the output directory. This is the first real-server measurement, not
a before/after comparison: the real-server baseline was not run before these fixes.

Send back `correctness-tests.xml`, `correctness-v1/report.md`,
`correctness-v1/summary.json`, and the real-server report if that stage completes.
