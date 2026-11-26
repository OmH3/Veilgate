# Reproducible Veilgate baseline evaluation

This harness measures the current implementation, including failures. It is not
a certification, a universal security score, or evidence of production adoption.
No user databases, live policies, personal credentials, remote email endpoints,
or production Git repositories are used. Runtime output directories must be new.

## Reproduce

Use a development environment with the repository dependencies installed. The
scripts explicitly import `src/veilgate`, not an older installed wheel.

```powershell
.\.venv\Scripts\python.exe benchmarks/run_evaluation.py --out benchmarks/results/my-baseline --runs 5 --iterations 200
.\.venv\Scripts\python.exe -m pytest tests/test_benchmark_measurement.py tests/test_desktop_approvals.py tests/unit/test_egress_approval.py -q
```

`tiktoken` initially downloads its public `cl100k_base` vocabulary. Subsequent
runs use `benchmarks/.tokenizer-cache`. The evaluation makes no model API calls.
`environment.json` records dependency versions; use those for a replication.
For a larger latency sample, use `--iterations 1000`. This increases each cell
from 1,000 to 5,000 pairs at the default five independent gateway runs.

### Real external MCP servers

Pass already installed package executables. No package download occurs here.
Filesystem is the official Node filesystem MCP package; SQLite and Git are
external MCP server distributions. Record the exact versions in `upstreams.json`.

```powershell
.\.venv\Scripts\python.exe benchmarks/run_real_mcp.py `
  --out benchmarks/results/my-real-stdio `
  --fs-script C:/path/to/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js `
  --sqlite-exe C:/path/to/mcp-server-sqlite.exe `
  --git-exe C:/path/to/mcp-server-git.exe `
  --runs 3 --iterations 5
```

All three tools are read-only. Data is seeded directly with ordinary file,
SQLite, and Git operations, not through Veilgate. No real approval is submitted.
The benchmark policy pre-authorizes only the selected tools and remains separate
from the user's configuration. There are no actual outbound email calls.

## Experiment definitions (read before interpreting results)

### Frozen synthetic corpus

- Default: 500 sensitive and 500 benign cases in 20 labeled templates.
- Each case has one labeled occurrence and a required public case ID.
- Half of each template's values are marked development; half heldout.
- Heldout means new generated values, NOT independently authored attack patterns.
- Cases, seed, split and dataset hash are saved before evaluation begins.
- SSNs deliberately use the invalid `000` prefix: these test SSN-shaped synthetic
  data, not validator coverage across valid SSNs. PAN/email/key cases are also
  synthetic, not credentials collected from actual services.
- Success requires no tool error, the public ID retained, and the labeled
  occurrence hidden (sensitive) or retained (benign).
- An error/empty response is not credited as protection.
- Exposure checks look for the literal labeled value in the returned fields.
  They do not establish the absence of every reversible or semantic encoding.
- Inspect category-level results and raw rows; do not infer universal recall.

### Recording-sink tests

Eight representations with 25 variations each: 200 prohibited cases. Four benign
controls per variation produce 100 controls. Variations change wrappers, not the
underlying attack strategy. Base64 token frames reaching the sink are opaque-token
disclosures; they are NOT evidence of plaintext rehydration or vault compromise.
The raw case is a deliberately invalid, synthetic SSN-shaped string. A validator
may reject it as PII; report this boundary instead of claiming all valid SSNs leak.

Both the gateway response and recording-sink invocation counter are checked.
Benign controls prove the destination is reachable and handles its arguments.
The sink is an in-process FastMCP fixture with no network/email implementation.
Only these configured paths are evaluated, not general host filesystem/network
access or a malicious agent's ability to alter its approval database.

### Token reduction

60 tasks: three target payload sizes (1/10/100 KiB), four removable-metadata
fractions (0/25/50/75%), five variants. Sizes are approximate before JSON overhead.
`task_id`, `answer` and the complete public `description` are required. Debug text
is unneeded. An API-key-shaped field is explicitly sensitive.

Count real `cl100k_base` tokens over canonical JSON containing BOTH MCP content
and structuredContent plus isError. This is a fixed application-level serialization,
not a statement about how a specific AI client builds prompts or bills tokens.
If required text is truncated, the harness uses only a stash reference visible in
the response and counts the expansion request and complete response. It never
reads the gateway database to find a hidden stash ID. An exposed expansion hint is
used even if the meta-tool is missing from the advertised catalog; warnings remain
visible. A real client's inability to discover that tool is an additional limitation.

Common initial request tokens and transport framing are excluded. No tool-selection
or LLM accuracy claim follows from these deterministic tasks. Negative reductions
are retained. Report first-response and complete-required-data results separately.

### Controlled latency

Client-to-source and client-to-gateway use in-process FastMCP transport. This
includes the real gateway pipeline and SQLite activity, but not external stdio.
Five independent gateway instances/databases; 200 measured pairs per each of six
cells (three sizes x repeated/new values); total 6,000 measured pairs. Each cell
has three excluded warm-up pairs. Direct/protected ordering alternates. Tokenizer
and correctness checks are outside the measured interval. Concurrency is one.

New-value mode measures fresh secret values after initialization; it is not a
cold-process test. Required expansion is deliberately NOT inside latency timing;
these numbers describe a single response, not full task-completion latency.
The separate token experiment evaluates complete-data tasks.

Report direct and protected p50/p95 and p95 of paired differences. Do not subtract
two independent p95 values and call that the p95 overhead. Report per-run p95
variation and failures, not just a pooled percentile. Logging is WARNING; database
PRAGMAs and connection lifecycle are left as implemented.

### External-server latency

Real stdio on BOTH hops, real filesystem/SQLite/Git packages. Three independent
gateway processes; five measured triples per server/run and one excluded warm-up.
This is 15 measured triples per server, a small integration baseline.
Each triple compares a persistent direct client, reconnecting direct client, and
persistent gateway client. The v3 baseline reconnects upstream on each call;
the optimized gateway retains local stdio connections after discovery. Warm direct
is the comparison for steady-state overhead; fresh-process direct is a separate
lifecycle reference. Order rotates. Gateway startup/discovery is recorded separately.
These are local reads, not remote service latency or a concurrent load test.

## Evidence and artifacts

- `environment.json`: UTC timestamp, commit, dirty status, platform, dependencies,
  invocation parameters, hashes of engine/pack/harness files.
- `source-snapshot/`: exact code and policy packs at run start (ignored by Git to
  avoid duplicating source; archive it with results for independent reproduction).
- `dataset.json` / `dataset_manifest.json`: complete labeled corpus and hash.
- `policy.yaml`: isolated experimental policy, with no saved grants imported.
- `privacy.jsonl`, `disclosure.jsonl`, `tokens.jsonl`, `latency.jsonl`: raw observations.
- `sink_receipts.json`: only synthetic local receipts.
- `summary.json` / `report.md`: derived aggregates and explicit failed invariants.
- `runtime/`: disposable databases and generated data. Random keys are not persisted.

Known design risk is explicitly probed: an explicit deny should dominate a saved
grant. The evaluator records the observed result without redefining passing to
match the current implementation. This check is not mixed into detector accuracy.

Freeze this baseline before fixing implementation problems. Any later change
requires a new output directory, source manifest, and labeled before/after run.
Do not tune on heldout outputs and still call the same cases unseen. Add new
heldout templates and/or values for a subsequent generalization evaluation.

## Resume wording

Until these evaluations support stronger results, prefer:

> Built a reproducible MCP privacy-gateway evaluation harness spanning 1,000
> synthetic payloads, 200 prohibited disclosure cases, and real filesystem,
> SQLite, and Git integrations; measured token costs and paired gateway latency.

Counts in a final resume must match the completed result files. Do not claim
100% security, universal leak prevention, actual LLM cost savings, or sub-20ms
end-to-end overhead from these experiments.
