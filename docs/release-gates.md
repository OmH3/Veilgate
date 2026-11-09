# Release gates and known gaps

This page lists what is deliberately not covered yet. A skip in the test suite means "not run", never "passed". Nothing here has been published.

## Skipped model scenarios (explicit, always reported)
`tests/e2e/test_model_gaps.py` holds two tests that are skipped on purpose, whether or not a Claude Code profile is logged in:

1. **NOT COVERED:** a server moved into the project's `.mcp.json` and held back by Claude Code's own approval dialog. The scenario was written for an earlier harness and never run.
2. **NOT TESTED in a model session:** the gateway's native approval window, the dashboard approval page and the Tk companion window, operated by a person while a model session runs. The approval tests in `tests/e2e/test_model_sessions.py` are **signed-store validation**: the held call is decided through the companion code path with the gateway's approval timeout set to 5 s, so no window opens. Those three surfaces were operated with real clicks only outside model sessions.

The five model-session tests need a logged-in, isolated Claude Code profile (`VEILGATE_E2E_CLAUDE_PROFILE`), Windows, `uv` and network access; otherwise they are skipped as BLOCKED. See `tests/model_harness/README.md`.

## Distribution paths not tested
- **Published install** (`uvx --from veilgate==X`, `published: true`, the real OS keyring, cold and warm start): no published release contains these changes yet.
- **Git-hosted marketplace** install and upgrade of the plugin: only a local-directory marketplace was exercised.
- **Linux and macOS** at runtime: the POSIX key-file permission test and the end-to-end suite are exercised by CI only (see the workflow results), not by hand.
- Slow, metered or proxied networks; an interactive session's own `tools/list` time limit (measured only with `claude mcp list`).

## Two version numbers
The engine (the `veilgate` wheel, `pyproject.toml`) and the plugin (`plugin/veilgate/.claude-plugin/plugin.json`) are versioned separately and are not required to be equal. The plugin number names the package a user installs and keys the engine environment `veilgate prepare` builds. The engine number is the wheel's. What ties a plugin to its engine is the wheel's **code digest**: `plugin/build_release.py` refuses a wheel whose code is not the working tree's, and `veilgate prepare` records the digest it built. Engine code can therefore change without a new engine number; bump the plugin number when the packaged engine changes.

## Behaviour changes to know
- **Phone numbers (global PII pack):** the old rule treated any whole value of 2 to 15 digits as a phone number ("42", "1999", an amount in cents). The new rule needs a `+` and 10 to 15 digits, or the ten-digit national shape. Deliberate loss: a bare run of 11 to 15 digits with no `+` is no longer detected by this pack. Pinned by `tests/unit/test_pii_phone_rule.py`.
