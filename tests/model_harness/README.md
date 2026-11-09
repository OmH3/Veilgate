# Model-session harness

Drives real Claude Code sessions (they call the model and spend tokens) against the Veilgate plugin built from this checkout.

```
powershell -File tests\model_harness\run.ps1 -Profile C:\path\to\isolated-profile -Mode sessions
powershell -File tests\model_harness\run.ps1 -Profile C:\path\to\isolated-profile -Mode approval
```

- The profile must be an isolated Claude Code profile that is logged in (`set CLAUDE_CONFIG_DIR=<profile>`, run `claude`, `/login`, `/exit`). It is never your everyday profile; the harness installs a marketplace, the plugin and two test servers into it and removes them again.
- `run.ps1` builds the plugin package (`plugin/build_release.py`), builds the engine environment from the package's wheel (checks its code digest against this checkout), then runs `run_model_sessions.py`. Needs `uv`, Claude Code and network access once.
- Output (`results.jsonl`, logs, screens, the package) goes to `build\model-harness\<mode>` unless `-OutDir` is given.
- `pytest tests/e2e/test_model_sessions.py` runs both modes and checks the rows (set `VEILGATE_E2E_CLAUDE_PROFILE`). Without it the tests are skipped as BLOCKED.
- Approvals are decided through the signed store (companion code path, 5 s gateway timeout). The native approval window, the dashboard and the Tk companion window are NOT exercised by a person here; the harness writes NOT_TESTED rows for them.
- `file_keyring.py`, `companion_decide.py`, `pty_session.py` and `common.py` are test doubles and helpers for this harness only.
