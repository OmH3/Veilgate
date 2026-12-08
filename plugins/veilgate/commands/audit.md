---
description: Show Veilgate's audit log for this project and check that nobody has altered it
allowed-tools: Bash(uvx:*)
---

Show the Veilgate audit log for the current project. Do exactly this and nothing else:

1. From the project folder, run:
   `uvx --from "${CLAUDE_PLUGIN_ROOT}/dist/veilgate-0.2.6-py3-none-any.whl" veilgate audit list`
2. Then run:
   `uvx --from "${CLAUDE_PLUGIN_ROOT}/dist/veilgate-0.2.6-py3-none-any.whl" veilgate audit verify`
3. Show the output of both commands exactly as printed, in one code block, without the JSON log lines that start with `{"timestamp"`. Do not summarize or reword them.
4. End with one sentence: either the log is intact, or which row (`seq=`) was altered. Do not try to repair the log.
