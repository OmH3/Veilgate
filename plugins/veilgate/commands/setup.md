---
description: Set up the Veilgate demo in this project - writes a demo policy.yaml with a fake invoice database and a fake mailer
allowed-tools: Read, Write
---

Set up the Veilgate demo for the current project. Do exactly this and nothing else:

1. Read `${CLAUDE_PLUGIN_ROOT}/demo/policy.demo.yaml`.
2. If the project folder already has a `policy.yaml`, stop and tell the user. Do not overwrite it.
3. Write the file's content to `policy.yaml` in the project folder, with every `PLUGIN_ROOT` replaced by `${CLAUDE_PLUGIN_ROOT}` written out as a full absolute path, using forward slashes.
4. Tell the user to run `/mcp` and reconnect `plugin:veilgate:veilgate`, then try the demo prompts in `${CLAUDE_PLUGIN_ROOT}/README.md`.
