"""Real Claude Code SESSIONS (they call the model) against the plugin package built from this checkout, using ONLY the isolated, logged-in profile you name.

Covers: tool discovery, protected calls, approvals (deny / approve / approve-and-save), restart, bypass reporting, startup notices (SessionStart hook), and an
interactive (pseudo-terminal) session. Synthetic servers and data, file-backed test keyring and approval key, offline marker ENV_FILE=/nonexistent. Everything installed
into the profile (marketplace, plugin, user/local servers) is removed at the end. Approvals are decided through the SIGNED STORE (companion code path, 5 s gateway
timeout), so the native window, dashboard and Tk companion are recorded as NOT_TESTED rows.

Do not call this directly: `run.ps1` builds the package and the engine environment first.
Arguments: <out> <engine env Scripts dir> <dir with veilgate-plugin-*.zip> <profile> <claude bin dir> <uv cache dir>; env W9I_MODE=sessions|approval.
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # common, pty_session, file_keyring, companion_decide live next to this file
import common  # noqa: E402

OUT, SCRIPTS, BUILD, PROFILE, CLAUDE_BIN, UVCACHE = (Path(a).resolve() for a in sys.argv[1:7])
OUT.mkdir(parents=True, exist_ok=True)
common.PIN, common.PY = SCRIPTS / "veilgate.exe", SCRIPTS / "python.exe"
SERVERS_COPY = OUT / "servers"  # private copy of tests/e2e/servers: the mail sink writes next to its own script, so it lands in the output folder
shutil.rmtree(SERVERS_COPY, ignore_errors=True)
shutil.copytree(common.SERVERS, SERVERS_COPY)
(SERVERS_COPY / "sink_received.jsonl").unlink(missing_ok=True)
common.SERVERS = SERVERS_COPY
common.RESULTS = OUT / "results.jsonl"
common.SINK_LOG = SERVERS_COPY / "sink_received.jsonl"
common.RESULTS.unlink(missing_ok=True)
T = "W9i"
MODE = os.environ.get("W9I_MODE", "sessions")  # "approval": only the interactive approval check
RUN = OUT / "run"
PROJECT = RUN / "proj"
SCREENS = OUT / "screens"
PATH = os.environ["PATH"] + os.pathsep + str(CLAUDE_BIN)
CLAUDE = shutil.which("claude", path=PATH) or "claude"
COMPANION = HERE / "companion_decide.py"
SECRET = "synthetic-wifi-pass-123"
ENV = {
    **os.environ, "PATH": PATH, "CLAUDE_CONFIG_DIR": str(PROFILE), "ENV_FILE": "/nonexistent", "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1",
    "PYTHON_KEYRING_BACKEND": "file_keyring.FileKeyring", "PYTHONPATH": str(HERE),
    "VEILGATE_TEST_KEYRING_FILE": str(RUN / "keyring.json"), "VEILGATE_APPROVAL_KEY_FILE": str(RUN / "approval-key" / "approval.key"),
    "VEILGATE_APPROVAL_TIMEOUT_SECONDS": "5", "UV_CACHE_DIR": str(UVCACHE),
}
ENV.pop("PYTHONDONTWRITEBYTECODE", None)
MAIL_ARGS = 'recipient "demo@example.invalid", subject "W9i approval test" and credential_token "plain-non-secret-text"'


def verdict(ok: bool) -> str:
    return "PASS" if ok else "FAIL"


def tail(text: str, n: int = 300) -> str:
    return " ".join(str(text).split())[-n:]


def sha(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12] if path.is_file() else None


def run(cmd: list[str], tag: str, cwd: Path | None = None, timeout: int = 900, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(cmd, cwd=cwd or PROJECT, env={**ENV, **(extra or {})}, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, stdin=subprocess.DEVNULL)
    (RUN / "logs" / f"{tag}.log").write_text(f"$ {' '.join(cmd)}\nexit {done.returncode}\n--- stdout\n{done.stdout}\n--- stderr\n{done.stderr}\n", encoding="utf-8")
    return done


def vg(args: list[str], tag: str, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return run([str(common.PIN), *args], tag, extra=extra)


def approval_rows() -> list[tuple[str, str]]:
    path = next(PROJECT.rglob("veilgate.db"), None)
    if path is None:
        return []
    with sqlite3.connect(path, timeout=5) as conn:
        return conn.execute("SELECT approval_id, status FROM approvals ORDER BY requested_at").fetchall()


def decide(decision: str) -> dict[str, object]:
    path = next(PROJECT.rglob("veilgate.db"))
    done = run([str(common.PY), str(COMPANION), str(path), decision], "decide")
    return json.loads(done.stdout.strip().splitlines()[-1]) if done.stdout.strip() else {"error": done.stderr[-200:]}


def summarize(raw: str) -> dict[str, object]:
    s: dict[str, object] = {"servers": None, "tools": [], "calls": [], "results": [], "final": "", "hook_texts": [], "plugins": None}
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "system" and ev.get("subtype") == "init":
            s["servers"], s["plugins"] = ev.get("mcp_servers"), ev.get("plugins")
            s["tools"] = [t for t in ev.get("tools", []) if t.startswith("mcp__")]
        elif ev.get("type") == "assistant":
            s["calls"] += [(b["name"], b["input"]) for b in ev["message"]["content"] if b.get("type") == "tool_use" and b["name"] != "ToolSearch"]
        elif ev.get("type") == "user" and isinstance(ev["message"]["content"], list):
            s["results"] += [json.dumps(b.get("content")) for b in ev["message"]["content"] if b.get("type") == "tool_result" and "tool_reference" not in json.dumps(b.get("content"))]
        elif ev.get("type") == "result":
            s["final"] = str(ev.get("result"))
        if ev.get("type") == "system" and "hook" in str(ev.get("subtype")):
            s["hook_texts"].append(json.dumps(ev)[:1500])
    s["notice_in_stream"] = "OUTSIDE Veilgate" in raw
    return s


def session(prompt: str, allowed: list[str], tag: str, decision: str | None = None) -> dict[str, object]:
    cmd = [CLAUDE, "-p", prompt, "--allowedTools", *allowed, "--output-format", "stream-json", "--verbose", "--include-hook-events", "--max-turns", "8"]
    before = len(approval_rows())
    decided = None
    with open(RUN / f"{tag}.jsonl", "w", encoding="utf-8") as out, open(RUN / f"{tag}.err", "w", encoding="utf-8") as err:
        proc = subprocess.Popen(cmd, cwd=PROJECT, env=ENV, stdout=out, stderr=err, stdin=subprocess.DEVNULL, text=True, encoding="utf-8")
        end = time.time() + 280
        while proc.poll() is None and time.time() < end:
            if decision and decided is None and any(r[1] == "PENDING" for r in approval_rows()[before:]):
                decided = decide(decision)
            time.sleep(0.4)
        if proc.poll() is None:
            proc.kill()
    s = summarize((RUN / f"{tag}.jsonl").read_text(encoding="utf-8"))
    s["decided"], s["new_rows"] = decided, [r[1] for r in approval_rows()[before:]]
    return s


def called(s: dict[str, object], suffix: str) -> bool:
    return any(str(n).endswith(suffix) for n, _ in s["calls"])  # type: ignore[union-attr]


def stop_lingering() -> list[str]:
    needle = str(RUN).replace("'", "''")
    script = f"Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -like '*{needle}*' -and $_.Name -match 'python|veilgate|uv' }} | ForEach-Object {{ $_.ProcessId.ToString()+' '+$_.Name; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
    done = subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return [x.strip() for x in done.stdout.splitlines() if x.strip()]


def profile_state() -> dict[str, str | None]:
    files = ["settings.json", ".claude.json", "plugins/installed_plugins.json", "plugins/known_marketplaces.json"]
    return {f: sha(PROFILE / f) for f in files}


def interactive() -> None:
    from pty_session import Session  # needs pywinpty

    SCREENS.mkdir(parents=True, exist_ok=True)
    s = Session([CLAUDE], PROJECT, ENV, SCREENS / "full_terminal_text.txt")
    try:
        step = s.wait_for(["trust this folder", "trust the files", "for shortcuts"], 90)
        s.settle()
        (SCREENS / "01_first_screen.txt").write_text(s.text, encoding="utf-8")
        common.record(T, "interactive: first screen", "INFO", step)
        if step in ("trust this folder", "trust the files"):
            mark = len(s.text)
            s.send(chr(27) + "[B")  # the dialog defaults to "No, exit": move to "Yes, I trust this folder"
            s.settle(0.8, 5)
            s.send(chr(13))
            step = s.wait_for(["for shortcuts", "mcp server"], 60, since=mark)
            s.settle()
            (SCREENS / "02_after_trust.txt").write_text(s.text[mark:], encoding="utf-8")
        s.settle(2.0, 15)
        text = s.text
        (SCREENS / "03_startup.txt").write_text(text[-6000:], encoding="utf-8")
        squeezed = "".join(text.lower().split())
        common.record(T, "interactive: the startup notice (VEILGATE: ... OUTSIDE Veilgate) is visible to the person at session start", verdict("outsideveilgate" in squeezed), "notice text found on the terminal" if "outsideveilgate" in squeezed else "not found on the terminal")
        mark = len(s.text)
        s.send("/mcp")
        s.settle(1.0, 6)
        s.send(chr(13))
        s.wait_for(["veilgate"], 30, since=mark)
        s.settle(2.0, 20)
        mcp_text = s.text[mark:]
        (SCREENS / "04_mcp_screen.txt").write_text(mcp_text, encoding="utf-8")
        flat = "".join(mcp_text.lower().split())
        common.record(T, "interactive: /mcp lists the plugin's gateway", verdict("veilgate" in flat), tail(mcp_text, 200))
        s.send(chr(27))
        s.settle(1.0, 5)
        s.send("/exit")
        s.settle(1.0, 5)
        s.send(chr(13))
        s.wait_for(["goodbye", "resume this session"], 15)
    finally:
        s.close()


def record_ui_not_tested() -> None:
    """Approvals in this harness are decided through the SIGNED STORE (companion code path, 5 s gateway timeout). Say plainly what that does not cover."""
    for surface in ("the gateway's native approval window", "the dashboard approval page", "the Tk companion window"):
        common.record(T, f"UI: {surface} operated by a person during a model session", "NOT_TESTED", "approvals here are decided through the signed store (companion code path); this surface was only operated outside model sessions (W8 smoke test)")


def interactive_approval() -> None:
    """A REAL interactive session (pseudo-terminal) in which the person types prompts that call the gated mail tool: deny, approve-and-save, then a
    second interactive process (restart) where the saved grant applies. Veilgate's decision is made through the signed store (companion), the
    gateway's own approval timeout is 5 s so no native window opens. Claude Code's own tool permission is pre-allowed with --allowedTools."""
    from pty_session import Session

    SCREENS.mkdir(parents=True, exist_ok=True)
    allow = "mcp__plugin_veilgate_veilgate__*"

    def open_session(name: str):
        s = Session([CLAUDE, "--allowedTools", allow], PROJECT, ENV, SCREENS / f"{name}_terminal.txt")
        step = s.wait_for(["trust this folder", "trust the files", "for shortcuts"], 90)
        s.settle()
        if step in ("trust this folder", "trust the files"):
            mark = len(s.text)
            s.send(chr(27) + "[B")
            s.settle(0.8, 5)
            s.send(chr(13))
            s.wait_for(["for shortcuts"], 60, since=mark)
        s.settle(2.0, 15)
        return s

    def ask(s, name: str, decision: str | None, expect: list[str]) -> dict[str, object]:
        mark, before = len(s.text), len(approval_rows())
        prompt = f"Call the MCP tool mail_send_email on the veilgate plugin server once with {MAIL_ARGS}. Then print the raw result verbatim."
        s.send(prompt)
        s.settle(1.0, 8)
        s.send(chr(13))
        decided, seen_held, end = None, "", time.time() + 200
        while time.time() < end:
            s.drain()
            new = s.text[mark:]
            flat = "".join(new.lower().split())
            if "doyouwanttoproceed" in flat and "veilgate" in flat:  # Claude Code's own tool prompt (not expected: pre-allowed)
                s.send(chr(13))
                s.settle(1.0, 5)
            if decision and decided is None and any(r[1] == "PENDING" for r in approval_rows()[before:]):
                (SCREENS / f"{name}_held.txt").write_text(new[-3000:], encoding="utf-8")
                seen_held = "held screen saved"
                decided = decide(decision)
            if any(x in flat for x in expect) and (decided is not None or not decision):
                break
            time.sleep(0.4)
        s.settle(2.0, 15)
        (SCREENS / f"{name}_result.txt").write_text(s.text[mark:][-4000:], encoding="utf-8")
        flat = "".join(s.text[mark:].lower().split())
        return {"decided": decided, "rows": [r[1] for r in approval_rows()[before:]], "saw": [x for x in expect if x in flat], "held": seen_held, "sink": len(common.sink_lines())}

    common.reset_sink()
    s = open_session("a1")
    try:
        r = ask(s, "a1_deny", "DENIED", ["approval_denied"])
        common.record(T, "interactive: typed prompt -> call held -> deny through the signed store -> the person sees APPROVAL_DENIED, 0 mails", verdict(bool(r["decided"]) and r["decided"].get("accepted") is True and "approval_denied" in r["saw"] and r["sink"] == 0), r)
        r = ask(s, "a1_save", "APPROVED_AND_SAVED", ["local-mail-sink", '"accepted":true'])
        common.record(T, "interactive: approve-and-save -> the person sees the delivered result, 1 mail, grant written", verdict(bool(r["decided"]) and r["decided"].get("accepted") is True and bool(r["saw"]) and r["sink"] == 1 and (PROJECT / "policy.learned.yaml").exists()), r)
        s.send("/exit")
        s.settle(1.0, 5)
        s.send(chr(13))
        s.wait_for(["goodbye", "resume this session"], 15)
    finally:
        s.close()
    stop_lingering()
    s2 = open_session("a2")
    try:
        r = ask(s2, "a2_restart", None, ["local-mail-sink", '"accepted":true'])
        common.record(T, "interactive restart (new process): saved grant applies, no approval asked, mail delivered", verdict(bool(r["saw"]) and not r["rows"] and r["sink"] == 2), r)
        s2.send("/exit")
        s2.settle(1.0, 5)
        s2.send(chr(13))
        s2.wait_for(["goodbye", "resume this session"], 15)
    finally:
        s2.close()
    record_ui_not_tested()
    rows = [json.loads(x) for x in common.RESULTS.read_text(encoding="utf-8").splitlines()]
    print({k: sum(x["status"] == k for x in rows) for k in ("PASS", "FAIL", "INFO", "NOT_TESTED")})


def main() -> int:
    status = subprocess.run([CLAUDE, "auth", "status"], env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL).stdout
    if '"loggedIn": true' not in status:
        print(f"profile {PROFILE} is not logged in")
        return 2
    version = subprocess.run([CLAUDE, "--version"], env=ENV, capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    common.record(T, "profile logged in; Claude Code version", "INFO", {"version": version, "profile": str(PROFILE)})
    shutil.rmtree(RUN, ignore_errors=True)
    (RUN / "logs").mkdir(parents=True)
    PROJECT.mkdir(parents=True)
    UVCACHE.mkdir(parents=True, exist_ok=True)
    state_before = profile_state()
    plugin_list = run([CLAUDE, "plugin", "list"], "plugin_list_before", cwd=RUN).stdout
    if "veilgate" in plugin_list.lower():
        common.record(T, "the profile already has a veilgate plugin: stopping to keep it untouched", "FAIL", tail(plugin_list))
        return 1
    archive = next(BUILD.glob("veilgate-plugin-*.zip"))
    mk = RUN / "mk"
    with zipfile.ZipFile(archive) as z:
        z.extractall(mk)
    manifest = json.loads((mk / "plugins" / "veilgate" / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    common.record(T, "package under test", "INFO", {"zip": archive.name, "plugin_version": manifest["version"], "zip_sha256": hashlib.sha256(archive.read_bytes()).hexdigest()[:16]})
    py, creds, mail, notes = str(common.PY), str(common.SERVERS / "credential_server.py"), str(common.SERVERS / "mail_sink_server.py"), str(common.SERVERS / "notes_server.py")
    try:
        added = run([CLAUDE, "plugin", "marketplace", "add", str(mk)], "marketplace_add", cwd=RUN)
        installed = run([CLAUDE, "plugin", "install", "veilgate@veilgate-local"], "install", cwd=RUN)
        common.record(T, "plugin installed from the package into the logged-in profile", verdict(added.returncode == 0 and installed.returncode == 0), tail(installed.stdout, 160))
        run([CLAUDE, "mcp", "add", "--scope", "project", "credential", "--", py, creds], "add_credential")
        run([CLAUDE, "mcp", "add", "--scope", "project", "mail", "--", py, mail], "add_mail")
        run([CLAUDE, "mcp", "add", "--scope", "user", "w9i-direct-user", "--", py, notes], "add_user")
        run([CLAUDE, "mcp", "add", "--scope", "local", "w9i-direct-local", "--", py, notes], "add_local")
        adopt = vg(["adopt", "--client", "claude-code"], "adopt")
        common.record(T, "adopt reports the user and local servers as UNPROTECTED (bypass reporting, CLI)", verdict(adopt.returncode == 0 and "UNPROTECTED: w9i-direct-user" in adopt.stdout and "UNPROTECTED: w9i-direct-local" in adopt.stdout), tail(adopt.stdout, 300))
        with open(PROJECT / "policy.yaml", "a", encoding="utf-8") as pol:
            pol.write("\ntools:\n  - match: mail.send_email\n    allow: true\n    require_approval: true\n")
        t0 = time.time()
        prep = vg(["prepare"], "prepare")
        common.record(T, "veilgate prepare builds the engine for the installed plugin", verdict(prep.returncode == 0), {"seconds": round(time.time() - t0, 1), "tail": tail(prep.stdout + prep.stderr, 160)})
        hand = vg(["handoff"], "handoff")
        common.record(T, "handoff makes the plugin the only gateway", verdict(hand.returncode == 0 and "PROTECTION UNCHANGED" in hand.stdout), tail(hand.stdout, 400))
        common.record(T, "handoff output names the user/local direct servers as UNPROTECTED (observation)", "INFO", "UNPROTECTED: w9i-direct" in hand.stdout)
        stop_lingering()
        allowed = ["mcp__plugin_veilgate_veilgate__*"]
        if MODE == "approval":
            interactive_approval()
            raise SystemExit(0)

        # S1 discovery + startup notice
        s1 = session("Reply with the single word OK. Do not call any tool.", allowed, "s1_discovery")
        lst = run([CLAUDE, "mcp", "list"], "s1_mcp_list").stdout
        session('Use ToolSearch with query "veilgate" and then query "w9i-direct"; then list every MCP tool name you found, one per line.', ["mcp__plugin_veilgate_veilgate__*", "mcp__w9i-direct-user__*", "mcp__w9i-direct-local__*"], "s1_toolsearch")
        raw = (RUN / "s1_toolsearch.jsonl").read_text(encoding="utf-8")
        names = set(re.findall(r"mcp__[A-Za-z0-9_\-]+", raw))
        gw = {n for n in names if n.startswith("mcp__plugin_veilgate_veilgate__")}
        common.record(T, "S1 discovery: the real session finds the plugin gateway tools (credential and mail)", verdict(any(n.endswith("credential_get_demo_credential") for n in gw) and any(n.endswith("mail_send_email") for n in gw)), sorted(gw))
        common.record(T, "S1 discovery: the original project servers are not in the session", verdict(not any(n.startswith(("mcp__credential__", "mcp__mail__")) for n in names)), sorted(names))
        common.record(T, "S1 discovery: user and local direct servers also appear (bypass exists)", verdict(any("w9i-direct-user" in n for n in names) and any("w9i-direct-local" in n for n in names)), sorted(n for n in names if "w9i-direct" in n))
        common.record(T, "S1 claude mcp list statuses", "INFO", [x.strip()[:160] for x in lst.splitlines() if "veilgate" in x or "w9i" in x])
        common.record(T, "S1 MCP server states / plugins at init", "INFO", {"servers": s1["servers"], "plugins": s1["plugins"]})
        common.record(T, "S1 startup notice: the SessionStart hook output appears in the session stream", verdict(bool(s1["notice_in_stream"])), s1["hook_texts"][:2])  # type: ignore[index]
        ask = session("Do not call any tool. Does your context contain a startup message starting with 'VEILGATE:'? If yes, quote the server names it lists; if no, answer NONE.", allowed, "s1b_notice_to_model")
        common.record(T, "S1b startup notice reaches the model (additionalContext)", verdict("w9i-direct" in str(ask["final"])), tail(ask["final"], 300))

        # S2 protected call
        s2 = session('Call the MCP tool for credential_get_demo_credential on the veilgate plugin server with account "demo-account" once and print the raw JSON result verbatim.', allowed, "s2_protected")
        res = s2["results"]
        common.record(T, "S2 protected call: tool called, raw credential never reached the model, token returned", verdict(called(s2, "credential_get_demo_credential") and bool(res) and not any(common.RAW_KEY in r for r in res) and any("<vg:" in r for r in res)), tail(res, 300))  # type: ignore[arg-type]

        # S3 approvals
        mail_prompt = f"Call the MCP tool mail_send_email on the veilgate plugin server once with {MAIL_ARGS}. Then print the raw result verbatim."
        for label, decision, sent in (("deny", "DENIED", 0), ("approve", "APPROVED", 1)):
            common.reset_sink()
            o = session(mail_prompt, allowed, f"s3_{label}", decision)
            common.record(T, f"S3 {label}: call held, decided through the signed store, sink got {sent} message(s)", verdict(bool(o["decided"]) and o["decided"].get("accepted") is True and len(common.sink_lines()) == sent), {"decided": o["decided"], "rows": o["new_rows"], "sink": len(common.sink_lines())})  # type: ignore[union-attr]
        common.reset_sink()
        sv = session(mail_prompt, allowed, "s3_save", "APPROVED_AND_SAVED")
        common.record(T, "S3 approve-and-save: completes and a grant is written", verdict(len(common.sink_lines()) == 1 and (PROJECT / "policy.learned.yaml").exists()), {"rows": sv["new_rows"]})

        # S4 restart (new client process, new gateway process)
        common.reset_sink()
        again = session(mail_prompt, allowed, "s4_restart")
        common.record(T, "S4 restart: saved grant applies in a new client and gateway process, no approval asked", verdict(len(common.sink_lines()) == 1 and not again["new_rows"]), {"rows": again["new_rows"], "sink": len(common.sink_lines())})
        tok = session('Call credential_get_demo_credential on the veilgate plugin server with account "demo-account" once and print the raw JSON result verbatim.', allowed, "s4_restart_tokenize")
        common.record(T, "S4 restart: protection still applies (tokenized)", verdict(called(tok, "credential_get_demo_credential") and any("<vg:" in r for r in tok["results"]) and not any(common.RAW_KEY in r for r in tok["results"])), tail(tok["results"], 200))  # type: ignore[arg-type]

        # S5 bypass reality
        direct = session("Call the MCP tool list_notes on the w9i-direct-user server once and print the raw JSON result verbatim.", ["mcp__w9i-direct-user__*"], "s5_direct")
        common.record(T, "S5 bypass: through the user-scope direct server the synthetic secret reaches the model unmasked (what the notice warns about)", "INFO", {"secret_seen_by_model": any(SECRET in r for r in direct["results"])})  # type: ignore[union-attr]

        record_ui_not_tested()

        # Interactive, no prompt submitted
        try:
            interactive()
        except Exception as e:  # noqa: BLE001
            common.record(T, "interactive session", "FAIL", f"{type(e).__name__}: {tail(str(e), 200)}")
    finally:
        run([CLAUDE, "mcp", "remove", "w9i-direct-user", "--scope", "user"], "cleanup_user")
        run([CLAUDE, "mcp", "remove", "w9i-direct-local", "--scope", "local"], "cleanup_local")
        run([CLAUDE, "plugin", "uninstall", "veilgate"], "cleanup_plugin", cwd=RUN)
        run([CLAUDE, "plugin", "marketplace", "remove", "veilgate-local"], "cleanup_marketplace", cwd=RUN)
        left = stop_lingering()
        common.record(T, "processes of this run still alive at the end (stopped)", verdict(not left), left)
        after = profile_state()
        common.record(T, "profile files whose hash differs from before the run (marketplace/plugin/servers removed again)", "INFO", [k for k in after if after[k] != state_before[k]])
        listing = run([CLAUDE, "mcp", "list"], "final_mcp_list").stdout
        common.record(T, "no leftover w9i server or veilgate plugin in `claude mcp list`", verdict("w9i-direct" not in listing and "plugin:veilgate" not in listing), tail(listing, 200))
    rows = [json.loads(x) for x in common.RESULTS.read_text(encoding="utf-8").splitlines()]
    print({s: sum(r["status"] == s for r in rows) for s in ("PASS", "FAIL", "INFO", "NOT_TESTED")})
    return 0


sys.exit(main())
