"""Decide the first pending approval the way the desktop companion does (same ApprovalStore code, no window), for the end-to-end test.

Usage: python companion_decide.py <db> <APPROVED|APPROVED_AND_SAVED|DENIED>
The credential is found by the store itself (keyring or the user-only key file, same as the gateway); nothing is passed in.
Prints one JSON line: {"pending": n, "accepted": bool}.
"""

import json
import sys
from pathlib import Path

from veilgate.desktop_approvals import ApprovalStore

store = ApprovalStore(Path(sys.argv[1]))
rows = store.pending()
accepted = bool(rows) and store.decide(rows[0], sys.argv[2])
print(json.dumps({"pending": len(rows), "accepted": accepted}))
