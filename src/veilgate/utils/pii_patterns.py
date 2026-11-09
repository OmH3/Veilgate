"""Shared conservative shape guards, distinct from real-world validity checks."""

import re

# Invalid/synthetic SSN-shaped strings receive the same conservative treatment
# on tool responses and outbound arguments. This does not validate a real SSN.
SSN_SHAPED_RE = re.compile(r"(?<!\w)\d{3}-\d{2}-\d{4}(?!\w)")
