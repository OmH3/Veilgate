"""Independent measurements; never use Veilgate's approximate token counters."""

import hashlib
import json
import statistics


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def wire_result(result):
    """Application-level MCP result fields, not transport framing or LLM billing."""
    return {"content": [c.model_dump(mode="json", exclude_none=True) for c in result.content],
            "structuredContent": result.structured_content, "isError": result.is_error}


def quantile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    position = (len(ordered) - 1) * p
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def stats(values):
    return {"n": len(values), "mean": statistics.mean(values) if values else None,
            "p50": quantile(values, .5), "p95": quantile(values, .95),
            "min": min(values) if values else None, "max": max(values) if values else None}


def reduction(before, after):
    return 100 * (before - after) / before if before else None
