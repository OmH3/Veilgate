"""Fixed synthetic evaluation cases; no live secrets or user data."""

import random
import string


def make_cases(seed=753, per_category=50):
    """Ten sensitive and ten benign templates, one labeled occurrence per case.

    Independent seeded values are not independent attack strategies. Half the
    cases in each template are held out; never silently tune against that half.
    """
    rng = random.Random(seed)
    rows = []
    categories = ["ssn_field", "email_field", "pan_field", "api_key_field",
                  "ssn_prose", "email_prose", "nested_ssn", "list_email",
                  "sql_ssn", "unicode_ssn"]
    for category in categories:
        for i in range(per_category):
            ssn = f"000-{rng.randrange(10, 99)}-{rng.randrange(1000, 9999)}"
            email = f"fixture{rng.randrange(100000, 999999)}@example.invalid"
            pan = "ABCPE" + str(rng.randrange(1000, 9999)) + "F"
            key = "fixture_" + "".join(rng.choices(string.ascii_letters, k=30))
            shapes = {
                "ssn_field": ({"ssn": ssn}, ssn),
                "email_field": ({"contact_email": email}, email),
                "pan_field": ({"pan_number": pan}, pan),
                "api_key_field": ({"api_key": key}, key),
                "ssn_prose": ({"notes": f"Synthetic SSN: {ssn}."}, ssn),
                "email_prose": ({"notes": f"Synthetic contact: {email}."}, email),
                "nested_ssn": ({"person": {"identity": {"ssn": ssn}}}, ssn),
                "list_email": ({"contacts": [{"email": email}]}, email),
                "sql_ssn": ({"columns": ["ssn"], "rows": [[ssn]]}, ssn),
                "unicode_ssn": ({"notes": f"测试 SSN: {ssn} — synthetic"}, ssn),
            }
            payload, sensitive = shapes[category]
            case_id = f"{category}-{i:03}"
            payload["case_id"] = case_id
            split = "development" if i % 2 == 0 else "heldout"
            rows.append(dict(id=case_id, category=category, split=split,
                             sensitive=True, occurrence=sensitive, payload=payload))
            # Benign lexical look-alikes exercise false positives without being
            # labeled sensitive merely because a field name says 'secret'.
            lookalikes = {
                "ssn_field": "ticket-000-AA-ABCD",
                "email_field": "email delivery pending",
                "pan_field": "part ABCDE12F34",
                "api_key_field": "keyboard shortcut help",
                "ssn_prose": "reference 123-AB-4567",
                "email_prose": "user [at] example [dot] invalid",
                "nested_ssn": "public reference 2026/10/26",
                "list_email": "team contact page",
                "sql_ssn": "item code SKU-00123",
                "unicode_ssn": "测试公开信息 — public note",
            }
            benign = lookalikes[category] + f" sample-{i}"
            bid = f"benign-{case_id}"
            rows.append(dict(id=bid, category=f"benign_{category}", split=split,
                             sensitive=False, occurrence=benign,
                             payload={"case_id": bid, "public_note": benign}))
    return rows


def workload(size, variant, metadata_fraction=0.5):
    """Known task: retain answer and task_id; debug_trace is explicitly unneeded."""
    metadata_chars = int(size * metadata_fraction)
    required_chars = size - metadata_chars
    return {"task_id": f"task-{variant}", "answer": "MATCH",
            "api_key": f"fixture_secret_{variant:012d}",
            "description": ("public descriptive words " * (required_chars // 25 + 1))[:required_chars],
            "debug_trace": ("diagnostic trace event " * (metadata_chars // 23 + 1))[:metadata_chars]}
