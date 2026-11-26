"""#14: a field named for Aadhaar is masked even when its value fails the Verhoeff checksum (the value detector only takes valid numbers).

Found in a live session: `"aadhaar_number": "2345 6789 0123"` reached the model in plaintext.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from veilgate.config.policy_loader import PolicyLoader
from veilgate.services.minimizer_service import MinimizerService
from veilgate.services.models import SessionContext, ToolRef


def minimize(payload: dict[str, object]) -> tuple[dict[str, object], AsyncMock]:
    tokenizer = MagicMock()
    tokenizer.tokenize = AsyncMock(return_value="<vg:AADHAAR:ABC123>")
    service = MinimizerService(tokenizer, MagicMock(), PolicyLoader().load())
    result = asyncio.run(service.minimize(payload, ToolRef.parse("crm.get_customer"), SessionContext(session_id="s"), "event"))
    assert isinstance(result.structured_content, dict)
    return result.structured_content, tokenizer.tokenize


@pytest.mark.parametrize("key", ["aadhaar_number", "aadhaar", "AadhaarNo", "customer_aadhar", "aadhaar-id"])
def test_an_aadhaar_field_is_masked_even_when_the_checksum_fails(key: str) -> None:
    content, tokenize = minimize({"customer_id": "C-1001", key: "2345 6789 0123"})
    assert content[key] == "<vg:AADHAAR:ABC123>"
    assert tokenize.await_args is not None and tokenize.await_args.kwargs["token_type"] == "AADHAAR"


def test_other_fields_are_left_alone() -> None:
    content, tokenize = minimize({"customer_id": "C-1001", "notes": "Verified client KYC"})
    assert content == {"customer_id": "C-1001", "notes": "Verified client KYC"}
    tokenize.assert_not_awaited()
