"""Find secrets inside free text and raw file content, as spans to be tokenized.

Two sources:
  * our own rules for what a single-value pattern cannot express: whole private key blocks, JWTs, card numbers written with
    spaces or dashes, and account or routing numbers named by the words before them;
  * a chosen set of detect-secrets detectors. Only their patterns are used, so nothing is verified over the network and the
    noisy entropy, keyword and IP detectors stay off. The span is taken from the match, because several of those patterns
    capture only a prefix, and is extended to the end of the token, because some stop at a fixed length. They run after
    our own detectors, which keep their more specific token types.
"""

import re
from dataclasses import dataclass

from detect_secrets.plugins.aws import AWSKeyDetector
from detect_secrets.plugins.azure_storage_key import AzureStorageKeyDetector
from detect_secrets.plugins.base import RegexBasedDetector
from detect_secrets.plugins.basic_auth import BasicAuthDetector
from detect_secrets.plugins.discord import DiscordBotTokenDetector
from detect_secrets.plugins.github_token import GitHubTokenDetector
from detect_secrets.plugins.gitlab_token import GitLabTokenDetector
from detect_secrets.plugins.jwt import JwtTokenDetector
from detect_secrets.plugins.npm import NpmDetector
from detect_secrets.plugins.openai import OpenAIDetector
from detect_secrets.plugins.pypi_token import PypiTokenDetector
from detect_secrets.plugins.sendgrid import SendGridDetector
from detect_secrets.plugins.slack import SlackDetector
from detect_secrets.plugins.square_oauth import SquareOAuthDetector
from detect_secrets.plugins.stripe import StripeDetector
from detect_secrets.plugins.telegram_token import TelegramBotTokenDetector
from detect_secrets.plugins.twilio import TwilioKeyDetector

from veilgate.config.policy_models import SensitivityClass, SinkMacro
from veilgate.engines.operators import evaluate_operator


@dataclass(frozen=True)
class SecretSpan:
    """One secret found in a text: where it is and how it must be tokenized."""

    start: int
    end: int
    token_type: str
    sensitivity: SensitivityClass
    sinks: SinkMacro
    reason: str


# A block without its END line is masked to the end of the text: a truncated key is still a key.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|\Z)", re.DOTALL
)
_JWT = re.compile(r"(?<![\w-])eyJ[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+(?:\.[A-Za-z0-9_.+/=-]*[A-Za-z0-9_+/=-])?")
_SEPARATED_DIGITS = re.compile(r"(?<![\w-])\d(?:[ -]?\d){12,18}(?![\w-])")
_CARD_NUMBER = re.compile(r"(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13}|3(?:0[0-5]|[68]\d)\d{11}|6(?:011|5\d{2})\d{12})")
_AWS_SECRET_BY_LABEL = re.compile(
    r"""aws_?secret_?(?:access_?)?key["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9/+]{30,})""", re.IGNORECASE
)
_TOKEN_TAIL = re.compile(r"[A-Za-z0-9_-]*")
_ACCOUNT_BY_CONTEXT = re.compile(
    r"(?<![A-Za-z])(?:account|acct|a/c)(?:[ \t_]*(?:number|num|no\.?|#))?[ \t]*[:=#]?[ \t]*(\d{8,18})(?![\w-])", re.IGNORECASE
)
_ROUTING_BY_CONTEXT = re.compile(
    r"(?<![A-Za-z])routing(?:[ \t_]*(?:number|num|no\.?|#))?[ \t]*[:=#]?[ \t]*(\d{9})(?![\w-])", re.IGNORECASE
)

_LIBRARY_DETECTORS: tuple[RegexBasedDetector, ...] = (
    AWSKeyDetector(), AzureStorageKeyDetector(), BasicAuthDetector(), DiscordBotTokenDetector(), GitHubTokenDetector(),
    GitLabTokenDetector(), NpmDetector(), OpenAIDetector(), PypiTokenDetector(), SendGridDetector(), SlackDetector(),
    SquareOAuthDetector(), StripeDetector(), TelegramBotTokenDetector(), TwilioKeyDetector(),
)
# In these the whole match includes surrounding text (a URL, a "password = " prefix) and the capture group is the secret itself.
_SECRET_IS_THE_LAST_GROUP = (AWSKeyDetector, BasicAuthDetector)


def _secret(start: int, end: int, token_type: str, reason: str) -> SecretSpan:
    return SecretSpan(start, end, token_type, SensitivityClass.SECRET, SinkMacro.NONE, reason)


def find_private_keys(text: str) -> list[SecretSpan]:
    """Whole private key blocks. Run before any line-based rule, which would otherwise mask only the first line."""
    if "PRIVATE KEY" not in text:
        return []
    return [_secret(m.start(), m.end(), "PRIVATE_KEY", "private_key_block") for m in _PRIVATE_KEY_BLOCK.finditer(text)]


def find_secrets(text: str) -> list[SecretSpan]:
    """JWTs, labelled AWS secret keys, spaced card numbers and context-named financial numbers: our own rules, run before the value detectors."""
    spans: list[SecretSpan] = []
    if "eyJ" in text:
        for m in _JWT.finditer(text):
            if JwtTokenDetector.is_formally_valid(".".join(m.group(0).split(".")[:2])):
                spans.append(_secret(m.start(), m.end(), "JWT", "jwt"))

    spans.extend(_secret(m.start(1), m.end(1), "API_KEY", "aws_secret_by_label") for m in _AWS_SECRET_BY_LABEL.finditer(text))

    for pattern, token_type in ((_ROUTING_BY_CONTEXT, "BANK_ROUTING"), (_ACCOUNT_BY_CONTEXT, "BANK_ACCOUNT")):
        for m in pattern.finditer(text):
            spans.append(SecretSpan(m.start(1), m.end(1), token_type, SensitivityClass.PII_HIGH, SinkMacro.TRUSTED_READ, "named_by_context"))

    for m in _SEPARATED_DIGITS.finditer(text):
        digits = m.group(0).replace(" ", "").replace("-", "")
        if digits != m.group(0) and _CARD_NUMBER.fullmatch(digits) and evaluate_operator("luhn_checksum", digits):
            spans.append(SecretSpan(m.start(), m.end(), "CREDIT_CARD", SensitivityClass.PII_HIGH, SinkMacro.NONE, "separated_card_number"))

    return spans


def find_library_secrets(text: str) -> list[SecretSpan]:
    """Secrets matched by the detect-secrets patterns."""
    spans: list[SecretSpan] = []
    for detector in _LIBRARY_DETECTORS:
        for pattern in detector.denylist:
            for m in pattern.finditer(text):
                group = pattern.groups if isinstance(detector, _SECRET_IS_THE_LAST_GROUP) else 0
                if m.group(group):
                    end = m.end(group)
                    tail = _TOKEN_TAIL.match(text, end) if text[end - 1].isalnum() else None
                    spans.append(_secret(m.start(group), tail.end() if tail else end, "API_KEY", f"detect_secrets_{type(detector).__name__}"))
    return spans
