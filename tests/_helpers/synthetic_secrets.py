"""Realistic-looking but fake credentials for the sanitizing tests.

The tests need strings with the SHAPE of real credentials (an AWS key id, an `sk-` API key, a GitHub token, a JWT) to prove they are masked. They are assembled
at run time from fragments, so no source line contains a complete credential-shaped literal and repository secret scanners (push protection, gitleaks) keep
working without an allowlist. None of these values is, or ever was, a real credential.
"""

AWS_KEY_ID = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
API_KEY = "sk" + "-live-" + "9f8e7d6c5b4a39281706"
GITHUB_TOKEN = "gh" + "p_" + "a" * 20 + "1111"
JWT = ".".join(["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxMjM0In0", "c2lnbmF0dXJl"])
SHORT_PASSWORD = "hunter2"
