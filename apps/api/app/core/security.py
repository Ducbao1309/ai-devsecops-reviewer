"""GitHub webhook HMAC-SHA256 verification helpers."""

import hashlib
import hmac


def compute_github_signature(payload_body: bytes, secret: str) -> str:
    """Compute X-Hub-Signature-256 header value for a webhook payload."""
    digest = hmac.new(
        secret.encode("utf-8"),
        msg=payload_body,
        digestmod=hashlib.sha256,
    ).hexdigest()
    return f"sha256={digest}"


def verify_github_signature(
    payload_body: bytes,
    signature_header: str | None,
    secret: str,
) -> bool:
    """Verify GitHub X-Hub-Signature-256 header using constant-time comparison."""
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = compute_github_signature(payload_body, secret)
    return hmac.compare_digest(expected, signature_header.strip())
