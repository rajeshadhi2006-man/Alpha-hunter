"""Remediation and verification guidance builder."""

from __future__ import annotations


def enrich_remediation(title: str, service: str = "", existing_remediation: str = "") -> tuple[str, str]:
    """Provide concrete remediation and verification steps if not already supplied."""
    if existing_remediation.strip():
        return existing_remediation.strip(), "Re-run the corresponding read-only verification check after applying fixes."

    lower = f"{title} {service}".lower()
    if "header" in lower or "csp" in lower or "hsts" in lower or "x-frame" in lower:
        return (
            "Configure the web server or reverse proxy to emit Content-Security-Policy, "
            "Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy headers.",
            "Inspect response headers using `internal_http` or `curl -I` and confirm all baseline security headers are present.",
        )
    if "cleartext" in lower or "telnet" in lower or "ftp" in lower or "http without" in lower:
        return (
            "Disable cleartext administrative/transport services and enforce encrypted alternatives (SSH, SFTP, TLS 1.2+).",
            "Re-scan the target port list and verify cleartext ports are closed and TLS endpoints negotiate strong ciphers.",
        )
    if "brute" in lower or "failed auth" in lower or "ssh" in lower:
        return (
            "Enforce key-based authentication, disable root password login, and enable rate limiting / fail2ban.",
            "Review authentication logs to verify failed login bursts are blocked and SSH rejects password logins.",
        )
    return (
        "Review exposed surface, apply least-privilege configuration, and patch affected components from vendor repositories.",
        "Re-run targeted read-only verification against the remediated service to confirm the issue is resolved.",
    )
