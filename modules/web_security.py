"""Web security assessment workflows."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_web_assessment(target_url: str, available_tools: list[str]) -> list[PlannedStep]:
    """Build non-destructive web header and stack assessment steps."""
    url = target_url if target_url.startswith(("http://", "https://")) else f"http://{target_url}"
    steps = [
        PlannedStep(
            stage="STAGE 3: HTTP Security Header Inspection",
            tool_name="internal_http",
            arguments=[url],
            target=url,
            purpose="Evaluate HTTP security headers, TLS usage, and information disclosure.",
            why_suitable="Direct HTTP inspection accurately checks CSP, HSTS, XFO, and server headers.",
            expected_outcome="Structured security header audit.",
            risk_level="low",
        )
    ]
    if "whatweb" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 4: Web Stack Fingerprinting",
                tool_name="whatweb",
                arguments=[url],
                target=url,
                purpose="Identify web frameworks and server technologies.",
                why_suitable="WhatWeb maps client/server technologies cleanly.",
                expected_outcome="Technology stack indicators.",
                risk_level="low",
            )
        )
    return steps
