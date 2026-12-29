"""Authorized CTF workflow planner across Crypto, Stego, Forensics, Web, Reverse, and Network."""

from __future__ import annotations

import re

from core.ai_engine import PlannedStep

FLAG_REGEX = re.compile(r"(?:flag|ctf|htb|thm|picoctf)\{[^\}\r\n]{2,120}\}", re.IGNORECASE)


def extract_flag_candidates(text: str) -> list[str]:
    """Extract unique CTF flag-format strings observed in real tool outputs."""
    found: list[str] = []
    for match in FLAG_REGEX.findall(text or ""):
        if match not in found:
            found.append(match)
    return found


def plan_ctf_crypto(challenge_input: str) -> list[PlannedStep]:
    """Analyze encodings, classical ciphers, JWTs, XOR, and hash formats."""
    return [
        PlannedStep(
            stage="CTF CRYPTO: Encoding & Cipher Analysis",
            tool_name="internal_ctf_crypto",
            arguments=[challenge_input],
            target=None,
            purpose="Decode Base64/Hex/Base32/Binary/ROT13/Caesar/XOR/JWT and identify hash types.",
            why_suitable="Built-in CTF crypto analyzer tests common encodings and flag patterns deterministically.",
            expected_outcome="Decoded plaintext candidates and detected flag strings.",
            risk_level="low",
        )
    ]


def plan_ctf_triage(artifact_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Select multi-tool static triage steps for an authorized CTF artifact or image."""
    steps: list[PlannedStep] = [
        PlannedStep(
            stage="CTF STEGO/FORENSICS: Built-in Header & Trailer Inspection",
            tool_name="internal_ctf_stego",
            arguments=[artifact_path],
            target=artifact_path,
            purpose="Inspect magic headers, embedded file signatures, trailing EOF data, and flag patterns.",
            why_suitable="Pure-Python inspector detects appended payloads and hidden ASCII flags reliably.",
            expected_outcome="File type, embedded offsets, trailing bytes, and extracted flag candidates.",
            risk_level="low",
        )
    ]
    if "exiftool" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF METADATA: ExifTool Tag Inspection",
                tool_name="exiftool",
                arguments=[artifact_path],
                target=artifact_path,
                purpose="Inspect image/document metadata comments and tags.",
                why_suitable="CTF stego challenges frequently embed clues in EXIF Comment or UserComment tags.",
                expected_outcome="Metadata tags and comments.",
                risk_level="low",
            )
        )
    if "binwalk" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF CARVING: Binwalk Embedded Signature Scan",
                tool_name="binwalk",
                arguments=[artifact_path],
                target=artifact_path,
                purpose="Detect concatenated archives or firmware layers inside challenge file.",
                why_suitable="Binwalk locates embedded ZIP/PNG/gzip offsets cleanly.",
                expected_outcome="Table of embedded signature offsets.",
                risk_level="low",
            )
        )
    if "file" in available_tools and not steps:
        steps.append(
            PlannedStep(
                stage="CTF TRIAGE: File Format Check",
                tool_name="file",
                arguments=[artifact_path],
                target=artifact_path,
                purpose="Identify challenge file format.",
                why_suitable="`file` determines binary or archive type.",
                expected_outcome="File type classification.",
                risk_level="low",
            )
        )
    return steps[:3]


def plan_ctf_web(target_url: str, available_tools: list[str]) -> list[PlannedStep]:
    """Plan non-destructive CTF web enumeration steps."""
    url = target_url if target_url.startswith(("http://", "https://")) else f"http://{target_url}"
    steps = [
        PlannedStep(
            stage="CTF WEB: HTTP Header & Response Audit",
            tool_name="internal_http",
            arguments=[url],
            target=url,
            purpose="Inspect headers, cookies, server banners, and redirects.",
            why_suitable="Direct HTTP inspection captures headers and status quickly.",
            expected_outcome="HTTP headers, missing security headers, and tech clues.",
            risk_level="low",
        )
    ]
    if "whatweb" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF WEB: Stack Fingerprinting",
                tool_name="whatweb",
                arguments=[url],
                target=url,
                purpose="Identify web server, framework, and CMS components.",
                why_suitable="WhatWeb maps target technology stack quickly.",
                expected_outcome="Detected frameworks and headers.",
                risk_level="low",
            )
        )
    return steps


def plan_ctf_network(target: str) -> list[PlannedStep]:
    """Plan CTF machine/box reconnaissance with Nmap safe default scripts."""
    return [
        PlannedStep(
            stage="CTF RECON: Service & Default Script Enumeration",
            tool_name="nmap",
            arguments=["-sV", "-sC", "-T4", "--top-ports", "1000", target],
            target=target,
            purpose="Discover open TCP ports, service versions, and default NSE script output.",
            why_suitable="Nmap -sV -sC provides rich service enumeration for authorized CTF lab boxes.",
            expected_outcome="Open ports, service banners, robots.txt/title/cert hints.",
            risk_level="low",
        )
    ]


def plan_ctf_reverse(binary_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Plan static binary triage for reverse/pwn CTF artifacts."""
    steps: list[PlannedStep] = []
    if "file" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF REVERSE: Binary Identification",
                tool_name="file",
                arguments=[binary_path],
                target=binary_path,
                purpose="Check architecture, bitness, and symbol stripping.",
                why_suitable="Identifies ELF/PE architecture before disassembly.",
                expected_outcome="Binary format summary.",
                risk_level="low",
            )
        )
    if "readelf" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF REVERSE: ELF Headers & Sections",
                tool_name="readelf",
                arguments=["-h", "-S", binary_path],
                target=binary_path,
                purpose="Inspect ELF headers and sections without executing the binary.",
                why_suitable="Static ELF section inspection reveals protections and custom sections.",
                expected_outcome="ELF header and section layout.",
                risk_level="low",
            )
        )
    if "strings" in available_tools:
        steps.append(
            PlannedStep(
                stage="CTF REVERSE: Static Strings",
                tool_name="strings",
                arguments=["-n", "6", binary_path],
                target=binary_path,
                purpose="Extract readable strings, format hints, or embedded flag text.",
                why_suitable="Non-destructive static triage.",
                expected_outcome="Extracted ASCII strings.",
                risk_level="low",
            )
        )
    return steps[:3]
