"""Evidence-based vulnerability finding synthesizer and classifier."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from analysis.cve_intelligence import CVEIntelligenceClient
from analysis.evidence import EvidenceBundle
from analysis.remediation import enrich_remediation
from analysis.severity import normalize_severity, severity_from_cvss, sort_findings_by_severity
from core.ai_engine import EvidenceAnalysisResult


class FindingEngine:
    """Produces strictly evidence-backed vulnerability records without banner-only guessing."""

    CLEARTEXT_PORTS = {"21": "ftp", "23": "telnet", "80": "http", "110": "pop3", "143": "imap"}

    def __init__(self, cve_client: CVEIntelligenceClient | None = None) -> None:
        self.cve_client = cve_client or CVEIntelligenceClient()

    def build_findings(
        self,
        evidence: EvidenceBundle,
        ai_analysis: EvidenceAnalysisResult | None = None,
        verify_cves_online: bool = True,
    ) -> list[dict[str, Any]]:
        """Synthesize deterministic + AI-interpreted findings strictly grounded in real output."""
        if not evidence.executed:
            return []

        findings: list[dict[str, Any]] = []
        now = datetime.now(timezone.utc).isoformat()
        parsed = evidence.parsed
        tool = evidence.tool_name
        host = evidence.target or ""

        # 1. Deterministic evidence extractors per tool
        if tool == "nmap":
            for port_info in parsed.get("open_ports", []):
                port = str(port_info.get("port", ""))
                proto = str(port_info.get("protocol", "tcp"))
                svc = str(port_info.get("service", "unknown"))
                ver = str(port_info.get("version", "")).strip()
                banner_line = f"{port}/{proto} open {svc} {ver}".strip()

                if port in self.CLEARTEXT_PORTS and svc in {"telnet", "ftp", "http"}:
                    rem, ver_steps = enrich_remediation(f"Cleartext {svc}", svc)
                    findings.append(
                        {
                            "title": f"Cleartext Protocol Service Exposed ({svc.upper()})",
                            "target_host": host,
                            "affected_service": svc,
                            "port": f"{port}/{proto}",
                            "evidence": banner_line,
                            "cve": "",
                            "cvss_score": "",
                            "severity": "MEDIUM" if svc in {"telnet", "ftp"} else "LOW",
                            "confidence": "High",
                            "classification": "Potential vulnerability",
                            "technical_explanation": (
                                f"Port {port}/{proto} is open and identified as {svc} ({ver or 'no version banner'}). "
                                "Cleartext protocols expose credentials and session data to network interception."
                            ),
                            "potential_impact": "Credential disclosure or session interception on untrusted networks.",
                            "attack_surface": f"Network port {port}/{proto} on {host}",
                            "false_positive_notes": "Verify whether the service is restricted to an isolated management VLAN or redirects to TLS.",
                            "remediation": rem,
                            "verification_steps": ver_steps,
                            "source_reference": "Observed Nmap port/service scan output",
                            "retrieved_at": now,
                        }
                    )
                else:
                    findings.append(
                        {
                            "title": f"Open Service Observed: {svc} ({port}/{proto})",
                            "target_host": host,
                            "affected_service": f"{svc} {ver}".strip(),
                            "port": f"{port}/{proto}",
                            "evidence": banner_line,
                            "cve": "",
                            "cvss_score": "",
                            "severity": "INFORMATIONAL",
                            "confidence": "High",
                            "classification": "Informational observation",
                            "technical_explanation": (
                                f"Service {svc} is reachable on {port}/{proto}. Banner/software name alone does not confirm a vulnerability."
                            ),
                            "potential_impact": "Expands reachable attack surface if unintended.",
                            "attack_surface": f"Network port {port}/{proto} on {host}",
                            "false_positive_notes": "Confirm whether this port is intentionally exposed for authorized services.",
                            "remediation": "Restrict network access via firewall rules to authorized source IPs only.",
                            "verification_steps": f"Verify firewall rules and re-check {port}/{proto} reachability.",
                            "source_reference": "Observed Nmap port/service scan output",
                            "retrieved_at": now,
                        }
                    )

        elif tool == "internal_http":
            missing = parsed.get("missing_security_headers", [])
            if missing:
                rem, ver_steps = enrich_remediation("Missing HTTP Security Headers", "http")
                findings.append(
                    {
                        "title": "Missing HTTP Security Response Headers",
                        "target_host": parsed.get("url", host),
                        "affected_service": "http/https",
                        "port": "443/tcp" if parsed.get("uses_https") else "80/tcp",
                        "evidence": f"Missing headers: {', '.join(missing)}",
                        "cve": "",
                        "cvss_score": "",
                        "severity": "MEDIUM" if "content-security-policy" in missing else "LOW",
                        "confidence": "High",
                        "classification": "Confirmed vulnerability",
                        "technical_explanation": (
                            "Direct HTTP inspection confirmed the server response omits defense-in-depth headers: "
                            + ", ".join(missing)
                        ),
                        "potential_impact": "Increased exposure to clickjacking, MIME sniffing, or client-side script injection.",
                        "attack_surface": parsed.get("url", host),
                        "false_positive_notes": "Verify whether headers are stripped by an upstream testing proxy.",
                        "remediation": rem,
                        "verification_steps": ver_steps,
                        "source_reference": "Direct HTTP response header observation (internal_http)",
                        "retrieved_at": now,
                    }
                )
            disclosed = parsed.get("information_disclosure_headers", {})
            if disclosed:
                findings.append(
                    {
                        "title": "HTTP Server Version / Technology Header Disclosure",
                        "target_host": parsed.get("url", host),
                        "affected_service": "http",
                        "port": "443/tcp" if parsed.get("uses_https") else "80/tcp",
                        "evidence": ", ".join(f"{k}: {v}" for k, v in disclosed.items()),
                        "cve": "",
                        "cvss_score": "",
                        "severity": "INFORMATIONAL",
                        "confidence": "High",
                        "classification": "Informational observation",
                        "technical_explanation": "Server response exposes implementation metadata headers.",
                        "potential_impact": "Assists reconnaissance by identifying server technology.",
                        "attack_surface": parsed.get("url", host),
                        "false_positive_notes": "Header disclosure alone does not confirm an exploitable vulnerability.",
                        "remediation": "Suppress verbose Server / X-Powered-By headers in server configuration.",
                        "verification_steps": "Re-request HTTP headers and confirm banners are minimized.",
                        "source_reference": "Direct HTTP response header observation (internal_http)",
                        "retrieved_at": now,
                    }
                )

        elif tool == "internal_log_parser":
            failed_count = int(parsed.get("failed_auth_count", 0))
            if failed_count >= 5:
                rem, ver_steps = enrich_remediation("Repeated failed authentication attempts", "auth")
                findings.append(
                    {
                        "title": f"Suspicious Failed Authentication Activity ({failed_count} events)",
                        "target_host": parsed.get("file", host),
                        "affected_service": "authentication",
                        "port": "-",
                        "evidence": "\n".join(parsed.get("sample_failed_events", [])[:5]),
                        "cve": "",
                        "cvss_score": "",
                        "severity": "HIGH" if failed_count >= 20 else "MEDIUM",
                        "confidence": "High",
                        "classification": "Confirmed vulnerability" if failed_count >= 20 else "Potential vulnerability",
                        "technical_explanation": (
                            f"Log parser detected {failed_count} failed authentication entries. "
                            f"Top source IPs: {parsed.get('top_source_ips', [])}"
                        ),
                        "potential_impact": "Indicates password spraying, brute-force attempts, or unauthorized access probing.",
                        "attack_surface": "Authentication endpoints / SSH",
                        "false_positive_notes": "Check if failed attempts originated from authorized monitoring or misconfigured service accounts.",
                        "remediation": rem,
                        "verification_steps": ver_steps,
                        "source_reference": f"Local log analysis ({parsed.get('file', host)})",
                        "retrieved_at": now,
                    }
                )

        elif tool == "internal_netinfo":
            subnets = parsed.get("connected_subnets", [])
            gateways = parsed.get("default_gateways", [])
            ifaces = parsed.get("interfaces", [])
            listening = parsed.get("listening_ports", [])
            findings.append(
                {
                    "title": f"Local Network Configuration Observed ({len(ifaces)} interface(s))",
                    "target_host": parsed.get("hostname", host or "local-system"),
                    "affected_service": "network-interfaces",
                    "port": f"{len(listening)} listening" if listening else "-",
                    "evidence": (
                        f"Subnets: {', '.join(subnets) or 'None detected'}\n"
                        f"Gateways: {', '.join(gateways) or 'None detected'}\n"
                        f"Wi-Fi Status: {parsed.get('wifi_status', 'N/A')}\n"
                        f"Active connections: {', '.join(parsed.get('active_connections', [])) or 'N/A'}"
                    ),
                    "cve": "",
                    "cvss_score": "",
                    "severity": "INFORMATIONAL",
                    "confidence": "High",
                    "classification": "Informational observation",
                    "technical_explanation": "Enumerated local host network interfaces, connected IPv4 subnets, default gateways, and listening sockets.",
                    "potential_impact": "Identifies reachable LAN subnets and locally bound listening services.",
                    "attack_surface": ", ".join(subnets) or "Local host",
                    "false_positive_notes": "Informational host configuration inventory.",
                    "remediation": "Ensure only required services bind to non-loopback interfaces (0.0.0.0).",
                    "verification_steps": "Verify active sockets using `ss -tuln` on Kali Linux.",
                    "source_reference": "Local host network inspection (internal_netinfo)",
                    "retrieved_at": now,
                }
            )

        elif tool == "internal_ctf_crypto":
            flags = parsed.get("flags_detected", [])
            decs = parsed.get("decodings", {})
            caesar = parsed.get("caesar_candidates", [])
            xor_hits = parsed.get("xor_candidates", [])
            rep_xor = parsed.get("repeating_xor_candidates", [])
            rsa_info = parsed.get("rsa_analysis", {})
            blk_diag = parsed.get("block_diagnostics", {})
            hashes = parsed.get("hash_types", [])
            if flags or decs or caesar or xor_hits or rep_xor or rsa_info or blk_diag or hashes:
                findings.append(
                    {
                        "title": (
                            f"CTF Flag Pattern Decoded ({', '.join(flags[:2])})"
                            if flags
                            else "CTF Cryptanalysis & Block Diagnostics Result"
                        ),
                        "target_host": host or "ctf-crypto",
                        "affected_service": "ctf-crypto",
                        "port": "-",
                        "evidence": (
                            f"Flags: {flags or 'None'}\n"
                            f"Hash Types: {hashes or 'None'}\n"
                            f"Decodings: {decs}\n"
                            f"Caesar Top: {caesar[:2]}\n"
                            f"XOR Top: {xor_hits[:2]}\n"
                            f"Repeating XOR: {rep_xor[:2]}\n"
                            f"RSA Analysis: {rsa_info or 'N/A'}\n"
                            f"Block Diagnostics: {blk_diag or 'N/A'}"
                        ),
                        "cve": "",
                        "cvss_score": "",
                        "severity": "INFORMATIONAL",
                        "confidence": "High",
                        "classification": "Informational observation",
                        "technical_explanation": "Ran multi-layer decoding, XOR/RSA cryptanalysis, and block/entropy diagnostics.",
                        "potential_impact": "Reveals decoded CTF plaintext, weak cipher parameters, or block/entropy characteristics.",
                        "attack_surface": "CTF Crypto Challenge",
                        "false_positive_notes": "High-entropy block ciphertexts without key/IV/source code cannot be inverted without challenge parameters.",
                        "remediation": "Informational CTF puzzle analysis.",
                        "verification_steps": "Inspect challenge source/script for key, IV, or padding oracle if ciphertext is high-entropy.",
                        "source_reference": "Built-in CTF Crypto Analyzer (internal_ctf_crypto)",
                        "retrieved_at": now,
                    }
                )

        elif tool == "internal_ctf_stego":
            flags = parsed.get("flags_detected", [])
            embedded = parsed.get("embedded_signatures", [])
            trailing = parsed.get("trailing_data_after_eof", "")
            findings.append(
                {
                    "title": (
                        f"CTF Stego Flag / Artifact Found ({', '.join(flags[:2])})"
                        if flags
                        else f"CTF Artifact Triage ({parsed.get('header_type', 'File')})"
                    ),
                    "target_host": parsed.get("file", host),
                    "affected_service": "ctf-stego",
                    "port": "-",
                    "evidence": (
                        f"Header: {parsed.get('header_type')}\n"
                        f"Embedded Signatures: {embedded or 'None'}\n"
                        f"Trailing EOF Data: {trailing or 'None'}\n"
                        f"Flags: {flags or 'None'}"
                    ),
                    "cve": "",
                    "cvss_score": "",
                    "severity": "INFORMATIONAL",
                    "confidence": "High",
                    "classification": "Informational observation",
                    "technical_explanation": "Inspected file magic bytes, embedded signatures, trailing data, and strings.",
                    "potential_impact": "Highlights hidden appended payloads or embedded CTF clues.",
                    "attack_surface": parsed.get("file", host),
                    "false_positive_notes": "Inspect embedded offsets with binwalk/exiftool if encrypted.",
                    "remediation": "Informational CTF steganography/forensics triage.",
                    "verification_steps": "Verify extracted strings or embedded files with binwalk/exiftool.",
                    "source_reference": "Built-in CTF Stego Analyzer (internal_ctf_stego)",
                    "retrieved_at": now,
                }
            )

        elif tool == "nuclei":
            for match in parsed.get("matches", []):
                if "name" not in match:
                    continue
                sev = normalize_severity(match.get("severity"))
                findings.append(
                    {
                        "title": match["name"],
                        "target_host": match.get("matched_at", host),
                        "affected_service": "web/network",
                        "port": "-",
                        "evidence": f"Template {match.get('template_id')} matched at {match.get('matched_at')}",
                        "cve": "",
                        "cvss_score": "",
                        "severity": sev,
                        "confidence": "High",
                        "classification": "Confirmed vulnerability" if sev in {"CRITICAL", "HIGH", "MEDIUM"} else "Informational observation",
                        "technical_explanation": match.get("description") or "Confirmed by Nuclei template match.",
                        "potential_impact": "Depends on matched vulnerability template; review evidence before remediation.",
                        "attack_surface": match.get("matched_at", host),
                        "false_positive_notes": "Validate template match manually against target behavior.",
                        "remediation": "Follow vendor patch or configuration guidance referenced by the Nuclei template.",
                        "verification_steps": f"Re-run template {match.get('template_id')} after patching.",
                        "source_reference": ", ".join(match.get("reference") or []) or "Nuclei template output",
                        "retrieved_at": now,
                    }
                )

        # 2. Merge AI findings (filtering out ungrounded banner-only CVE claims)
        if ai_analysis:
            existing_titles = {f["title"].lower() for f in findings}
            for af in ai_analysis.findings:
                if af.title.lower() in existing_titles:
                    continue
                cve_id = (af.cve or "").strip().upper()
                cvss_score = af.cvss_score
                sev = normalize_severity(af.severity)
                source_ref = f"Tool output analysis ({tool})"
                retrieved_at = now

                if cve_id and self.cve_client.is_valid_cve_id(cve_id):
                    if verify_cves_online:
                        rec = self.cve_client.lookup_cve(cve_id)
                        if rec:
                            cvss_score = rec.cvss_score or cvss_score
                            sev = severity_from_cvss(cvss_score) if cvss_score else sev
                            source_ref = rec.source_reference
                            retrieved_at = rec.retrieved_at
                        else:
                            # Do not keep unverified CVE claims
                            cve_id = ""
                else:
                    cve_id = ""

                rem, ver_steps = enrich_remediation(af.title, af.affected_service, af.remediation)
                findings.append(
                    {
                        "title": af.title,
                        "target_host": af.target_host or host,
                        "affected_service": af.affected_service,
                        "port": af.port,
                        "evidence": af.evidence or evidence.raw_stdout_excerpt[:300],
                        "cve": cve_id,
                        "cvss_score": cvss_score,
                        "severity": sev,
                        "confidence": af.confidence,
                        "classification": af.classification,
                        "technical_explanation": af.technical_explanation,
                        "potential_impact": af.potential_impact,
                        "attack_surface": af.attack_surface or host,
                        "false_positive_notes": af.false_positive_notes or "Verify against live target state.",
                        "remediation": rem,
                        "verification_steps": af.verification_steps or ver_steps,
                        "source_reference": source_ref,
                        "retrieved_at": retrieved_at,
                    }
                )

        return sort_findings_by_severity(findings)
