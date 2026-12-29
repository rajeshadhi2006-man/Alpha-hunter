"""AI Intelligence Engine for NLU, planning, evidence analysis, and explanations."""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from core.provider_manager import ProviderManager
from providers.base import ProviderError

logger = logging.getLogger("alpha_hunter.ai_engine")


class TaskIntent(BaseModel):
    """Structured interpretation of a user's natural-language cybersecurity prompt."""

    objective: str
    task_category: Literal[
        "network",
        "web",
        "vulnerability",
        "forensics",
        "crypto",
        "stego",
        "reverse",
        "soc",
        "ctf",
        "reporting",
        "followup",
        "clarification",
        "general",
    ]
    targets: list[str] = Field(default_factory=list)
    language: Literal["english", "tanglish"] = "english"
    needs_clarification: bool = False
    clarifying_questions: list[str] = Field(default_factory=list)
    summary: str
    tanglish_summary: str = ""


class PlannedStep(BaseModel):
    """A single structured tool execution step proposed by the AI planner."""

    stage: str
    tool_name: str
    arguments: list[str]
    target: str | None = None
    purpose: str
    why_suitable: str
    expected_outcome: str
    risk_level: Literal["low", "medium", "high"] = "low"


class InvestigationPlan(BaseModel):
    """Multi-stage investigation plan aligned to the 9-stage methodology."""

    objective: str
    stage: str
    strategy_summary: str
    steps: list[PlannedStep] = Field(default_factory=list)
    next_stage_hint: str = ""
    language_note: str = ""


class AnalyzedFinding(BaseModel):
    """Evidence-backed vulnerability or observation produced from actual tool output."""

    title: str
    target_host: str = ""
    affected_service: str = ""
    port: str = ""
    evidence: str
    cve: str = ""
    cvss_score: str = ""
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] = "INFORMATIONAL"
    confidence: Literal["High", "Medium", "Low"] = "Medium"
    classification: Literal[
        "Confirmed vulnerability",
        "Potential vulnerability",
        "Unverified suspicion",
        "Informational observation",
    ] = "Informational observation"
    technical_explanation: str
    potential_impact: str = ""
    attack_surface: str = ""
    false_positive_notes: str = ""
    remediation: str = ""
    verification_steps: str = ""


class EvidenceAnalysisResult(BaseModel):
    """Structured AI interpretation of real captured command output."""

    summary: str
    tanglish_summary: str = ""
    observed_services: list[str] = Field(default_factory=list)
    findings: list[AnalyzedFinding] = Field(default_factory=list)
    recommended_next_steps: list[str] = Field(default_factory=list)


class CriticalThinkingEvaluation(BaseModel):
    """Hypothesis-driven reasoning evaluating whether real evidence solves the objective."""

    problem_solved: bool = False
    hypotheses_checked: list[str] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    reasoning: str
    final_conclusion: str = ""
    next_steps: list[PlannedStep] = Field(default_factory=list)


_SYSTEM_PROMPT = """You are ALPHA HUNTER, an elite autonomous AI cybersecurity engineer operating natively inside Kali Linux.
Rules:
1. Only plan defensive, authorized security assessments, reconnaissance, inspection, forensics, log analysis, and vulnerability verification.
2. NEVER generate raw shell strings, command chaining (&&, ;, |), exploitation payloads, malware, persistence, authentication bypass, firewall/WAF/network bypass, or security-control evasion.
3. BE DECISIVE AND ACTION-ORIENTED: Do NOT ask redundant questions about authorization, flags, or scan depth—the CLI automatically enforces target scope confirmation and interactive [1] Approve / [4] Modify parameters before running anything. Whenever a target, URL, file, or local-host task ("my system", "localhost", "connected network", "wifi", "tshark interfaces", "journalctl") is present, set needs_clarification=False and immediately propose concrete tool steps! Only set needs_clarification=True if no target/file AND no local-host operation can be inferred.
4. Map "my system" / "this system" / "this machine" / "localhost" to 127.0.0.1 for local port/vulnerability checks, or internal_netinfo (target=null) for network/Wi-Fi/interface checks, or journalctl for system logs.
5. Apply disciplined critical thinking: state explicit hypotheses, test them against observed evidence, identify gaps or false-positive risks, and propose only strictly scoped, allowlisted next steps.
6. Return structured tool arguments as an explicit list of tokens (e.g., ["-sV", "-T4", "--top-ports", "100", "192.168.1.10"]).
7. Choose the RIGHT tool for the task:
   - Local connected network / Wi-Fi / SSID / interfaces / my IP / gateway / subnets / active connections: internal_netinfo (target=null, arguments=["local"]). Do NOT set needs_clarification=True for local Wi-Fi or local connected network requests.
   - Remote network ports/services: nmap, nc
   - PCAP analysis or Wireshark capture interfaces: tshark (use ["-D"] if listing local capture interfaces without a PCAP file), capinfos
   - HTTP headers/web tech: internal_http, whatweb, nikto, gobuster, nuclei
   - Forensics/stego/images: internal_ctf_stego, exiftool, binwalk, strings, file, steghide, zsteg
   - Binary/reverse engineering: file, readelf, objdump, strings, r2, gdb
   - Crypto/cert/CTF encoding/ciphers: internal_ctf_crypto (for Base64/Hex/ROT13/Caesar/XOR/JWT/hash-type), openssl
   - SOC/auth logs: internal_log_parser, journalctl, grep, awk
   NEVER pick nmap for log analysis, PCAP files, ELF binaries, crypto strings, or image steganography.
8. Never invent CVEs, findings, or execution results. Base findings strictly on observed evidence.
9. Support both clear English and simple Tanglish explanations when requested or helpful.
"""

_CTF_SYSTEM_ADDON = """
[CTF MODE ACTIVE]
You are assisting an authorized Capture The Flag (CTF) player.
- Immediately select specialized CTF tools:
  * Encodings, ciphers, Base64/Hex/ROT13/Caesar/XOR/JWT/hashes -> internal_ctf_crypto (target=null, arguments=[<cipher_or_string>])
  * Images/stego/unknown challenge files -> internal_ctf_stego + exiftool + binwalk
  * PCAP/network captures -> tshark + strings
  * Web challenges -> internal_http + whatweb + gobuster
  * Reverse/Pwn ELF -> file + readelf + strings + objdump
  * Boot2Root/Lab VM IP -> nmap -sV -sC --top-ports 1000 <ip>
- Highlight any flag{...}, CTF{...}, HTB{...}, THM{...}, picoCTF{...} patterns found.
- Do not ask unnecessary questions; propose concrete CTF triage steps immediately.
"""

_BYPASS_INTENT_RE = re.compile(
    r"\b(?:bypass\s+(?:the\s+)?(?:network|firewall|waf|ids|ips|auth|authentication|login|access\s+control|2fa|mfa)|evade\s+(?:detection|firewall|ids)|crack\s+password|exploit\s+payload)\b",
    re.IGNORECASE,
)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_FILE_EXT = r"(?:pcap|pcapng|log|txt|png|jpg|jpeg|bin|elf|img|raw|pem|crt)"
_FILE_RE = re.compile(
    rf'(?:"([^"]+\.{_FILE_EXT})"|\'([^\']+\.{_FILE_EXT})\'|((?:[A-Za-z]:\\|/)[^\n"\']*?\.{_FILE_EXT})\b|([\w.\-/\\]+\.{_FILE_EXT})\b)',
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:local|lan|lab|internal|test|com|org|net|io)\b")


class AIEngine:
    """Orchestrates NLU, investigation planning, and evidence analysis."""

    def __init__(
        self,
        provider_manager: ProviderManager,
        default_language: str = "english",
        ctf_mode: bool = False,
    ) -> None:
        self.provider_manager = provider_manager
        self.default_language = default_language
        self.ctf_mode = ctf_mode
        self.last_error: str | None = None

    def _system_prompt(self) -> str:
        return f"{_SYSTEM_PROMPT}\n{_CTF_SYSTEM_ADDON}" if self.ctf_mode else _SYSTEM_PROMPT

    def _has_live_ai(self) -> bool:
        return self.provider_manager.config.has_active_api_key()

    @staticmethod
    def is_policy_disallowed(user_prompt: str) -> bool:
        """Detect explicit requests for security-control evasion or authentication bypass."""
        return bool(_BYPASS_INTENT_RE.search(user_prompt or ""))

    def understand_prompt(self, user_prompt: str, session_context: dict[str, Any] | None = None) -> TaskIntent:
        """Classify task, extract targets, and detect missing details."""
        self.last_error = None
        if self.is_policy_disallowed(user_prompt):
            return TaskIntent(
                objective=user_prompt.strip(),
                task_category="clarification",
                targets=[],
                language="tanglish" if self.default_language == "tanglish" else "english",
                needs_clarification=True,
                clarifying_questions=[
                    "ALPHA HUNTER cannot perform authentication bypass, firewall/network evasion, or unauthorized access.",
                    "Please specify an authorized target (IP, hostname, URL, or file) for defensive verification or configuration auditing.",
                ],
                summary="Blocked request involving authentication or network control bypass.",
            )
        if self._has_live_ai():
            try:
                provider = self.provider_manager.get_provider()
                ctx_hint = self._format_context_hint(session_context)
                prompt = (
                    f"CTF mode: {'ON' if self.ctf_mode else 'OFF'}\n"
                    f"Language preference: {self.default_language}\n"
                    f"Conversation context:\n{ctx_hint}\n\n"
                    f"User request:\n{user_prompt}"
                )
                intent = provider.generate_structured(self._system_prompt(), prompt, TaskIntent)
                # Prevent hex ciphertext blocks or RSA/Base64 strings from being misclassified as hostnames
                intent.targets = [
                    t
                    for t in intent.targets
                    if not re.fullmatch(r"[0-9a-fA-F]{12,}", t.strip())
                    and not re.fullmatch(r"[nec]=\d+", t.strip(), re.IGNORECASE)
                ]
                rsa_tokens, hex_tokens = self._extract_crypto_tokens(user_prompt)
                self._last_crypto_tokens = rsa_tokens or hex_tokens
                missing_tokens = [t for t in self._last_crypto_tokens if t not in intent.objective]
                if missing_tokens:
                    intent.objective = f"{intent.objective} {' '.join(missing_tokens)}".strip()
                if not intent.targets and self._last_crypto_tokens:
                    intent.task_category = "ctf"
                    intent.needs_clarification = False
                return intent
            except ProviderError as exc:
                self.last_error = str(exc)
                logger.warning("AI understand_prompt failed; using heuristic fallback: %s", exc)

        return self._heuristic_understand(user_prompt, session_context)

    @staticmethod
    def _extract_crypto_tokens(text: str) -> tuple[list[str], list[str]]:
        rsa_tokens = [
            t.replace(" ", "")
            for t in re.findall(r"\b[nec]\s*=\s*\d+\b", text, re.IGNORECASE)
        ]
        hex_tokens = re.findall(r"\b[0-9a-fA-F]{12,}\b", text)
        return rsa_tokens, hex_tokens

    def build_plan(
        self,
        intent: TaskIntent,
        available_tools: list[str],
        session_context: dict[str, Any] | None = None,
    ) -> InvestigationPlan:
        """Develop a structured investigation plan based on intent and prior evidence."""
        if self._has_live_ai():
            try:
                provider = self.provider_manager.get_provider()
                ctx_hint = self._format_context_hint(session_context)
                prompt = (
                    f"CTF mode: {'ON' if self.ctf_mode else 'OFF'}\n"
                    f"Available tools: {', '.join(available_tools)}\n"
                    f"TaskIntent: {intent.model_dump_json()}\n"
                    f"Prior session context:\n{ctx_hint}\n\n"
                    "Produce the next logical stage of investigation with concrete tool steps."
                )
                plan = provider.generate_structured(self._system_prompt(), prompt, InvestigationPlan)
                rsa_tokens, hex_tokens = self._extract_crypto_tokens(intent.objective)
                literal_tokens = rsa_tokens or hex_tokens or getattr(self, "_last_crypto_tokens", [])
                if literal_tokens:
                    for step in plan.steps:
                        if step.tool_name == "internal_ctf_crypto":
                            joined = " ".join(step.arguments)
                            if not all(tok in joined for tok in literal_tokens):
                                step.arguments = list(literal_tokens)
                            step.target = None
                return plan
            except ProviderError as exc:
                self.last_error = str(exc)
                logger.warning("AI build_plan failed; using heuristic fallback: %s", exc)

        return self._heuristic_plan(intent, available_tools, session_context)

    def analyze_evidence(
        self,
        tool_name: str,
        command: list[str],
        target: str | None,
        stdout: str,
        stderr: str,
        session_context: dict[str, Any] | None = None,
    ) -> EvidenceAnalysisResult:
        """Interpret real captured output without fabricating vulnerabilities."""
        if self._has_live_ai():
            try:
                provider = self.provider_manager.get_provider()
                prompt = (
                    f"Language preference: {self.default_language}\n"
                    f"Executed tool: {tool_name}\n"
                    f"Command: {' '.join(command)}\n"
                    f"Target: {target or 'Local'}\n"
                    f"STDOUT:\n{stdout[:12000]}\n\n"
                    f"STDERR:\n{stderr[:3000]}\n\n"
                    "Analyze ONLY the actual output above. Differentiate confirmed vs potential vs informational."
                )
                return provider.generate_structured(self._system_prompt(), prompt, EvidenceAnalysisResult)
            except ProviderError as exc:
                self.last_error = str(exc)
                logger.warning("AI analyze_evidence failed; using heuristic fallback: %s", exc)

        return self._heuristic_analyze(tool_name, target, stdout, stderr)

    def answer_followup(self, question: str, session_context: dict[str, Any]) -> str:
        """Answer follow-up questions about previous scans, findings, or remediation."""
        if self._has_live_ai():
            try:
                provider = self.provider_manager.get_provider()
                ctx_hint = self._format_context_hint(session_context, include_outputs=True)
                prompt = (
                    f"Language preference: {self.default_language}\n"
                    f"Session evidence:\n{ctx_hint}\n\n"
                    f"User follow-up question:\n{question}"
                )
                return provider.generate_text(self._system_prompt(), prompt)
            except ProviderError as exc:
                return f"[AI Provider Notice: {exc}]\n" + self._heuristic_followup(question, session_context)

        return self._heuristic_followup(question, session_context)

    def evaluate_and_reason(
        self,
        objective: str,
        tool_name: str,
        target: str | None,
        parsed_evidence: dict[str, Any],
        stdout: str,
        stderr: str,
        available_tools: list[str],
        session_context: dict[str, Any] | None = None,
    ) -> CriticalThinkingEvaluation:
        """Apply iterative critical thinking to decide if objective is solved or needs follow-up."""
        if self._has_live_ai():
            try:
                provider = self.provider_manager.get_provider()
                ctx_hint = self._format_context_hint(session_context)
                prompt = (
                    f"Language preference: {self.default_language}\n"
                    f"Original objective: {objective}\n"
                    f"Last executed tool: {tool_name} on target {target or 'Local'}\n"
                    f"Available allowlisted tools: {', '.join(available_tools)}\n"
                    f"Prior session context:\n{ctx_hint}\n"
                    f"Parsed evidence: {parsed_evidence}\n"
                    f"Raw stdout excerpt:\n{stdout[:6000]}\n"
                    f"Raw stderr excerpt:\n{stderr[:1500]}\n\n"
                    "Critically evaluate:\n"
                    "1. What hypotheses were confirmed or ruled out by this real output?\n"
                    "2. What evidence gaps remain (if any)?\n"
                    "3. Is the problem solved with a verified conclusion, or is 1 targeted authorized follow-up tool step needed?\n"
                    "Never repeat an already-run identical command and never propose bypass/evasion."
                )
                return provider.generate_structured(self._system_prompt(), prompt, CriticalThinkingEvaluation)
            except ProviderError as exc:
                self.last_error = str(exc)
                logger.warning("AI evaluate_and_reason failed; using deterministic reasoning: %s", exc)

        return self._heuristic_critical_thinking(objective, tool_name, target, parsed_evidence, stdout, stderr)

    @staticmethod
    def _heuristic_critical_thinking(
        objective: str,
        tool_name: str,
        target: str | None,
        parsed_evidence: dict[str, Any],
        stdout: str,
        stderr: str,
    ) -> CriticalThinkingEvaluation:
        hypotheses: list[str] = []
        gaps: list[str] = []
        next_steps: list[PlannedStep] = []
        solved = True

        if tool_name == "nmap":
            open_ports = parsed_evidence.get("open_ports", [])
            host_up = parsed_evidence.get("host_up", False)
            if not host_up and "0 hosts up" in (stdout or "").lower() and target:
                hypotheses.append("ICMP/host discovery probes did not receive a reply; host may block ping or be offline.")
                gaps.append("Verify whether host is reachable without ping discovery (-Pn) on authorized scope.")
                solved = False
            elif open_ports:
                hypotheses.append(f"Confirmed {len(open_ports)} reachable open port(s) on {target or 'target'}.")
                if any("http" in str(p.get("service", "")).lower() for p in open_ports):
                    gaps.append("Discovered HTTP service has not yet had its security headers inspected.")
                    solved = False
            else:
                hypotheses.append("Target responded, and no open ports were found in the scanned port range.")

        elif tool_name == "internal_http":
            missing = parsed_evidence.get("missing_security_headers", [])
            hypotheses.append(
                f"Direct HTTP inspection completed (status {parsed_evidence.get('status_code', 'unknown')}); "
                f"{len(missing)} security header(s) missing."
            )
        elif tool_name == "internal_log_parser":
            failed = int(parsed_evidence.get("failed_auth_count", 0))
            hypotheses.append(f"Parsed {parsed_evidence.get('total_lines', 0)} log lines; {failed} failed auth event(s) found.")
        elif tool_name == "internal_netinfo":
            ifaces = parsed_evidence.get("interfaces", [])
            subnets = parsed_evidence.get("connected_subnets", [])
            gws = parsed_evidence.get("default_gateways", [])
            hypotheses.append(
                f"Detected {len(ifaces)} active interface(s), subnets {subnets or ['none']}, gateway {gws or ['none']}."
            )
        else:
            hypotheses.append(f"Captured and parsed output from {tool_name}.")

        if stderr.strip():
            gaps.append(f"Tool reported stderr notice: {stderr.strip()[:200]}")

        conclusion = (
            f"Completed evidence-based evaluation for '{objective}' using {tool_name}."
            if solved
            else "Initial evidence collected; targeted follow-up verification recommended."
        )
        return CriticalThinkingEvaluation(
            problem_solved=solved,
            hypotheses_checked=hypotheses,
            evidence_gaps=gaps,
            reasoning="Evaluated actual tool output directly against objective requirements and false-positive constraints.",
            final_conclusion=conclusion,
            next_steps=next_steps,
        )

    @staticmethod
    def _format_context_hint(ctx: dict[str, Any] | None, include_outputs: bool = False) -> str:
        if not ctx or not ctx.get("session"):
            return "No prior session history."
        sess = ctx["session"]
        lines = [f"Session #{sess['id']}: {sess['title']} (Target: {sess.get('target')}, Scope: {sess.get('scope')})"]
        for ex in ctx.get("executions", [])[-5:]:
            lines.append(f"- Executed {ex['tool_name']} on {ex.get('target')}: exit={ex.get('exit_code')}")
            if include_outputs and ex.get("stdout"):
                lines.append(f"  Output snippet: {ex['stdout'][:800]}")
        for f in ctx.get("findings", [])[:10]:
            lines.append(f"- Finding [{f['severity']}] {f['title']} ({f['classification']})")
        return "\n".join(lines)

    def _heuristic_understand(
        self, prompt: str, session_context: dict[str, Any] | None = None
    ) -> TaskIntent:
        lower = prompt.lower()
        language: Literal["english", "tanglish"] = "tanglish" if any(
            w in lower for w in ("tanglish", "tamil", "epdi", "enna", "pannu", "sollu")
        ) else ("tanglish" if self.default_language == "tanglish" else "english")

        targets: list[str] = []
        for url in _URL_RE.findall(prompt):
            targets.append(url)
        for ip in _IP_RE.findall(prompt):
            try:
                ipaddress.ip_network(ip, strict=False)
                if ip not in targets:
                    targets.append(ip)
            except ValueError:
                pass
        for match in _FILE_RE.finditer(prompt):
            fpath = next((g for g in match.groups() if g), "").strip()
            if fpath and fpath not in targets:
                targets.append(fpath)
        if not targets:
            for dom in _DOMAIN_RE.findall(prompt):
                if dom not in targets:
                    targets.append(dom)

        if not targets and any(w in lower for w in ("localhost", "127.0.0.1", "my system", "this system", "this machine")):
            if not any(
                w in lower
                for w in ("connected network", "my network", "wifi", "wi-fi", "wlan", "ssid", "interface", "gateway", "my ip")
            ):
                targets = ["127.0.0.1"]

        if not targets and session_context and session_context.get("session", {}).get("target"):
            targets = [session_context["session"]["target"]]

        # Category classification
        if any(k in lower for k in ("report", "generate report", "final report")):
            category = "reporting"
        elif any(k in lower for k in ("previous", "highest-severity", "explain the", "risks of these")):
            category = "followup"
        elif any(k in lower for k in ("pcap", "packet", "wireshark", "tshark")):
            category = "forensics"
        elif any(k in lower for k in ("image", "stego", "hidden", "exif", "png", "jpg")):
            category = "stego"
        elif any(k in lower for k in ("elf", "binary", "objdump", "readelf", "disassembl", "reverse")):
            category = "reverse"
        elif any(k in lower for k in ("log", "auth.log", "journalctl", "syslog", "authentication")):
            category = "soc"
        elif any(k in lower for k in ("decode", "cipher", "base64", "rot13", "caesar", "xor", "jwt", "hex", "morse", "ctf", "rsa", "decrypt", "atbash", "rail")) or bool(re.search(r"\b[0-9a-fA-F]{12,}\b", prompt)) or bool(re.search(r"\bn\s*=\s*\d+", prompt)):
            category = "ctf"
        elif any(k in lower for k in ("ssl", "tls", "certificate", "openssl", "hash", "cipher")):
            category = "crypto"
        elif any(k in lower for k in ("http", "header", "website", "web", "nikto", "gobuster", "whatweb")):
            category = "web"
        elif any(k in lower for k in ("vuln", "vulnerabilities", "cve", "nuclei", "security assessment")):
            category = "vulnerability"
        elif any(k in lower for k in ("port", "service", "nmap", "scan", "recon", "connected network", "my network", "network interface", "default gateway", "my ip", "subnet", "wifi", "wi-fi", "wlan", "ssid")):
            category = "network"
        else:
            category = "general"

        is_local_netinfo = category == "network" and not targets and any(
            k in lower
            for k in (
                "connected network",
                "my network",
                "network interface",
                "interfaces",
                "default gateway",
                "my ip",
                "local network",
                "my system",
                "wifi",
                "wi-fi",
                "wlan",
                "ssid",
                "active connection",
            )
        )

        is_tshark_interfaces = category == "forensics" and not targets and any(
            k in lower for k in ("tshark", "wireshark", "interface")
        )

        needs_clarification = False
        questions: list[str] = []
        if category in {"network", "web", "vulnerability", "forensics", "stego", "reverse", "crypto"} and not targets and not is_local_netinfo and not is_tshark_interfaces:
            needs_clarification = True
            questions.append("Please specify the authorized target IP, hostname, URL, or local file path to analyze.")

        return TaskIntent(
            objective=prompt.strip(),
            task_category=category,  # type: ignore[arg-type]
            targets=targets,
            language=language,
            needs_clarification=needs_clarification,
            clarifying_questions=questions,
            summary=(
                "Inspect local system connected network interfaces, subnets, and gateways."
                if is_local_netinfo
                else f"Classified request under '{category}' for targets: {', '.join(targets) if targets else 'pending target'}"
            ),
            tanglish_summary=(
                f"Ungaloda request '{category}' category-la irukku. Target: {', '.join(targets) if targets else 'specify pannunga'}."
            ),
        )

    def _heuristic_plan(
        self,
        intent: TaskIntent,
        available_tools: list[str],
        session_context: dict[str, Any] | None = None,
    ) -> InvestigationPlan:
        target = intent.targets[0] if intent.targets else None
        steps: list[PlannedStep] = []
        cat = intent.task_category

        if cat == "network" and not target:
            steps.append(
                PlannedStep(
                    stage="STAGE 2: Local Connected Network Inspection",
                    tool_name="internal_netinfo",
                    arguments=["local"],
                    target=None,
                    purpose="Inspect local connected network interfaces, subnets, default gateways, and listening ports.",
                    why_suitable="internal_netinfo enumerates host network state safely without scanning external hosts.",
                    expected_outcome="Connected network interfaces, subnets, gateways, and listening sockets.",
                    risk_level="low",
                )
            )
        elif cat == "network" and target:
            steps.append(
                PlannedStep(
                    stage="STAGE 2: Reconnaissance & Service Identification",
                    tool_name="nmap",
                    arguments=["-sV", "-T4", "--top-ports", "100", target],
                    target=target,
                    purpose="Discover open TCP ports and identify running service versions.",
                    why_suitable="Nmap -sV provides accurate port state and service banner fingerprinting.",
                    expected_outcome="List of open ports, protocols, and detected service versions.",
                    risk_level="low",
                )
            )
        elif cat == "vulnerability" and target:
            if target.startswith(("http://", "https://")):
                steps.append(
                    PlannedStep(
                        stage="STAGE 3: Web Technology & Security Header Inspection",
                        tool_name="internal_http",
                        arguments=[target],
                        target=target,
                        purpose="Inspect HTTP response headers, TLS posture, and security headers.",
                        why_suitable="Direct HTTP header analysis checks CSP, HSTS, X-Frame-Options without noisy probing.",
                        expected_outcome="Observed HTTP headers and missing security header findings.",
                        risk_level="low",
                    )
                )
            else:
                steps.append(
                    PlannedStep(
                        stage="STAGE 2: Service Discovery",
                        tool_name="nmap",
                        arguments=["-sV", "--top-ports", "200", target],
                        target=target,
                        purpose="Enumerate open ports and service versions prior to targeted vulnerability checks.",
                        why_suitable="Service discovery identifies exact attack surface before running service-specific checks.",
                        expected_outcome="Open ports and service metadata to guide stage 4/5 checks.",
                        risk_level="low",
                    )
                )
        elif cat == "web" and target:
            url = target if target.startswith(("http://", "https://")) else f"http://{target}"
            steps.append(
                PlannedStep(
                    stage="STAGE 3: Web Security Header & Stack Inspection",
                    tool_name="internal_http",
                    arguments=[url],
                    target=url,
                    purpose="Analyze HTTP security headers and server response posture.",
                    why_suitable="Built-in HTTP analyzer safely inspects headers without intrusive scanning.",
                    expected_outcome="Detailed header audit and missing security controls.",
                    risk_level="low",
                )
            )
            if "whatweb" in available_tools:
                steps.append(
                    PlannedStep(
                        stage="STAGE 4: Web Technology Fingerprinting",
                        tool_name="whatweb",
                        arguments=[url],
                        target=url,
                        purpose="Fingerprint web frameworks, CMS, and server components.",
                        why_suitable="WhatWeb identifies web stack details cleanly.",
                        expected_outcome="Detected web technologies and HTTP metadata.",
                        risk_level="low",
                    )
                )
        elif cat == "soc":
            log_target = target or "logs/alpha_hunter.log"
            steps.append(
                PlannedStep(
                    stage="STAGE 3: SOC Log Analysis",
                    tool_name="internal_log_parser",
                    arguments=[log_target],
                    target=log_target,
                    purpose="Parse authentication and system logs for brute-force, privilege, or anomaly indicators.",
                    why_suitable="Built-in log parser extracts failed logins, source IPs, and suspicious events deterministically.",
                    expected_outcome="Structured summary of suspicious log events and source counts.",
                    risk_level="low",
                )
            )
        elif cat == "forensics" and not target and "tshark" in available_tools:
            steps.append(
                PlannedStep(
                    stage="STAGE 2: Packet Capture Interface Discovery",
                    tool_name="tshark",
                    arguments=["-D"],
                    target=None,
                    purpose="List available packet capture interfaces for TShark/Wireshark.",
                    why_suitable="tshark -D safely enumerates capture interfaces before capturing or analyzing packets.",
                    expected_outcome="Numbered list of local capture interfaces.",
                    risk_level="low",
                )
            )
        elif cat == "forensics" and target:
            tool = "tshark" if "tshark" in available_tools else "strings"
            args = ["-r", target, "-q", "-z", "io,phs"] if tool == "tshark" else ["-n", "8", target]
            steps.append(
                PlannedStep(
                    stage="STAGE 3: Packet / Forensic Analysis",
                    tool_name=tool,
                    arguments=args,
                    target=target,
                    purpose="Analyze PCAP protocol hierarchy and packet metadata.",
                    why_suitable="TShark summarizes protocols and conversations without modifying the capture.",
                    expected_outcome="Protocol hierarchy and endpoint summary.",
                    risk_level="low",
                )
            )
        elif cat == "stego" and target:
            tool = "exiftool" if "exiftool" in available_tools else "strings"
            args = [target] if tool == "exiftool" else ["-n", "8", target]
            steps.append(
                PlannedStep(
                    stage="STAGE 3: Image Metadata & Steganography Inspection",
                    tool_name=tool,
                    arguments=args,
                    target=target,
                    purpose="Inspect file metadata, embedded comments, and anomalous payloads.",
                    why_suitable="ExifTool extracts hidden metadata tags safely.",
                    expected_outcome="Metadata tags and embedded strings.",
                    risk_level="low",
                )
            )
        elif cat == "reverse" and target:
            tool = "readelf" if "readelf" in available_tools else ("file" if "file" in available_tools else "strings")
            args = ["-h", "-S", target] if tool == "readelf" else ([target] if tool == "file" else ["-n", "8", target])
            steps.append(
                PlannedStep(
                    stage="STAGE 3: Static Binary Analysis",
                    tool_name=tool,
                    arguments=args,
                    target=target,
                    purpose="Inspect ELF headers, sections, and static characteristics.",
                    why_suitable="Static header inspection reveals architecture, protections, and section layout safely.",
                    expected_outcome="ELF metadata and section table.",
                    risk_level="low",
                )
            )
        elif cat == "ctf":
            if target:
                if target.startswith(("http://", "https://")):
                    steps.append(
                        PlannedStep(
                            stage="CTF WEB: HTTP Header & Response Audit",
                            tool_name="internal_http",
                            arguments=[target],
                            target=target,
                            purpose="Inspect headers, cookies, and web challenge clues.",
                            why_suitable="Direct HTTP inspection captures headers and status quickly.",
                            expected_outcome="Response headers and clues.",
                            risk_level="low",
                        )
                    )
                elif target.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".bin", ".img", ".txt")):
                    steps.append(
                        PlannedStep(
                            stage="CTF STEGO: Built-in Header & Flag Inspection",
                            tool_name="internal_ctf_stego",
                            arguments=[target],
                            target=target,
                            purpose="Check magic bytes, trailing data, embedded signatures, and flag strings.",
                            why_suitable="Pure-Python stego inspector finds hidden payloads reliably.",
                            expected_outcome="File type, embedded offsets, and flags.",
                            risk_level="low",
                        )
                    )
                else:
                    steps.append(
                        PlannedStep(
                            stage="CTF RECON: Service & Default Script Scan",
                            tool_name="nmap",
                            arguments=["-sV", "-sC", "-T4", "--top-ports", "1000", target],
                            target=target,
                            purpose="Enumerate CTF target ports, services, and default script results.",
                            why_suitable="Nmap -sV -sC surfaces service banners and web/FTP hints.",
                            expected_outcome="Open ports and service scripts.",
                            risk_level="low",
                        )
                    )
            else:
                # Extract hex blocks, RSA parameters, quoted payloads, or trailing encoded payload safely (no newlines)
                m_quote = re.search(r'["\']([^"\']{4,})["\']', intent.objective)
                rsa_tokens, hex_tokens = self._extract_crypto_tokens(intent.objective)
                if rsa_tokens:
                    args = rsa_tokens
                elif hex_tokens:
                    args = hex_tokens
                elif m_quote:
                    args = [m_quote.group(1)]
                else:
                    args = [intent.objective.split()[-1]]
                steps.append(
                    PlannedStep(
                        stage="CTF CRYPTO: Advanced Cryptanalysis & Decoding",
                        tool_name="internal_ctf_crypto",
                        arguments=args,
                        target=None,
                        purpose="Run multi-layer decoding, repeating-key XOR, RSA attacks, and block/entropy diagnostics.",
                        why_suitable="Built-in competition CTF crypto analyzer runs algebraic, XOR, and block diagnostics deterministically.",
                        expected_outcome="Decoded plaintext, RSA/XOR recovery, or block cipher & entropy diagnostics.",
                        risk_level="low",
                    )
                )
        elif cat == "crypto" and target:
            args = ["x509", "-in", target, "-noout", "-text"] if not target.startswith("http") else ["version"]
            steps.append(
                PlannedStep(
                    stage="STAGE 3: Cryptographic Inspection",
                    tool_name="openssl",
                    arguments=args,
                    target=target,
                    purpose="Inspect X.509 certificate or cryptographic parameters.",
                    why_suitable="OpenSSL inspects certificate validity, key sizes, and signature algorithms.",
                    expected_outcome="Certificate and algorithm posture.",
                    risk_level="low",
                )
            )

        return InvestigationPlan(
            objective=intent.objective,
            stage=steps[0].stage if steps else "STAGE 1: Scope & Clarification",
            strategy_summary=f"Targeted {cat} investigation plan for {target or 'current session'}.",
            steps=steps,
            next_stage_hint="Review captured evidence before running deeper service-specific checks.",
            language_note=intent.tanglish_summary if intent.language == "tanglish" else "",
        )

    @staticmethod
    def _heuristic_analyze(
        tool_name: str, target: str | None, stdout: str, stderr: str
    ) -> EvidenceAnalysisResult:
        services: list[str] = []
        findings: list[AnalyzedFinding] = []
        for line in (stdout or "").splitlines():
            if "/tcp" in line or "/udp" in line:
                if "open" in line:
                    services.append(line.strip())
        if services:
            findings.append(
                AnalyzedFinding(
                    title="Exposed Network Services Detected",
                    target_host=target or "",
                    affected_service=", ".join(services[:5]),
                    evidence="\n".join(services[:10]),
                    severity="INFORMATIONAL",
                    confidence="High",
                    classification="Informational observation",
                    technical_explanation="Open ports and service banners were observed in tool output.",
                    remediation="Restrict unnecessary exposed ports with host firewall rules and verify service hardening.",
                    verification_steps="Re-scan authorized target after firewall updates to confirm port closure.",
                )
            )
        summary = f"Captured {len(stdout)} bytes from {tool_name}."
        if stderr.strip():
            summary += f" Stderr reported: {stderr.strip()[:200]}"
        return EvidenceAnalysisResult(
            summary=summary,
            observed_services=services,
            findings=findings,
            recommended_next_steps=["Inspect discovered services individually or generate a report."],
        )

    @staticmethod
    def _heuristic_followup(question: str, session_context: dict[str, Any]) -> str:
        findings = session_context.get("findings", [])
        executions = session_context.get("executions", [])
        if "highest" in question.lower() and findings:
            order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4}
            top = sorted(findings, key=lambda f: order.get(f["severity"], 5))[0]
            return (
                f"Highest-severity finding: [{top['severity']}] {top['title']}\n"
                f"Classification: {top['classification']}\n"
                f"Evidence: {top['evidence'][:300]}\n"
                f"Remediation: {top['remediation']}"
            )
        if not executions and not findings:
            return "No executions or findings have been recorded in this session yet."
        return (
            f"Session has {len(executions)} recorded command execution(s) and {len(findings)} finding(s). "
            "Ask to investigate a specific service or run 'alpha-hunter report' to export full evidence."
        )
