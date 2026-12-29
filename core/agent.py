"""Unified AI + CLI cybersecurity agent orchestrating the full pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from rich.console import Console
from rich.panel import Panel

from analysis.cve_intelligence import CVEIntelligenceClient
from analysis.evidence import collect_evidence
from analysis.finding_engine import FindingEngine
from core.ai_engine import AIEngine, PlannedStep
from core.approval import ApprovalManager
from core.command_engine import CommandExecutionEngine
from core.command_validator import CommandValidator
from core.config import AppConfig
from core.planner import InvestigationPlanner
from core.provider_manager import ProviderManager
from core.session import InvestigationSession
from modules.ctf import extract_flag_candidates
from reporting import next_report_base_path
from reporting.html_report import generate_html_report
from reporting.json_report import generate_json_report
from reporting.markdown_report import generate_markdown_report
from tools.registry import ToolRegistry
from ui.display import print_ai_reply, print_error, print_findings_table, print_info, print_stage
from ui.prompts import TerminalPrompter


class AlphaHunterAgent:
    """Unified autonomous cybersecurity agent integrating AI planning and Kali CLI execution."""

    def __init__(
        self,
        config: AppConfig,
        console: Console,
        prompter: TerminalPrompter,
        session: InvestigationSession,
        provider_manager: ProviderManager,
        registry: ToolRegistry,
        approval_input_fn: Callable[[], str] | None = None,
        scope_confirm_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.config = config
        self.console = console
        self.prompter = prompter
        self.session = session
        self.provider_manager = provider_manager
        self.registry = registry

        self.ai_engine = AIEngine(
            provider_manager,
            default_language=config.language,
            ctf_mode=config.ctf_mode,
        )
        self.planner = InvestigationPlanner(self.ai_engine, self.registry)
        self.validator = CommandValidator(self.session.scope)
        self.exec_engine = CommandExecutionEngine(
            self.validator,
            default_timeout=config.default_timeout,
            max_output_bytes=config.max_output_bytes,
        )
        self.approval_manager = ApprovalManager(
            self.console,
            self.prompter,
            self.validator,
            input_fn=approval_input_fn,
        )
        self.finding_engine = FindingEngine(CVEIntelligenceClient())
        self._scope_confirm_fn = scope_confirm_fn

    _INSTANT_GREETINGS = {
        "hi",
        "hello",
        "hey",
        "yo",
        "hola",
        "vanakkam",
        "good morning",
        "good afternoon",
        "good evening",
        "thanks",
        "thank you",
        "ok",
        "okay",
    }

    def set_ctf_mode(self, enabled: bool) -> None:
        """Toggle CTF mode on both config and AI engine."""
        self.config.ctf_mode = enabled
        self.ai_engine.ctf_mode = enabled

    def handle_prompt(self, user_prompt: str, auto_report: bool = False) -> dict:
        """Run the unified AI + CLI pipeline for one natural-language prompt."""
        prompt = user_prompt.strip()
        if not prompt:
            return {"status": "empty"}

        normalized = prompt.lower().rstrip("!.,?")
        if normalized in {
            "activate ctf mode",
            "enable ctf mode",
            "start ctf mode",
            "ctf mode on",
            "turn on ctf mode",
        }:
            self.set_ctf_mode(True)
            msg = (
                "CTF Mode ACTIVATED. Specialized workflows enabled:\n"
                "- Crypto & encodings: internal_ctf_crypto (Base64/Hex/ROT13/Caesar/XOR/JWT/hashes)\n"
                "- Stego & forensics: internal_ctf_stego, exiftool, binwalk, strings, tshark\n"
                "- Web, Reverse & Box Recon: internal_http, whatweb, gobuster, readelf, objdump, nmap -sV -sC\n"
                "Automatic flag detection (flag{...}, CTF{...}, HTB{...}, THM{...}, picoCTF{...}) is active."
            )
            print_ai_reply(self.console, "CTF Mode Active", msg)
            return {"status": "ctf_enabled", "ctf_mode": True}

        if normalized in {
            "deactivate ctf mode",
            "disable ctf mode",
            "stop ctf mode",
            "ctf mode off",
            "turn off ctf mode",
        }:
            self.set_ctf_mode(False)
            print_ai_reply(self.console, "CTF Mode Disabled", "Returned to standard security assessment mode.")
            return {"status": "ctf_disabled", "ctf_mode": False}

        if normalized in self._INSTANT_GREETINGS:
            reply = (
                "ALPHA HUNTER ready. Describe an authorized security task, for example:\n"
                "- Find open ports and vulnerabilities on 127.0.0.1\n"
                "- Analyze HTTP security headers of https://example.com\n"
                "- Investigate suspicious authentication logs in /var/log/auth.log\n"
                "Type /help for session shortcuts."
            )
            print_ai_reply(self.console, "ALPHA HUNTER", reply)
            return {"status": "greeting", "answer": reply}

        ctx = self.session.context()

        # 1. Task understanding
        print_stage(self.console, "AI", "Understanding objective...")
        with self.console.status("[bold cyan]AI analyzing request...[/bold cyan]"):
            intent = self.ai_engine.understand_prompt(prompt, ctx)
        if self.ai_engine.last_error:
            print_stage(self.console, "AI", f"Fallback active ({self.ai_engine.last_error})", style="yellow")
        self.session.memory.add_prompt(
            self.session.session_id,
            prompt,
            intent.model_dump(),
            language=intent.language,
        )

        if intent.language == "tanglish" and intent.tanglish_summary:
            print_ai_reply(self.console, "Objective (Tanglish)", intent.tanglish_summary)

        # Only pause for clarification when policy blocked it or no target/actionable local task exists
        if intent.needs_clarification and (
            self.ai_engine.is_policy_disallowed(prompt)
            or (not intent.targets and not self._is_local_task(prompt))
        ):
            msg = "\n".join(f"- {q}" for q in intent.clarifying_questions) or "Please clarify target and scope."
            print_ai_reply(self.console, "Clarification Needed", msg)
            return {"status": "needs_clarification", "questions": intent.clarifying_questions}

        # Handle reporting request
        if intent.task_category == "reporting":
            paths = self.generate_reports()
            return {"status": "reported", "reports": [str(p) for p in paths]}

        # Handle follow-up or general analytical questions without redundant planning round-trips
        if intent.task_category == "followup" or (intent.task_category == "general" and not intent.targets):
            print_stage(self.console, "AI", "Preparing analysis...")
            with self.console.status("[bold cyan]AI preparing response...[/bold cyan]"):
                answer = self.ai_engine.answer_followup(prompt, ctx)
            print_ai_reply(self.console, "AI Guidance" if intent.task_category == "general" else "Investigation Analysis", answer)
            return {"status": "answered" if intent.task_category == "followup" else "guidance", "answer": answer}

        # 2. Scope verification for extracted targets
        print_stage(self.console, "SECURITY", "Validating target scope...")
        for target in intent.targets:
            in_scope, _ = self.session.scope.is_in_scope(target)
            if not in_scope:
                if not self._confirm_target_authorization(target):
                    print_error(
                        self.console,
                        "Authorization Declined",
                        f"Target '{target}' was not authorized. Operation halted.",
                    )
                    return {"status": "scope_denied", "target": target}
                try:
                    self.session.authorize_target(target)
                except ValueError as exc:
                    print_error(self.console, "Invalid Target", str(exc))
                    return {"status": "invalid_target", "error": str(exc)}

        # 3. Planning & tool selection
        print_stage(self.console, "AI", "Planning investigation...")
        print_stage(self.console, "TOOLS", "Selecting suitable security tools...")
        with self.console.status("[bold cyan]AI generating structured plan...[/bold cyan]"):
            plan = self.planner.create_initial_plan(intent, ctx)
        self.session.memory.add_plan(
            self.session.session_id,
            plan.stage,
            plan.model_dump(),
            plan.strategy_summary,
        )

        if not plan.steps:
            with self.console.status("[bold cyan]AI preparing response...[/bold cyan]"):
                answer = self.ai_engine.answer_followup(prompt, ctx)
            print_ai_reply(self.console, "AI Guidance", answer)
            return {"status": "guidance", "answer": answer}

        print_ai_reply(
            self.console,
            plan.stage,
            f"Strategy: {plan.strategy_summary}\nPlanned steps: {len(plan.steps)}",
        )

        executed_any = False
        pending_steps = list(plan.steps)
        seen_commands: set[tuple[str, tuple[str, ...]]] = set()
        max_steps_per_prompt = 4
        steps_processed = 0
        latest_conclusion = ""

        while pending_steps and steps_processed < max_steps_per_prompt:
            step = pending_steps.pop(0)
            sig = (step.tool_name.lower(), tuple(step.arguments))
            if sig in seen_commands:
                continue
            seen_commands.add(sig)
            steps_processed += 1

            outcome, followup_steps, conclusion = self._execute_planned_step(step, objective=prompt)
            if conclusion:
                latest_conclusion = conclusion
            if outcome == "cancelled":
                self.session.memory.update_session_status(self.session.session_id, "cancelled")
                print_stage(self.console, "CLI", "Investigation cancelled by user.", style="yellow")
                return {"status": "cancelled"}
            if outcome == "executed":
                executed_any = True
                for fstep in followup_steps:
                    fsig = (fstep.tool_name.lower(), tuple(fstep.arguments))
                    if fsig not in seen_commands:
                        pending_steps.append(fstep)

        updated_ctx = self.session.context()
        findings = updated_ctx.get("findings", [])

        print_stage(self.console, "RESULT", "Assessment step(s) completed.", style="green")
        if latest_conclusion:
            print_ai_reply(self.console, "Critical Thinking Conclusion", latest_conclusion)
        if findings:
            print_findings_table(self.console, findings)

        if auto_report and executed_any:
            paths = self.generate_reports()
            return {"status": "completed", "findings": findings, "reports": [str(p) for p in paths]}

        return {"status": "completed", "findings": findings}

    @staticmethod
    def _is_local_task(prompt: str) -> bool:
        lower = prompt.lower()
        return any(
            k in lower
            for k in (
                "connected network",
                "my network",
                "wifi",
                "wi-fi",
                "wlan",
                "ssid",
                "interface",
                "default gateway",
                "my ip",
                "local network",
                "active connection",
                "my system",
                "this system",
                "this machine",
                "localhost",
                "tshark",
                "wireshark",
                "journalctl",
                "ctf",
                "decode",
                "base64",
                "rot13",
                "caesar",
                "xor",
                "jwt",
                "cipher",
                "hex",
                "rsa",
                "decrypt",
                "atbash",
            )
        )

    def _confirm_target_authorization(self, target: str) -> bool:
        if self._scope_confirm_fn is not None:
            return self._scope_confirm_fn(target)
        self.console.print(
            Panel(
                f"Target [bold cyan]{target}[/bold cyan] is not yet in the authorized session scope.\n"
                "Confirm that you own or have explicit written authorization to assess this target.",
                title="[bold yellow]Scope Authorization Check[/bold yellow]",
                border_style="yellow",
            )
        )
        ans = self.prompter.ask("Authorize this target for the current session? [y/N] > ").strip().lower()
        return ans in {"y", "yes"}

    def _execute_planned_step(
        self, step: PlannedStep, objective: str = ""
    ) -> tuple[str, list[PlannedStep], str]:
        print_stage(self.console, "CLI", f"Preparing command for {step.tool_name}...")
        adapter = self.registry.get(step.tool_name)
        if not adapter:
            print_error(self.console, "Tool Unavailable", f"Unknown tool '{step.tool_name}'.")
            return "skipped", [], ""

        if not adapter.is_installed():
            print_error(
                self.console,
                f"Tool Not Installed: {step.tool_name}",
                f"'{step.tool_name}' is not available on this system.\n{adapter.install_instructions()}",
            )
            self.session.memory.record_execution(
                session_id=self.session.session_id,
                tool_name=step.tool_name,
                command=[step.tool_name, *step.arguments],
                target=step.target,
                approval_status="unavailable",
                stderr=f"Tool not installed. {adapter.install_instructions()}",
            )
            return "unavailable", [], ""

        decision = self.approval_manager.request_approval(
            tool_name=step.tool_name,
            arguments=step.arguments,
            target=step.target,
            purpose=step.purpose,
            explanation=f"{step.why_suitable}\nExpected outcome: {step.expected_outcome}",
            timeout=self.config.default_timeout,
        )

        if decision.status == "cancelled":
            self.session.memory.record_execution(
                session_id=self.session.session_id,
                tool_name=decision.tool_name,
                command=[decision.tool_name, *decision.arguments],
                target=decision.target,
                approval_status="cancelled",
            )
            return "cancelled", [], ""

        if decision.status == "rejected":
            self.session.memory.record_execution(
                session_id=self.session.session_id,
                tool_name=decision.tool_name,
                command=[decision.tool_name, *decision.arguments],
                target=decision.target,
                approval_status="rejected",
            )
            print_stage(self.console, "CLI", f"Skipped {decision.tool_name} (rejected by user).", style="yellow")
            return "rejected", [], ""

        print_stage(self.console, "AI + CLI", f"Executing {decision.tool_name}...", style="green")
        with self.console.status(f"[bold cyan]Running {decision.tool_name}...[/bold cyan]"):
            result = adapter.execute(
                engine=self.exec_engine,
                arguments=decision.arguments,
                target=decision.target,
                approved=True,
                timeout=self.config.default_timeout,
            )

        self.session.memory.record_execution(
            session_id=self.session.session_id,
            tool_name=decision.tool_name,
            command=result.command,
            target=decision.target,
            approval_status="approved",
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
            duration_ms=result.duration_ms,
        )

        if not result.executed or (result.error_message and not result.stdout):
            print_error(
                self.console,
                f"Execution Issue ({decision.tool_name})",
                result.error_message or result.stderr or "Command produced no output.",
            )
            return "failed", [], ""

        # Preview captured output concisely
        preview = (result.stdout or result.stderr)[:1200]
        if preview.strip():
            self.console.print(Panel(preview, title=f"[bold green]Output: {decision.tool_name}[/bold green]", border_style="green"))

        print_stage(self.console, "ANALYSIS", "Processing actual evidence...")
        evidence = collect_evidence(self.registry, result)
        with self.console.status("[bold cyan]AI analyzing captured evidence...[/bold cyan]"):
            ai_analysis = self.ai_engine.analyze_evidence(
                tool_name=decision.tool_name,
                command=result.command,
                target=decision.target,
                stdout=result.stdout,
                stderr=result.stderr,
                session_context=self.session.context(),
            )
        findings = self.finding_engine.build_findings(
            evidence=evidence,
            ai_analysis=ai_analysis,
            verify_cves_online=True,
        )
        for finding in findings:
            self.session.memory.record_finding(self.session.session_id, finding)

        print_ai_reply(self.console, "Evidence Summary", ai_analysis.summary)
        if self.config.ctf_mode:
            detected_flags = extract_flag_candidates(f"{result.stdout}\n{result.stderr}")
            if detected_flags:
                print_ai_reply(
                    self.console,
                    "CTF Flag Pattern Detected",
                    "\n".join(f"- {fl}" for fl in detected_flags),
                )
        with self.console.status("[bold cyan]AI evaluating hypotheses & next steps...[/bold cyan]"):
            followups, evaluation = self.planner.create_followup_steps(
                tool_name=decision.tool_name,
                target=decision.target,
                parsed_evidence=evidence.parsed,
                objective=objective,
                stdout=result.stdout,
                stderr=result.stderr,
                session_context=self.session.context(),
            )
        reasoning_lines = [f"Reasoning: {evaluation.reasoning}"]
        if evaluation.hypotheses_checked:
            reasoning_lines.append("Hypotheses checked:\n- " + "\n- ".join(evaluation.hypotheses_checked))
        if evaluation.evidence_gaps:
            reasoning_lines.append("Remaining gaps:\n- " + "\n- ".join(evaluation.evidence_gaps))
        print_ai_reply(self.console, "Critical Thinking Analysis", "\n".join(reasoning_lines))
        return "executed", followups, evaluation.final_conclusion

    def generate_reports(self, fmt: str = "all") -> list[Path]:
        """Generate Markdown, JSON, and/or HTML reports from real session data."""
        ctx = self.session.context()
        stem = next_report_base_path(self.config.reports_dir, self.session.session_id)
        generated: list[Path] = []
        fmt_lower = fmt.lower()

        if fmt_lower in {"all", "md", "markdown"}:
            md_path = generate_markdown_report(ctx, stem.with_suffix(".md"))
            self.session.memory.record_report(self.session.session_id, "markdown", str(md_path))
            generated.append(md_path)
        if fmt_lower in {"all", "json"}:
            json_path = generate_json_report(ctx, stem.with_suffix(".json"))
            self.session.memory.record_report(self.session.session_id, "json", str(json_path))
            generated.append(json_path)
        if fmt_lower in {"all", "html"}:
            html_path = generate_html_report(ctx, stem.with_suffix(".html"))
            self.session.memory.record_report(self.session.session_id, "html", str(html_path))
            generated.append(html_path)

        print_info(
            self.console,
            "Reports Generated",
            "\n".join(f"- {p}" for p in generated),
        )
        return generated
