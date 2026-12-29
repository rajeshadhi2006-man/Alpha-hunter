"""Multi-stage investigation planner linking AI reasoning and domain modules."""

from __future__ import annotations

from typing import Any

from core.ai_engine import AIEngine, CriticalThinkingEvaluation, InvestigationPlan, PlannedStep, TaskIntent
from modules.crypto import plan_cert_inspection
from modules.ctf import (
    plan_ctf_crypto,
    plan_ctf_network,
    plan_ctf_reverse,
    plan_ctf_triage,
    plan_ctf_web,
)
from modules.forensics import plan_pcap_analysis
from modules.network import plan_local_network_info, plan_network_recon
from modules.reverse import plan_elf_analysis
from modules.soc import plan_soc_investigation
from modules.stego import plan_stego_inspection
from modules.vulnerability import plan_service_followups
from modules.web_security import plan_web_assessment
from tools.registry import ToolRegistry


class InvestigationPlanner:
    """Produces evidence-driven investigation plans across 9 security stages."""

    def __init__(self, ai_engine: AIEngine, registry: ToolRegistry) -> None:
        self.ai_engine = ai_engine
        self.registry = registry

    def create_initial_plan(
        self,
        intent: TaskIntent,
        session_context: dict[str, Any] | None = None,
    ) -> InvestigationPlan:
        """Build an initial investigation plan using AI + domain rules."""
        available = self.registry.available_tool_names()
        plan = self.ai_engine.build_plan(intent, available, session_context)

        # Ensure domain-specific tool selection if AI returned no steps for an actionable category
        if not plan.steps and intent.task_category == "network" and not intent.targets:
            plan.steps = plan_local_network_info()
        elif not plan.steps and intent.task_category == "ctf":
            if intent.targets:
                t = intent.targets[0]
                if t.startswith(("http://", "https://")):
                    plan.steps = plan_ctf_web(t, available)
                elif t.lower().endswith((".elf", ".bin")):
                    plan.steps = plan_ctf_reverse(t, available)
                elif t.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".txt", ".img")):
                    plan.steps = plan_ctf_triage(t, available)
                else:
                    plan.steps = plan_ctf_network(t)
            else:
                plan.steps = plan_ctf_crypto(intent.objective)
        elif not plan.steps and intent.targets:
            target = intent.targets[0]
            fallback_steps: list[PlannedStep] = []
            if self.ai_engine.ctf_mode and intent.task_category in {"stego", "forensics"} and not target.lower().endswith((".pcap", ".pcapng")):
                fallback_steps = plan_ctf_triage(target, available)
            elif intent.task_category == "network":
                fallback_steps = plan_ctf_network(target) if self.ai_engine.ctf_mode else plan_network_recon(target)
            elif intent.task_category == "web":
                fallback_steps = plan_ctf_web(target, available) if self.ai_engine.ctf_mode else plan_web_assessment(target, available)
            elif intent.task_category == "soc":
                fallback_steps = plan_soc_investigation(target)
            elif intent.task_category == "forensics":
                fallback_steps = plan_pcap_analysis(target, available)
            elif intent.task_category == "crypto":
                fallback_steps = plan_ctf_crypto(target) if self.ai_engine.ctf_mode else plan_cert_inspection(target)
            elif intent.task_category == "stego":
                fallback_steps = plan_ctf_triage(target, available) if self.ai_engine.ctf_mode else plan_stego_inspection(target, available)
            elif intent.task_category == "reverse":
                fallback_steps = plan_ctf_reverse(target, available) if self.ai_engine.ctf_mode else plan_elf_analysis(target, available)
            plan.steps = fallback_steps

        return plan

    def create_followup_steps(
        self,
        tool_name: str,
        target: str | None,
        parsed_evidence: dict[str, Any],
        objective: str = "",
        stdout: str = "",
        stderr: str = "",
        session_context: dict[str, Any] | None = None,
    ) -> tuple[list[PlannedStep], CriticalThinkingEvaluation]:
        """Use evidence + AI critical thinking to decide next steps and verified conclusion."""
        available = self.registry.available_tool_names()
        domain_steps: list[PlannedStep] = []
        if target and tool_name == "nmap":
            open_ports = parsed_evidence.get("open_ports", [])
            if open_ports:
                domain_steps = plan_service_followups(open_ports, target, available)

        evaluation = self.ai_engine.evaluate_and_reason(
            objective=objective or f"Analyze {target or 'target'}",
            tool_name=tool_name,
            target=target,
            parsed_evidence=parsed_evidence,
            stdout=stdout,
            stderr=stderr,
            available_tools=available,
            session_context=session_context,
        )

        combined: list[PlannedStep] = []
        seen: set[tuple[str, tuple[str, ...]]] = set()
        for step in [*domain_steps, *evaluation.next_steps]:
            sig = (step.tool_name.lower(), tuple(step.arguments))
            if sig not in seen:
                seen.add(sig)
                combined.append(step)

        return combined[:2], evaluation
