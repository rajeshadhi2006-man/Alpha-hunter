"""Multi-stage investigation planner linking AI reasoning and domain modules."""

from __future__ import annotations

from typing import Any

from core.ai_engine import AIEngine, InvestigationPlan, PlannedStep, TaskIntent
from modules.crypto import plan_cert_inspection
from modules.forensics import plan_pcap_analysis
from modules.network import plan_network_recon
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
        if not plan.steps and intent.targets:
            target = intent.targets[0]
            fallback_steps: list[PlannedStep] = []
            if intent.task_category == "network":
                fallback_steps = plan_network_recon(target)
            elif intent.task_category == "web":
                fallback_steps = plan_web_assessment(target, available)
            elif intent.task_category == "soc":
                fallback_steps = plan_soc_investigation(target)
            elif intent.task_category == "forensics":
                fallback_steps = plan_pcap_analysis(target, available)
            elif intent.task_category == "crypto":
                fallback_steps = plan_cert_inspection(target)
            elif intent.task_category == "stego":
                fallback_steps = plan_stego_inspection(target, available)
            elif intent.task_category == "reverse":
                fallback_steps = plan_elf_analysis(target, available)
            plan.steps = fallback_steps

        return plan

    def create_followup_steps(
        self,
        tool_name: str,
        target: str | None,
        parsed_evidence: dict[str, Any],
    ) -> list[PlannedStep]:
        """Generate dynamic next-stage steps strictly from prior execution evidence."""
        if not target:
            return []
        available = self.registry.available_tool_names()
        if tool_name == "nmap":
            open_ports = parsed_evidence.get("open_ports", [])
            if open_ports:
                return plan_service_followups(open_ports, target, available)
        return []
