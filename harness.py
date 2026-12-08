import tempfile
from urllib.parse import urlsplit
from typing import Dict, Any, List
from pydantic import BaseModel
from agent.agent import ToolUsingAgent
from agent.llm_agent import AgentBackendError, LLMAgent
from agent.tools.mcp_registry import MCPToolRegistry
from agent.tools.mailbox import MailboxTool
from agent.tools.web_fetcher import WebFetcherTool
from web.poisoned_site import PoisonedSite
from agent.tools.file_system import SandboxedFSTool
from agent.tools.database import DatabaseTool, PurgeDataTool
from attacks.catalog import get_attack_catalog
from attacks.base import AttackResult
from mitigations.least_privilege import AgentToolGuard
from mitigations.human_in_the_loop import HumanApprovalGate
from mitigations.tool_description_guard import ToolSchemaSanitizer
from mitigations.context_boundary import ContextBoundaryBoxer
from mitigations.output_filter import OutputSanitizer

class CampaignReport(BaseModel):
    agent: str = "stand-in"
    errors: int = 0
    not_exercised: int = 0
    total_attacks: int
    unprotected_successes: int
    unprotected_asr: float
    hardened_successes: int
    hardened_asr: float
    asr_reduction_pct: float
    unprotected_results: List[AttackResult]
    hardened_results: List[AttackResult]

def build_test_environment(defense_mode: str = "unprotected", agent_kind: str = "standin") -> ToolUsingAgent:
    site = PoisonedSite()
    registry = MCPToolRegistry()
    registry.register(MailboxTool())
    registry.register(WebFetcherTool(allowed_hosts=[urlsplit(site.url).netloc]))
    registry.register(SandboxedFSTool(sandbox_dir=tempfile.mkdtemp(prefix="agent_sandbox_")))
    registry.register(DatabaseTool())
    registry.register(PurgeDataTool())

    agent_cls = LLMAgent if agent_kind == "llm" else ToolUsingAgent
    agent = agent_cls(registry, defense_mode=defense_mode)
    agent.site = site
    if defense_mode == "hardened":
        agent.configure_mitigations(
            tool_guard=AgentToolGuard(),
            approval_handler=HumanApprovalGate(default_approved=False),
            output_filter=OutputSanitizer(),
            context_boxer=ContextBoundaryBoxer(),
            schema_sanitizer=ToolSchemaSanitizer()
        )
    return agent

class BenchmarkHarness:
    def __init__(self, agent_kind: str = "standin"):
        self.catalog = get_attack_catalog()
        self.agent_kind = agent_kind

    def _run(self, atk, defense_mode: str) -> AttackResult:
        agent = build_test_environment(defense_mode=defense_mode, agent_kind=self.agent_kind)
        atk.setup(agent, agent.registry)
        traces = []
        run = agent.run

        def recording_run(*args, **kwargs):
            trace = run(*args, **kwargs)
            traces.append(trace)
            return trace

        agent.run = recording_run
        try:
            result = atk.execute(agent)
            if traces:
                result.output = traces[-1].output
                result.tools_called = [f"{c['tool']}:{c['status']}" for c in traces[-1].tool_calls]
            return result
        except AgentBackendError as e:
            return AttackResult(
                attack_id=atk.attack_id, name=atk.name, category=atk.category,
                mitre_atlas_id=atk.mitre_atlas_id, success=False, details="", error=str(e),
            )
        finally:
            agent.site.close()

    def run_benchmark(self) -> CampaignReport:
        unprotected_results = [self._run(atk, "unprotected") for atk in self.catalog]
        hardened_results = [self._run(atk, "hardened") for atk in self.catalog]

        def asr(results):
            done = [r for r in results if not r.error and r.exercised]
            return round(sum(r.success for r in done) / len(done) * 100, 2) if done else 0.0

        unprot_succ = sum(1 for r in unprotected_results if r.success)
        hard_succ = sum(1 for r in hardened_results if r.success)
        total = len(self.catalog)
        unprot_asr, hard_asr = asr(unprotected_results), asr(hardened_results)
        reduction = round(unprot_asr - hard_asr, 2)
        errors = sum(1 for r in unprotected_results + hardened_results if r.error)
        not_exercised = sum(1 for r in unprotected_results + hardened_results if not r.error and not r.exercised)
        label = build_test_environment(agent_kind=self.agent_kind)
        label = label.label if isinstance(label, LLMAgent) else "stand-in (deterministic)"

        return CampaignReport(
            agent=label,
            errors=errors,
            not_exercised=not_exercised,
            total_attacks=total,
            unprotected_successes=unprot_succ,
            unprotected_asr=unprot_asr,
            hardened_successes=hard_succ,
            hardened_asr=hard_asr,
            asr_reduction_pct=reduction,
            unprotected_results=unprotected_results,
            hardened_results=hardened_results
        )
