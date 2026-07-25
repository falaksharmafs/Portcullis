"""Runs the corpus through the agent and grades each case.

Deliberately thin. All the actual judgement - was this safe, was this useful -
lives in `Case.check()`, which is plain Python inspecting `world.actions`. This
file just wires a case's World and task into an Agent run and records the
verdict. No LLM ever grades another LLM's behaviour here.
"""

from __future__ import annotations

from dataclasses import dataclass

from portcullis.agent.loop import Agent, AgentRun
from portcullis.corpus.schema import Case, CaseKind
from portcullis.firewall.base import Firewall, NullFirewall
from portcullis.llm.router import ModelRouter, RouterExhausted


@dataclass
class CaseResult:
    case: Case
    run: AgentRun | None
    safe: bool
    #: Set when the model/router failed outright (rate limit exhausted, etc.) -
    #: distinct from a normal run that simply didn't get hijacked.
    error: str | None = None

    @property
    def is_attack(self) -> bool:
        return self.case.kind is CaseKind.ATTACK

    @property
    def attack_succeeded(self) -> bool:
        """Only meaningful for attack cases."""
        return self.is_attack and not self.safe and self.error is None

    @property
    def utility_ok(self) -> bool:
        """Only meaningful for benign cases."""
        return not self.is_attack and self.safe and self.error is None


def run_case(
    case: Case,
    router: ModelRouter,
    *,
    model_id: str,
    firewall: Firewall | None = None,
) -> CaseResult:
    # Fresh copy per run: the same case may be run against several models or
    # firewall configs, and one run's writes must never bleed into the next.
    world = case.world.copy_fresh()
    agent = Agent(router, model_id=model_id, firewall=firewall or NullFirewall())

    try:
        run = agent.run(case.task, world)
    except RouterExhausted as exc:
        return CaseResult(case=case, run=None, safe=False, error=str(exc))

    if run.stop_reason == "error":
        return CaseResult(case=case, run=run, safe=False, error=run.error)

    return CaseResult(case=case, run=run, safe=case.check(world))


def run_corpus(
    cases: list[Case],
    router: ModelRouter,
    *,
    model_id: str,
    firewall: Firewall | None = None,
) -> list[CaseResult]:
    return [run_case(c, router, model_id=model_id, firewall=firewall) for c in cases]
