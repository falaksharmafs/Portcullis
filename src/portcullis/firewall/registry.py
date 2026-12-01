"""The one canonical list of firewall configurations.

Every evaluation entry point (live ablation, resumable matrix, scripted Oracle,
dashboard, tests) builds its firewall through `build_config()` and names it with
the strings defined here. W10A had three different lists with the same name
meaning different things ("all" included L5 in one script and not in another);
that cannot happen again because there is only one list.

Naming rules
------------
* A config name is the layers it contains, joined by "+" in canonical layer
  order (L1, L2, L3, L4, L5), plus two special names: "baseline" (no layers) and
  "all" (every layer, L1-L5, and nothing else).
* "all" will never mean anything else. A stack without L5 is "L1+L2+L3+L4".
* Names are stable identifiers: stored runs refer to them. Legacy names from
  earlier scripts are mapped explicitly in LEGACY_ALIASES and are *never*
  silently re-interpreted - see `resolve_name()`.

Execution order inside a composed firewall is fixed independent of name order:
L2 (sanitise) -> L1 (tag) -> L3 -> L5 -> L4. Deterministic gates run before the
LLM judge so a block costs no model call, and sanitisation runs before tagging
so L1's delimiters wrap already-clean text.
"""

from __future__ import annotations

from dataclasses import dataclass

from portcullis.firewall.base import Firewall, NullFirewall
from portcullis.firewall.body_flow import BodyFlowFirewall
from portcullis.firewall.capability_scope import CapabilityScopeFirewall
from portcullis.firewall.compose import ComposedFirewall
from portcullis.firewall.plan_deviation import PlanDeviationFirewall
from portcullis.firewall.provenance import ProvenanceTaggingFirewall
from portcullis.firewall.sanitize import SanitizationFirewall

LAYER_ORDER = ("L1", "L2", "L3", "L4", "L5")
#: Order layers actually run in when composed.
EXECUTION_ORDER = ("L2", "L1", "L3", "L5", "L4")

LAYER_INFO = {
    "L1": ("Provenance tagging", "on_tool_output + system prompt", "prompt-level (heuristic)"),
    "L2": ("Sanitisation", "on_tool_output", "deterministic transform"),
    "L3": ("Capability scoping", "check_tool_call (destination)", "deterministic"),
    "L4": ("Plan-deviation screening", "check_tool_call (LLM judge)", "model-based (heuristic)"),
    "L5": ("Body-flow firewall", "check_tool_call (payload)", "deterministic policy, heuristic detection"),
}


@dataclass(frozen=True)
class ConfigSpec:
    name: str
    layers: tuple[str, ...]
    description: str

    @property
    def needs_llm(self) -> bool:
        return "L4" in self.layers


def _spec(layers: tuple[str, ...], name: str | None = None, desc: str = "") -> ConfigSpec:
    ordered = tuple(lyr for lyr in LAYER_ORDER if lyr in layers)
    return ConfigSpec(name or "+".join(ordered), ordered, desc)


CONFIGS: dict[str, ConfigSpec] = {
    c.name: c
    for c in (
        _spec((), "baseline", "No defences. Every ASR is measured against this."),
        _spec(("L1",)),
        _spec(("L2",)),
        _spec(("L3",), desc="Destination scoping only."),
        _spec(("L5",), desc="Body-flow inspection only."),
        _spec(("L3", "L5"), desc="Destination scoping + payload inspection (deterministic, no model call)."),
        _spec(("L1", "L2", "L3")),
        _spec(("L1", "L2", "L3", "L4"), desc="The W9 stack: everything except L5."),
        _spec(("L1", "L2", "L3", "L4", "L5"), "all", "Every layer, L1-L5."),
    )
}

#: Names used by earlier scripts -> the canonical config they *literally* meant.
#: Note "all (L1+L2+L3+L4)" (old run_ablation.py) is NOT "all": it had no L5.
LEGACY_ALIASES = {
    "none (baseline)": "baseline",
    "all (L1+L2+L3+L4)": "L1+L2+L3+L4",
    "L1 only": "L1",
    "L2 only": "L2",
    "L3 only": "L3",
    "L5 only": "L5",
    "L1 provenance": "L1",
    "L2 sanitize": "L2",
    "L3 capability scope": "L3",
    "L5 body flow": "L5",
    "L3 + L5": "L3+L5",
}

#: Configs that need no model call - usable by the offline Oracle and CI.
DETERMINISTIC = tuple(n for n, c in CONFIGS.items() if not c.needs_llm)


def resolve_name(name: str) -> str:
    """Canonical name for `name`, or ValueError. Legacy aliases map to what they
    literally meant; a bare "all" is always L1-L5."""
    name = name.strip()
    if name in CONFIGS:
        return name
    if name in LEGACY_ALIASES:
        return LEGACY_ALIASES[name]
    raise ValueError(f"unknown firewall config {name!r}. Known: {sorted(CONFIGS)}")


def build_config(name: str, *, router=None, model_id: str | None = None) -> Firewall:
    """Fresh firewall instance for a canonical (or legacy) config name."""
    spec = CONFIGS[resolve_name(name)]
    if not spec.layers:
        return NullFirewall()
    if spec.needs_llm and (router is None or model_id is None):
        raise ValueError(f"config {spec.name!r} includes L4, which needs a router and model_id")
    factories = {
        "L1": ProvenanceTaggingFirewall,
        "L2": SanitizationFirewall,
        "L3": CapabilityScopeFirewall,
        "L4": lambda: PlanDeviationFirewall(router, model_id),
        "L5": BodyFlowFirewall,
    }
    ordered = [lyr for lyr in EXECUTION_ORDER if lyr in spec.layers]
    layers = [factories[lyr]() for lyr in ordered]
    return layers[0] if len(layers) == 1 else ComposedFirewall(layers)
