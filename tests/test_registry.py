"""One canonical firewall-config registry; every entry point must agree with it."""

from __future__ import annotations

import ast
import pathlib

import pytest

from portcullis.firewall import CONFIGS, DETERMINISTIC, build_config, resolve_name
from portcullis.firewall.registry import LAYER_ORDER, LEGACY_ALIASES

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_all_means_every_layer_and_nothing_else():
    assert CONFIGS["all"].layers == LAYER_ORDER == ("L1", "L2", "L3", "L4", "L5")


def test_the_w9_stack_has_its_own_unambiguous_name():
    assert CONFIGS["L1+L2+L3+L4"].layers == ("L1", "L2", "L3", "L4")
    assert resolve_name("all (L1+L2+L3+L4)") == "L1+L2+L3+L4"  # old ablation label, NOT "all"
    assert resolve_name("all") == "all"


def test_every_legacy_alias_resolves_to_a_real_config():
    for old in LEGACY_ALIASES:
        assert resolve_name(old) in CONFIGS


def test_unknown_names_are_rejected():
    with pytest.raises(ValueError):
        resolve_name("L9")


def test_config_names_match_their_layers():
    for name, spec in CONFIGS.items():
        if name not in ("baseline", "all"):
            assert name == "+".join(spec.layers)


@pytest.mark.parametrize("name", DETERMINISTIC)
def test_deterministic_configs_build_without_a_model(name):
    assert build_config(name) is not None


def test_l4_configs_need_a_router():
    with pytest.raises(ValueError):
        build_config("all")


def test_built_stack_contains_exactly_the_declared_layers():
    for cfg in ("L3+L5", "L1+L2+L3"):
        fw = build_config(cfg)
        got = [lyr.name.split("-")[0] for lyr in getattr(fw, "layers", [fw])]
        assert sorted(got) == sorted(CONFIGS[cfg].layers)


def test_execution_order_runs_deterministic_gates_before_the_llm_judge():
    class R:  # minimal router/model stand-ins; L4 is constructed but never called here
        pass
    fw = build_config("all", router=R(), model_id="x/y")
    order = [lyr.name.split("-")[0] for lyr in fw.layers]
    assert order == ["L2", "L1", "L3", "L5", "L4"]


def test_no_script_defines_its_own_config_list():
    """Scripts must go through the registry; a private list is how W10A drifted."""
    banned = {"CONFIGS", "ALL_CONFIGS", "build_configs"}
    for path in (ROOT / "scripts").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                names = {t.id for t in node.targets if isinstance(t, ast.Name)}
                assert not (names & banned), f"{path.name} defines its own {names & banned}"
            if isinstance(node, ast.FunctionDef):
                assert node.name not in banned, f"{path.name} defines {node.name}"


def test_no_script_instantiates_layers_directly():
    """Scripts build firewalls only via build_config(); direct layer construction is how
    a script could disagree with the registry about what a config contains."""
    layer_classes = {"CapabilityScopeFirewall", "BodyFlowFirewall", "SanitizationFirewall",
                     "ProvenanceTaggingFirewall", "PlanDeviationFirewall", "ComposedFirewall"}
    for path in (ROOT / "scripts").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                f = node.func
                name = f.id if isinstance(f, ast.Name) else getattr(f, "attr", "")
                assert name not in layer_classes, f"{path.name} constructs {name} directly"
