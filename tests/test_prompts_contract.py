"""The three-tier contract and severity policy must survive prompt edits."""

from dmesg_agent.collectors.base import RawBundle
from dmesg_agent.prompts import SYSTEM_PROMPT, VERDICT_SYSTEM, build_messages


def test_three_tier_and_verbatim_contract_present():
    for needle in ("findings", "inconclusive_concerns", "dismissed_concerns",
                   "verification_question", "counter_evidence_quote",
                   "verbatim"):
        assert needle in SYSTEM_PROMPT


def test_severity_policy_pins_stalls_and_process_crashes():
    # measured live instability showed models under-grading lockups/RCU stalls
    # and dismissing per-process crashes as benign — both must stay forbidden
    assert "RCU stall" in SYSTEM_PROMPT
    assert "high at minimum" in SYSTEM_PROMPT
    assert "never benign" in SYSTEM_PROMPT
    assert "Core dumped" in SYSTEM_PROMPT
    assert "OOM \"Killed process\"" in SYSTEM_PROMPT or 'OOM "Killed process"' in SYSTEM_PROMPT


def test_critical_requires_uncontained_event():
    # measured: models graded contained EDAC UE as critical; critical is for
    # what the kernel could NOT contain
    assert "could NOT contain" in SYSTEM_PROMPT
    assert "isolated the poisoned page" in SYSTEM_PROMPT


def test_one_off_recorded_events_are_findings():
    # measured: a single corrected AER slipped from findings to inconclusive
    assert "single corrected PCIe AER error" in SYSTEM_PROMPT
    assert "not an open question" in SYSTEM_PROMPT


def test_ecc_routing_distinguishes_device_from_resource():
    # measured live drift: EDAC CE findings flip between hardware and memory;
    # the failing DIMM is hardware, "memory" is reserved for resource states
    assert "failing DIMM" in SYSTEM_PROMPT
    assert "OOM kills, page allocation failures" in SYSTEM_PROMPT


def test_verdict_prompt_shares_the_severity_floor():
    # deep verification must not undo the analysis-stage severity policy
    assert "at least high" in VERDICT_SYSTEM
    assert "never dismissed as benign" in VERDICT_SYSTEM


def test_memory_and_known_issues_sections_marked_non_evidence():
    bundle = RawBundle(dmesg_text="x", kernel_version="6.12", distro="d", source="t")
    msgs = build_messages(bundle, "", known_issues_text="KI-1",
                          memory_text="MEM-1")
    user = msgs[1]["content"]
    assert "NOT evidence" in user
    assert "Long-term memory" in user
    assert "Known issues from the community knowledge base" in user
