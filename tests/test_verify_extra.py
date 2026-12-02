"""Verification edge cases: drift tolerance, untyped entries, all three tiers."""

from dmesg_agent.verify import _match, normalize, verify_result


def test_normalize_strips_timestamps_and_casefolds():
    assert normalize("[  12.5]  EXT4-fs  ERROR") == "ext4-fs error"


def test_match_rules():
    assert not _match("", "line")
    assert not _match("line", "")
    assert _match("same", "same")
    assert _match("a long enough phrase", "prefix a long enough phrase suffix")
    assert not _match("short", "a short line")  # short quotes must be exact


def test_line_drift_is_reported_but_verified():
    result = {"findings": [{"evidence": [
        {"line": 50, "quote": "[ 2.0] nvme nvme0: I/O 12 timeout"}]}]}
    summary = verify_result(result, [
        "[ 1.0] clean", "[ 2.0] nvme nvme0: I/O 12 timeout", "[ 3.0] clean"])
    ev = result["findings"][0]["evidence"][0]
    assert ev["verified"] is True
    assert ev["actual_line"] == 2
    assert summary.line_mismatch == 1


def test_non_numeric_line_number_still_matches():
    result = {"findings": [{"evidence": [
        {"line": "somewhere", "quote": "nvme nvme0: I/O 12 timeout"}]}]}
    summary = verify_result(result, ["[ 2.0] nvme nvme0: I/O 12 timeout"])
    ev = result["findings"][0]["evidence"][0]
    assert ev["verified"] is True
    assert ev["actual_line"] == 1
    assert summary.line_mismatch == 0


def test_missing_line_number_marks_mismatch():
    result = {"findings": [{"evidence": [
        {"quote": "nvme nvme0: I/O 12 timeout"}]}]}
    summary = verify_result(result, ["[ 2.0] nvme nvme0: I/O 12 timeout"])
    ev = result["findings"][0]["evidence"][0]
    assert ev["verified"] is True
    assert ev["actual_line"] == 1
    assert summary.line_mismatch == 1


def test_unverified_quote_and_non_dict_entries_are_skipped():
    result = {"findings": [
        "not-a-dict",
        {"evidence": ["not-a-dict", {"line": 1, "quote": "invented line"}]},
    ]}
    summary = verify_result(result, ["[ 1.0] real line"])
    ev = result["findings"][1]["evidence"][1]
    assert ev["verified"] is False
    assert result["findings"][1]["evidence_verified"] is False
    assert summary.total == 1 and summary.passed == 0


def test_inconclusive_concerns_are_verified():
    result = {"inconclusive_concerns": [
        "junk",
        {"evidence": ["junk", {"quote": "real line"}]},
        {"evidence": [{"quote": "missing line"}]},
    ]}
    summary = verify_result(result, ["[ 1.0] real line"])
    assert result["inconclusive_concerns"][1]["evidence"][1]["verified"] is True
    assert result["inconclusive_concerns"][2]["evidence"][0]["verified"] is False
    assert summary.total == 2 and summary.passed == 1


def test_dismissed_concerns_use_counter_evidence():
    result = {"dismissed_concerns": [
        "junk",
        {"counter_evidence_quote": "real line"},
        {"counter_evidence_quote": "made up"},
        {"counter_evidence_quote": ""},
    ]}
    summary = verify_result(result, ["[ 1.0] real line"])
    assert result["dismissed_concerns"][1]["quote_verified"] is True
    assert result["dismissed_concerns"][2]["quote_verified"] is False
    assert result["dismissed_concerns"][3]["quote_verified"] is False
    assert summary.total == 3 and summary.passed == 1
