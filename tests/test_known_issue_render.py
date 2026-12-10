from dmesg_agent.prompts import render_known_issues


def _match(**kw):
    base = {"id": 1, "subsystem": "storage", "fault_class": "ata",
            "title": "ata: fix link reset", "match": "exact message template",
            "extracted": 1, "root_cause": "link reset loop", "fix": {}, "urls": []}
    base.update(kw)
    return base


def test_already_fixed_is_negative_signal():
    text = render_known_issues(
        [_match(fix={"upgrade_to": "v6.12"})], running_kernel="6.12.11+deb13")
    assert "ALREADY FIXED" in text and "unlikely to be the cause" in text


def test_not_yet_fixed_candidate():
    text = render_known_issues(
        [_match(fix={"upgrade_to": "v6.13"})], running_kernel="6.12.11")
    assert "NOT yet in the running kernel" in text


def test_no_upgrade_no_version_claim():
    text = render_known_issues([_match(fix={"commit": "abcdef12"})],
                               running_kernel="6.12.11")
    assert "ALREADY FIXED" not in text and "NOT yet" not in text
    assert "abcdef12" in text
