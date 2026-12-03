"""Public contract tests for secret scanning."""

from __future__ import annotations

import pytest

from secretscan import (
    advance_scan,
    filter_findings,
    open_scan,
    parse_rule,
    parse_ruleset,
    run_scan,
    scan_text,
    triage,
)

RULE_A = {"id": "aws-key", "prefix": "AKIA", "min_length": 8, "max_length": 16, "checksum": "none", "severity": "high"}
RULE_B = {"id": "luhn-card", "prefix": "LN", "min_length": 8, "max_length": 16, "checksum": "luhn", "severity": "medium"}
RULE_C = {"id": "hex-token", "prefix": "HEX", "min_length": 8, "max_length": 16, "checksum": "hex", "severity": "low"}
RULESET = [RULE_A, RULE_B, RULE_C]


def finding(rule, path, line, column, severity, preview, length=8):
    return {
        "rule": rule,
        "path": path,
        "line": line,
        "column": column,
        "length": length,
        "severity": severity,
        "preview": preview,
    }


def test_rule_and_ruleset_text() -> None:
    parsed = parse_rule(RULE_A)
    assert parsed == RULE_A
    ruleset = parse_ruleset(RULESET)
    assert ruleset["ids"] == ["aws-key", "luhn-card", "hex-token"]
    assert ruleset["stage"] == "compiled"
    for bad in (
        dict(RULE_A, id="rule-"),
        dict(RULE_A, id="Rule-1"),
        dict(RULE_A, prefix="A"),
        dict(RULE_A, prefix="AKIA1"),
        dict(RULE_A, prefix="ABCDEFGHI"),
        dict(RULE_A, min_length=3),
        dict(RULE_A, min_length=12, max_length=8),
        dict(RULE_A, max_length=65),
        dict(RULE_A, checksum="crc"),
        dict(RULE_A, severity="critical"),
        dict(RULE_A, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)
    with pytest.raises(ValueError):
        parse_ruleset([RULE_A, RULE_A])
    with pytest.raises(ValueError):
        parse_ruleset([])


def test_scan_text_details() -> None:
    text = "\n".join(["AKIAABC12345 ends", "x LN4111111111111111 y", "HEX12AB34CD"])
    findings = scan_text(parse_ruleset(RULESET), "/srv/app.conf", text)
    assert findings == [
        finding("aws-key", "/srv/app.conf", 1, 1, "high", "AKIA****"),
        finding("luhn-card", "/srv/app.conf", 2, 3, "medium", "LN****", 16),
        finding("hex-token", "/srv/app.conf", 3, 1, "low", "HEX****"),
    ]
    assert scan_text(parse_ruleset([RULE_B]), "/srv/app.conf", "LN4111111111111112") == []
    assert scan_text(parse_ruleset([RULE_C]), "/srv/app.conf", "HEX12AB34CG") == []
    assert scan_text(parse_ruleset([dict(RULE_A, min_length=4)]), "/srv/app.conf", "AKIA1234abcd")[0]["length"] == 4


def test_filtering_allowlist_severity_and_dedupe() -> None:
    findings = [
        finding("aws-key", "/srv/app.env", 1, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/app.env", 1, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/app", 2, 1, "high", "AKIA****"),
        finding("hex-token", "/srv/app.env", 3, 1, "low", "HEX****"),
        finding("aws-key", "/srv/other.env", 4, 1, "high", "AKIA****"),
    ]
    kept = filter_findings(findings, ["/srv/app"], "low")
    assert kept == [
        finding("aws-key", "/srv/app.env", 1, 1, "high", "AKIA****"),
        finding("hex-token", "/srv/app.env", 3, 1, "low", "HEX****"),
        finding("aws-key", "/srv/other.env", 4, 1, "high", "AKIA****"),
    ]
    assert filter_findings(findings, ["/srv/cache/*"], "high") == [
        finding("aws-key", "/srv/app.env", 1, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/app", 2, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/other.env", 4, 1, "high", "AKIA****"),
    ]
    assert filter_findings(findings, [], "medium") == [
        finding("aws-key", "/srv/app.env", 1, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/app", 2, 1, "high", "AKIA****"),
        finding("aws-key", "/srv/other.env", 4, 1, "high", "AKIA****"),
    ]


def test_triage_verdicts() -> None:
    high = finding("aws-key", "/a", 1, 1, "high", "AKIA****")
    medium = finding("luhn-card", "/a", 2, 1, "medium", "LN****")
    low = finding("hex-token", "/a", 3, 1, "low", "HEX****")
    assert triage([high, high, medium, medium]) == {
        "counts": {"low": 0, "medium": 2, "high": 2},
        "highest": "high",
        "verdict": "fail",
    }
    assert triage([low, low, low, low])["verdict"] == "review"
    assert triage([low, low])["verdict"] == "pass"
    assert triage([]) == {"counts": {"low": 0, "medium": 0, "high": 0}, "highest": "none", "verdict": "pass"}


def test_scan_stages() -> None:
    text = "AKIAABC12345 LN79927398713 HEX12AB34CD"
    request = {"path": "/srv/app.conf", "text": text, "allow": [], "min_severity": "low"}
    report = run_scan(RULESET, request)
    assert report == {
        "path": "/srv/app.conf",
        "findings": 3,
        "counts": {"low": 1, "medium": 1, "high": 1},
        "highest": "high",
        "verdict": "fail",
        "rules": ["aws-key", "luhn-card", "hex-token"],
    }
    session = open_scan(RULESET, request)
    with pytest.raises(ValueError):
        advance_scan(session, "filtered")
    scanned = advance_scan(session, "scanned")
    with pytest.raises(ValueError):
        advance_scan(scanned, "scanned")
    filtered = advance_scan(scanned, "filtered")
    triaged = advance_scan(filtered, "triaged")
    reported = advance_scan(triaged, "reported")
    with pytest.raises(ValueError):
        advance_scan(reported, "filtered")
    assert reported["report"]["verdict"] == "fail"
    assert session["findings"] is None