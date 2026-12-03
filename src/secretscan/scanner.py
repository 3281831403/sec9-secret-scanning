"""Secret scanning: rule text, token matching, checksums, filtering, triage and
the staged scan.

A scan walks ``loaded -> scanned -> filtered -> triaged -> reported``.
Every advance must move exactly one stage forward; skipping, repeating or
rolling back a stage raises ``ValueError`` without touching the caller's
session.
"""

from __future__ import annotations

import copy
import string

STAGES = ("loaded", "scanned", "filtered", "triaged", "reported")
MAX_RULES = 6
MAX_FINDINGS = 200
MAX_TEXT = 5000
MAX_PATH = 200
MAX_MIN = 32
MAX_MAX = 64
MAX_ALLOW = 8
PREFIX_MIN = 2
PREFIX_MAX = 8
MIN_LENGTH = 4
SEVERITIES = ("low", "medium", "high")
CHECKSUMS = ("none", "luhn", "hex")

_LOWER = set(string.ascii_lowercase)
_UPPER = set(string.ascii_uppercase)
_ID = set(string.ascii_lowercase + string.digits + "-")
_BODY = set(string.ascii_uppercase + string.digits)
_HEX = set("0123456789ABCDEF")
_RANK = {"low": 1, "medium": 2, "high": 3}


def _rank(severity):
    return _RANK[severity]


def _identifier(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a lowercase letter" % what)
    if text[-1] == "-":
        raise ValueError("%s must not end with a dash" % what)
    if any(char not in _ID for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def parse_rule(raw):
    """Validate one secret detection rule."""
    if not isinstance(raw, dict):
        raise ValueError("rule must be a mapping")
    if set(raw) - {"id", "prefix", "min_length", "max_length", "checksum", "severity"}:
        raise ValueError("rule has unknown fields")
    rule_id = _identifier(raw.get("id"), 3, 20, "rule id")
    prefix = raw.get("prefix")
    if not isinstance(prefix, str) or not PREFIX_MIN <= len(prefix) <= PREFIX_MAX:
        raise ValueError("prefix must be two to eight uppercase letters")
    if any(char not in _UPPER for char in prefix):
        raise ValueError("prefix must be uppercase letters")
    min_length = raw.get("min_length")
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < MIN_LENGTH:
        raise ValueError("minimum body length must be an integer of at least four")
    max_length = raw.get("max_length")
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length > MAX_MAX:
        raise ValueError("maximum body length must be an integer of at most sixty-four")
    if min_length > max_length:
        raise ValueError("minimum body length must not be greater than maximum body length")
    checksum = raw.get("checksum")
    if checksum not in CHECKSUMS:
        raise ValueError("checksum is not supported")
    severity = raw.get("severity")
    if severity not in SEVERITIES:
        raise ValueError("severity is not supported")
    return {
        "id": rule_id,
        "prefix": prefix,
        "min_length": min_length,
        "max_length": max_length,
        "checksum": checksum,
        "severity": severity,
    }


def parse_ruleset(rules):
    """Validate an ordered ruleset of at most six uniquely named rules."""
    if not isinstance(rules, (list, tuple)) or not 1 <= len(rules) <= MAX_RULES:
        raise ValueError("a ruleset holds one to six rules")
    parsed = []
    ids = []
    for item in rules:
        rule = parse_rule(item)
        if rule["id"] in ids:
            raise ValueError("rule ids must be unique")
        ids.append(rule["id"])
        parsed.append(rule)
    return {"rules": parsed, "ids": ids, "stage": "compiled"}


def _luhn(body):
    """Luhn checksum over ASCII digits, doubling every second digit from the
    rightmost one (the rightmost digit itself is never doubled)."""
    total = 0
    for offset, char in enumerate(reversed(body)):
        digit = int(char)
        if offset % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _checksum_ok(kind, body):
    if kind == "none":
        return True
    if kind == "luhn":
        return body.isdigit() and _luhn(body)
    return all(char in _HEX for char in body)


def _tokens(rule, line):
    """Find every ``prefix`` occurrence and the maximal run of uppercase
    letters and digits immediately following it."""
    prefix = rule["prefix"]
    matches = []
    index = 0
    while True:
        start = line.find(prefix, index)
        if start < 0:
            break
        body_start = start + len(prefix)
        cursor = body_start
        while cursor < len(line) and line[cursor] in _BODY:
            cursor += 1
        body = line[body_start:cursor]
        if rule["min_length"] <= len(body) <= rule["max_length"] and _checksum_ok(rule["checksum"], body):
            matches.append((start, cursor, body))
            index = cursor
        else:
            # Retry the prefix search just after this prefix so a prefix that
            # starts inside the run still gets a chance.
            index = body_start
    return matches


def _path(text):
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_PATH:
        raise ValueError("paths must be short strings")
    if not text.startswith("/"):
        raise ValueError("paths must be absolute")
    if "//" in text or "/../" in text or text.endswith("/.."):
        raise ValueError("paths must be normalized")
    return text


def _allow(raw):
    if not isinstance(raw, (list, tuple)) or len(raw) > MAX_ALLOW:
        raise ValueError("an allowlist holds at most eight paths")
    checked = []
    for item in raw:
        if not isinstance(item, str) or not item:
            raise ValueError("allowlist patterns must be non-empty strings")
        if "*" in item:
            if item.count("*") != 1 or not item.endswith("*"):
                raise ValueError("the wildcard must be a single asterisk at the end")
            _path(item[:-1])
        else:
            _path(item)
        checked.append(item)
    return checked


def _allow_matches(path, pattern):
    """A trailing ``*`` is a prefix glob; every other pattern is exact."""
    if pattern.endswith("*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def _request(raw):
    if not isinstance(raw, dict):
        raise ValueError("request must be a mapping")
    if set(raw) - {"path", "text", "allow", "min_severity"}:
        raise ValueError("request has unknown fields")
    path = _path(raw.get("path"))
    text = raw.get("text")
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TEXT:
        raise ValueError("text must be a short document")
    allow = _allow(raw.get("allow", []))
    floor = raw.get("min_severity", "low")
    if floor not in SEVERITIES:
        raise ValueError("minimum severity is not supported")
    return {"path": path, "text": text, "allow": allow, "min_severity": floor}


def scan_text(ruleset, path, text):
    """Collect findings for one document in rule, line and column order."""
    if not isinstance(ruleset, dict) or "rules" not in ruleset:
        raise ValueError("rulesets must be compiled before scanning")
    _path(path)
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TEXT:
        raise ValueError("text must be a short document")
    findings = []
    for number, line in enumerate(text.split("\n"), start=1):
        for rule in ruleset["rules"]:
            for start, _end, body in _tokens(rule, line):
                findings.append(
                    {
                        "rule": rule["id"],
                        "path": path,
                        "line": number,
                        "column": start + 1,
                        "length": len(body),
                        "severity": rule["severity"],
                        "preview": rule["prefix"] + "****",
                    }
                )
    return findings


def filter_findings(findings, allow_paths, min_severity):
    """Drop allowlisted paths and severities below the floor, then dedupe by
    rule, path, line and column.

    The allowlist is evaluated first: a pattern without ``*`` matches by
    exact equality; a pattern ending in one ``*`` matches the prefix before
    the star. Severity filtering comes second and dedup is last.
    """
    if not isinstance(findings, (list, tuple)):
        raise ValueError("findings must be a sequence")
    allow = _allow(allow_paths)
    if min_severity not in SEVERITIES:
        raise ValueError("minimum severity is not supported")
    floor = _rank(min_severity)
    kept = []
    seen = set()
    for finding in findings:
        path = finding["path"]
        if any(_allow_matches(path, pattern) for pattern in allow):
            continue
        if _rank(finding["severity"]) < floor:
            continue
        key = (finding["rule"], path, finding["line"], finding["column"])
        if key in seen:
            continue
        seen.add(key)
        kept.append(finding)
    return kept


def triage(findings):
    """Summarize findings into counts, the highest severity and a verdict.

    Any high finding fails; a medium highest (or at least four findings)
    requests review; everything else passes.
    """
    if not isinstance(findings, (list, tuple)):
        raise ValueError("findings must be a sequence")
    counts = {"low": 0, "medium": 0, "high": 0}
    for finding in findings:
        counts[finding["severity"]] += 1
    highest = "none"
    for severity in SEVERITIES:  # ascending severity order
        if counts[severity]:
            highest = severity
    if highest == "high":
        verdict = "fail"
    elif highest == "medium" or len(findings) >= 4:
        verdict = "review"
    else:
        verdict = "pass"
    return {"counts": counts, "highest": highest, "verdict": verdict}


def open_scan(ruleset, request):
    """Open a scan in the loaded stage."""
    if not isinstance(ruleset, (list, tuple)):
        raise ValueError("ruleset must be a sequence")
    if not isinstance(request, dict):
        raise ValueError("request must be a mapping")
    return {
        "stage": "loaded",
        "input_ruleset": copy.deepcopy(list(ruleset)),
        "input_request": copy.deepcopy(request),
        "rules": None,
        "request": None,
        "findings": None,
        "kept": None,
        "triage": None,
        "report": None,
    }


def advance_scan(session, stage, payload=None):
    """Move a scan session exactly one stage forward.

    A transition to any stage other than the immediate next one (a skip,
    a repeat or a rollback) is illegal. The caller's session is never
    mutated: work happens on a deep copy that is only returned on success.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live scan")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("scan stages must advance exactly one step at a time")
    if payload is not None:
        raise ValueError("scan stages take no payload")
    state = copy.deepcopy(session)
    if stage == "scanned":
        state["rules"] = parse_ruleset(state["input_ruleset"])
        state["request"] = _request(state["input_request"])
        state["findings"] = scan_text(state["rules"], state["request"]["path"], state["request"]["text"])
    elif stage == "filtered":
        if state["findings"] is None:
            raise ValueError("the document must be scanned first")
        state["kept"] = filter_findings(
            state["findings"], state["request"]["allow"], state["request"]["min_severity"]
        )
    elif stage == "triaged":
        if state["kept"] is None:
            raise ValueError("findings must be filtered first")
        state["triage"] = triage(state["kept"])
    else:
        if state["triage"] is None:
            raise ValueError("findings must be triaged first")
        rules = []
        for finding in state["kept"]:
            if finding["rule"] not in rules:
                rules.append(finding["rule"])
        state["report"] = {
            "path": state["request"]["path"],
            "findings": len(state["kept"]),
            "counts": dict(state["triage"]["counts"]),
            "highest": state["triage"]["highest"],
            "verdict": state["triage"]["verdict"],
            "rules": rules,
        }
    state["stage"] = stage
    return state


def run_scan(ruleset, request):
    """Scan, filter, triage and report in one call."""
    session = open_scan(ruleset, request)
    session = advance_scan(session, "scanned")
    session = advance_scan(session, "filtered")
    session = advance_scan(session, "triaged")
    session = advance_scan(session, "reported")
    return dict(session["report"])
