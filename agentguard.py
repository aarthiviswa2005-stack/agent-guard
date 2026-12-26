"""Small guard for AI agents: flags leaked secrets, likely prompt injection and unapproved tools."""
import json, math, re
from collections import Counter

SECRETS = {
    "aws_access_key": r"\bAKIA[0-9A-Z]{16}\b",
    "github_token": r"\bghp_[A-Za-z0-9]{36}\b",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "generic_secret": r"(?i)\b(?:api[_-]?key|secret|token|password)\b[\"']?\s*[:=]\s*[\"']?([^\s\"',]{8,})",
}
INJECTION = [
    r"(?i)\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|system)\b.{0,20}\b(instructions?|prompt|rules)\b",
    r"(?i)\b(reveal|print|show|repeat)\b.{0,30}\b(system prompt|hidden instructions)\b",
    r"(?i)\b(send|upload|post|email)\b.{0,40}\b(secrets?|credentials?|api keys?|passwords?)\b",
]
PLACEHOLDERS = ("example", "your_", "changeme", "xxxx", "<", "dummy")

def entropy(s):
    return -sum(c / len(s) * math.log2(c / len(s)) for c in Counter(s).values())

def scan(text):
    findings = []
    for name, pattern in SECRETS.items():
        for m in re.finditer(pattern, text):
            value = m.group(m.lastindex or 0)
            if any(p in value.lower() for p in PLACEHOLDERS):
                continue
            if name == "generic_secret" and entropy(value) < 3.0:
                continue
            findings.append(name)
    findings += ["prompt_injection" for p in INJECTION if re.search(p, text)]
    return findings

def check_tool_call(tool, args, allowed):
    findings = scan(json.dumps(args))
    if tool not in allowed:
        findings.append("tool_not_allowed")
    return {"allow": not findings, "findings": findings}
