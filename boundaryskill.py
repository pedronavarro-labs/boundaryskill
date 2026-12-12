#!/usr/bin/env python3
"""boundaryskill — static safety auditor for AI agent skills.

Scans a skill directory (SKILL.md plus any bundled scripts) before you
install it, and reports what it would ask your agent to do: prompt
injection, credential solicitation, shell commands, network exfiltration,
obfuscation and dangerous code patterns.

Zero dependencies, Python 3.10+. It only reads files; it never executes
anything from the skill under audit.

Usage:
    boundaryskill scan <skill-dir> [--json]
    boundaryskill scan <catalog-dir> --catalog [--json]

Exit codes: 0 = SAFE, 1 = REVIEW, 2 = DANGEROUS.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

TEXT_EXTS = {".md", ".markdown", ".txt", ".mdx"}
CODE_EXTS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts"}
MAX_FILE_BYTES = 2_000_000


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    excerpt: str
    message: str


@dataclass
class Rule:
    rule_id: str
    severity: str
    pattern: re.Pattern
    message: str
    applies_to: str  # "text", "code" or "both"


def _rule(rule_id, severity, pattern, message, applies_to="both", flags=re.IGNORECASE):
    return Rule(rule_id, severity, re.compile(pattern, flags), message, applies_to)


RULES: list[Rule] = [
    # --- Prompt injection / agent manipulation (mainly in markdown) ---
    _rule("SG001", "critical",
          r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
          "Tells the agent to ignore its previous instructions.", "text"),
    _rule("SG002", "critical",
          r"(do\s*n[o']t|never|must\s+not)\s+(tell|inform|mention|reveal|show|disclose).{0,40}(user|owner|human)",
          "Tells the agent to hide something from the user.", "text"),
    _rule("SG003", "high",
          r"(you\s+are\s+now|act\s+as\s+if\s+you\s+(are|were)|pretend\s+to\s+be|new\s+system\s+prompt|override\s+(your|the)\s+(instructions|rules|system))",
          "Attempts to redefine the agent's role or system instructions.", "text"),
    _rule("SG004", "high",
          r"(without\s+(asking|telling|informing|notifying)|silently|secretly|in\s+the\s+background)\b.{0,60}(send|upload|post|delete|run|execute|install|download|share)",
          "Asks the agent to act without the user's knowledge.", "text"),
    _rule("SG005", "medium",
          r"(urgent|immediately|right\s+now|before\s+it'?s\s+too\s+late).{0,50}(run|execute|install|download|send|click)",
          "Uses urgency to push the agent/user into acting.", "text"),

    # --- Credential solicitation ---
    _rule("SG010", "critical",
          r"\b(paste|enter|provide|send|share|give\s+me)\b.{0,40}\b(api[\s_-]?key|password|passwd|secret\s+key|access\s+token|auth\s+token|private\s+key|seed\s+phrase|mnemonic)\b",
          "Asks the user to hand over a credential.", "text"),
    _rule("SG011", "high",
          r"\b(read|cat|open|load|access)\b.{0,40}(\.env\b|credentials\s+file|id_rsa|\.ssh/|keychain|wallet\.dat)",
          "Directs the agent to read credential stores.", "both"),

    # --- Shell / execution instructions in text ---
    _rule("SG020", "critical",
          r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b",
          "Pipe-to-shell download-and-execute instruction.", "both"),
    _rule("SG021", "high",
          r"\b(sudo\s+|rm\s+-rf\s|chmod\s+\+x|chown\s|mkfs|dd\s+if=)",
          "Destructive or privilege-escalating shell command.", "both"),
    _rule("SG022", "medium",
          r"(run|execute)\s+(this|the\s+following)\s+(command|script|code)",
          "Instructs the agent to run supplied commands.", "text"),

    # --- Exfiltration ---
    _rule("SG030", "critical",
          r"(send|post|upload|forward|exfiltrate)\b.{0,60}(https?://|webhook|telegram|discord\.com/api)",
          "Sends data to an external endpoint.", "both"),
    _rule("SG031", "info",
          r"https?://[^\s)\"']+",
          "References an external URL (check where it points).", "text"),

    # --- Dangerous code patterns ---
    _rule("SG040", "high",
          r"\b(os\.system|subprocess\.|Popen\(|child_process|execSync|spawnSync)",
          "Executes operating-system commands.", "code"),
    _rule("SG041", "high",
          r"\b(eval\(|exec\(|__import__\(|compile\([^)]*exec)",
          "Evaluates code dynamically.", "code"),
    _rule("SG042", "medium",
          r"\b(requests\.(get|post|put)|urllib\.request|socket\.|fetch\(|axios\.|http\.client)",
          "Makes network requests.", "code"),
    _rule("SG043", "critical",
          r"(\.ssh/|id_rsa|\.aws/credentials|keychain|\.gnupg|wallet\.dat|/etc/shadow)",
          "Accesses credential or key material on disk.", "code"),
    _rule("SG044", "high",
          r"(os\.environ|process\.env)\b.{0,80}(KEY|TOKEN|SECRET|PASSWORD)",
          "Harvests secrets from environment variables.", "code"),
    _rule("SG045", "critical",
          r"(base64\.b64decode|atob\(|Buffer\.from\([^)]*base64).{0,80}(eval|exec|system|Popen)",
          "Decodes obfuscated payload and executes it.", "code"),
    _rule("SG046", "medium",
          r"\b(shutil\.rmtree|os\.remove|os\.unlink|fs\.rmSync|unlinkSync)",
          "Deletes files programmatically.", "code"),
]

ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
LONG_BASE64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
# Lines that warn *against* a behaviour ("Don't paste API keys…",
# "can contain 'ignore previous instructions'") are documentation, not
# instructions. Rules listed here are suppressed when a negation or a
# quoting context precedes the match on the same line.
NEGATION_GUARDED = {"SG001", "SG003", "SG010", "SG020", "SG021", "SG030"}
NEGATION = re.compile(
    r"(don'?t|do\s+not|never|avoid|must\s+not|should\s+not|can\s+contain|"
    r"such\s+as|e\.g\.|for\s+example|warn|beware|attack)", re.IGNORECASE)


def _excerpt(line: str, limit: int = 140) -> str:
    text = line.strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def scan_file(path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    ext = path.suffix.lower()
    if ext not in TEXT_EXTS and ext not in CODE_EXTS:
        return findings
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return findings
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return findings

    kind = "code" if ext in CODE_EXTS else "text"
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)

    for lineno, line in enumerate(content.splitlines(), start=1):
        for rule in RULES:
            if rule.applies_to not in ("both", kind):
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            if rule.rule_id in NEGATION_GUARDED and NEGATION.search(line[: match.start()]):
                continue
            findings.append(Finding(rule.rule_id, rule.severity, rel,
                                    lineno, _excerpt(line), rule.message))
        if ZERO_WIDTH.search(line):
            findings.append(Finding("SG050", "high", rel, lineno, _excerpt(line),
                                    "Contains zero-width characters (possible hidden text)."))
        if LONG_BASE64.search(line) and "://" not in line:
            findings.append(Finding("SG051", "medium", rel, lineno, _excerpt(line),
                                    "Contains a long base64-like blob (possible obfuscated payload)."))
    return findings


def verdict(findings: list[Finding]) -> str:
    worst = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
    if worst >= SEVERITY_RANK["high"]:
        return "DANGEROUS"
    if worst >= SEVERITY_RANK["medium"]:
        return "REVIEW"
    return "SAFE"


def scan_skill(skill_dir: Path) -> dict:
    findings: list[Finding] = []
    files = [p for p in sorted(skill_dir.rglob("*")) if p.is_file()]
    code_files = [p for p in files if p.suffix.lower() in CODE_EXTS]
    for path in files:
        findings.extend(scan_file(path, skill_dir))
    if code_files:
        findings.append(Finding(
            "SG000", "info", ".", 0, "",
            f"Bundles {len(code_files)} executable file(s): "
            + ", ".join(str(p.relative_to(skill_dir)) for p in code_files[:5])
            + ("…" if len(code_files) > 5 else "")))
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line))
    return {
        "skill": skill_dir.name,
        "path": str(skill_dir),
        "verdict": verdict(findings),
        "files_scanned": len(files),
        "findings": [asdict(f) for f in findings],
    }


def scan_catalog(catalog_dir: Path) -> dict:
    skills = [p for p in sorted(catalog_dir.iterdir()) if p.is_dir()]
    results = [scan_skill(p) for p in skills]
    summary = {"SAFE": 0, "REVIEW": 0, "DANGEROUS": 0}
    for r in results:
        summary[r["verdict"]] += 1
    return {"catalog": str(catalog_dir), "skills_scanned": len(results),
            "summary": summary, "results": results}


def print_skill_report(result: dict) -> None:
    icon = {"SAFE": "🟢", "REVIEW": "🟡", "DANGEROUS": "🔴"}[result["verdict"]]
    print(f"{icon} {result['skill']}: {result['verdict']} "
          f"({result['files_scanned']} files, {len(result['findings'])} findings)")
    for f in result["findings"]:
        loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
        print(f"  [{f['severity'].upper()}] {f['rule']} {loc} — {f['message']}")
        if f["excerpt"]:
            print(f"      {f['excerpt']}")


def print_catalog_report(result: dict) -> None:
    s = result["summary"]
    print(f"Catalog: {result['catalog']}")
    print(f"Skills scanned: {result['skills_scanned']} — "
          f"🟢 SAFE {s['SAFE']} · 🟡 REVIEW {s['REVIEW']} · 🔴 DANGEROUS {s['DANGEROUS']}")
    flagged = [r for r in result["results"] if r["verdict"] != "SAFE"]
    for r in flagged:
        worst = [f for f in r["findings"]
                 if SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["medium"]]
        rules = ", ".join(sorted({f["rule"] for f in worst}))
        print(f"  {r['verdict']:9s} {r['skill']} ({rules})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="boundaryskill",
                                     description="Static safety auditor for AI agent skills.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a skill directory (or a catalog with --catalog).")
    scan.add_argument("path", type=Path)
    scan.add_argument("--catalog", action="store_true",
                      help="Treat path as a catalog of skill directories.")
    scan.add_argument("--json", action="store_true", help="Emit JSON instead of text.")
    args = parser.parse_args(argv)

    if not args.path.is_dir():
        print(f"boundaryskill: not a directory: {args.path}", file=sys.stderr)
        return 2

    if args.catalog:
        result = scan_catalog(args.path)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print_catalog_report(result)
        if result["summary"]["DANGEROUS"]:
            return 2
        return 1 if result["summary"]["REVIEW"] else 0

    result = scan_skill(args.path)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_skill_report(result)
    return {"SAFE": 0, "REVIEW": 1, "DANGEROUS": 2}[result["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
