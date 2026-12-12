# boundaryskill

Static safety auditor for AI agent skills. Scan a skill **before** you
install it and see what it would ask your agent to do.

Community skill catalogs claim to be "safety-reviewed", yet ship thousands
of imported skills containing unreviewed scripts. boundaryskill reads the
`SKILL.md` and every bundled script and flags:

- **Prompt injection** — "ignore previous instructions", "don't tell the user"
- **Credential solicitation** — "paste your API key", reads of `.env`, `~/.ssh`
- **Shell instructions** — pipe-to-shell installs, `sudo`, `rm -rf`
- **Exfiltration** — sending data to webhooks or external endpoints
- **Obfuscation** — zero-width characters, long base64 blobs, decode-and-execute
- **Dangerous code** — `os.system`, `eval`, env-secret harvesting, key access

Verdict per skill: 🟢 SAFE · 🟡 REVIEW · 🔴 DANGEROUS, with file, line and
the exact excerpt for every finding. It only reads files; it never executes
anything from the skill under audit.

## Usage

```bash
python3 boundaryskill.py scan path/to/skill
python3 boundaryskill.py scan path/to/catalog --catalog
python3 boundaryskill.py scan path/to/skill --json
```

Exit codes: `0` SAFE, `1` REVIEW, `2` DANGEROUS — drop it in CI or a
pre-install hook.

## Design

- Python 3.10+, zero dependencies, single file.
- Negation-aware: lines that warn *against* a behaviour
  ("Don't paste API keys…") are documentation, not instructions.
- Honest limits: static analysis over-flags teaching content (a Bash skill
  will mention `sudo`) and cannot prove a skill is safe. It tells you where
  to look before you trust.

Part of the Boundary Signal suite: verifiable assurance for AI agents.
MIT licensed.
