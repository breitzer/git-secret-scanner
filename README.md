# git-secret-scanner

Scan your **entire git history** for accidentally committed secrets — API keys, tokens, passwords, private keys, and high-entropy strings. Zero dependencies, pure Python.

## Why

Secrets get committed by mistake. A `.env` copied instead of `.env.example`, a hardcoded token during debugging, a password in a config file. This tool scans every commit ever made in a repo and surfaces them before they cause a breach.

## Install

```bash
git clone https://github.com/breitzer/git-secret-scanner.git
chmod +x git-secret-scanner/scanner.py
```

No dependencies — requires only Python 3.10+ and `git`.

## Usage

```bash
# Scan current directory (all branches, all history)
python scanner.py .

# Scan a specific repo
python scanner.py /path/to/your/repo

# Only scan the last 6 months
python scanner.py . --since "6 months ago"

# Scan a specific branch
python scanner.py . --branch main

# Skip entropy detection (faster, fewer false positives)
python scanner.py . --no-entropy

# JSON output (for CI/CD or piping to jq)
python scanner.py . --format json > report.json

# Filter specific findings
python scanner.py . --format json | jq '.findings[] | select(.severity == "CRITICAL")'

# Ignore known-safe commits or paths
python scanner.py . --whitelist .secretscanignore
```

## Example output

```
git-secret-scanner
Repository : /home/user/myproject
Commits    : 847

[CRITICAL] OpenAI API Key
  Commit : a3f91c2e  2024-01-15  John Doe
  File   : config/services.php:42
  Secret : sk-p****ey
  Line   : 'openai_key' => 'sk-proj-xxxxxxxxxxxxxxxxxxx',

[CRITICAL] AWS Access Key
  Commit : b7e2d914  2023-11-03  Jane Smith
  File   : .env:8
  Secret : AKIA****3F
  Line   : AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE

[HIGH] GitHub Token
  Commit : c1a84f02  2024-02-28  John Doe
  File   : scripts/deploy.sh:17
  Secret : ghp_****Ab
  Line   : TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

────────────────────────────────────────────────────────────
  Commits scanned : 847
  Time            : 12.4s
  Findings        : 3
    CRITICAL: 2
    HIGH    : 1
────────────────────────────────────────────────────────────
```

## Detected secret types

| Category | Examples |
|----------|---------|
| **Private Keys** | RSA, EC, DSA, OpenSSH, PGP private keys |
| **AWS** | Access Key IDs (`AKIA...`), Secret Access Keys |
| **GCP** | API Keys (`AIza...`), Service Account JSON |
| **Azure** | Connection strings with AccountKey |
| **OpenAI** | `sk-...` and `sk-proj-...` keys |
| **Anthropic** | `sk-ant-...` keys |
| **GitHub** | `ghp_`, `gho_`, `ghs_`, `ghr_` tokens |
| **GitLab** | `glpat-...` tokens |
| **Stripe** | Live and test secret keys, webhook secrets |
| **Slack** | Bot tokens, app tokens, webhook URLs |
| **Twilio** | Auth tokens |
| **Discord** | Bot tokens |
| **Telegram** | Bot tokens |
| **SendGrid** | API keys (`SG....`) |
| **Mailgun** | API keys (`key-...`) |
| **JWT** | `eyJ...` tokens |
| **Database URLs** | Passwords in `mysql://user:pass@host` |
| **Generic** | `password=`, `api_key=`, `secret=` assignments |
| **High Entropy** | Base64/hex strings with Shannon entropy > 4.5 |

## CI/CD Integration

### GitHub Actions

```yaml
name: Secret Scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # full history

      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Clone scanner
        run: git clone https://github.com/breitzer/git-secret-scanner.git /tmp/scanner

      - name: Scan for secrets
        run: python /tmp/scanner/scanner.py . --format json --no-entropy > report.json || true

      - name: Check results
        run: |
          CRITICAL=$(cat report.json | python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(1 for f in d['findings'] if f['severity']=='CRITICAL'))")
          if [ "$CRITICAL" -gt "0" ]; then
            echo "CRITICAL secrets found!"
            cat report.json | python3 -c "import json,sys; [print(f) for f in json.load(sys.stdin)['findings'] if f['severity']=='CRITICAL']"
            exit 1
          fi
```

### Pre-commit hook

```bash
# .git/hooks/pre-commit
#!/bin/bash
python /path/to/scanner.py . --since "1 day ago" --no-entropy
if [ $? -eq 1 ]; then
    echo "Secrets detected! Commit blocked."
    exit 1
fi
```

## Ignoring false positives

Create a `.secretscanignore` file in your repo root:

```
# Commit hash to skip entirely
a1b2c3d4

# Path patterns to skip
tests/fixtures/
docs/examples/
.env.example
```

Then run:
```bash
python scanner.py . --whitelist .secretscanignore
```

## What to do when secrets are found

1. **Revoke the secret immediately** — don't just remove it from code
2. Generate a new key/token in the service dashboard
3. Remove from git history: `git filter-repo --path .env --invert-paths`
4. Force push (coordinate with your team)
5. Add the file to `.gitignore`

## Options

| Flag | Description |
|------|-------------|
| `path` | Repository path (default: `.`) |
| `--branch` | Branch to scan (default: `--all`) |
| `--since` | Scan commits since date (e.g. `"1 year ago"`) |
| `--format` | Output format: `text` or `json` |
| `--no-entropy` | Skip entropy detection |
| `--no-color` | Disable colored output |
| `--whitelist` | Path to ignore file |

Exit code `0` = clean, `1` = secrets found, `2` = error.

## Requirements

- Python 3.10+
- `git` in PATH
- No external packages

## License

MIT
