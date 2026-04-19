#!/usr/bin/env python3
"""
git-secret-scanner — scan your entire git history for accidentally committed secrets.
Detects API keys, tokens, private keys, passwords, and high-entropy strings.

Author: breitzer
https://github.com/breitzer/git-secret-scanner
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

# ── Terminal colors ────────────────────────────────────────────────────────────
RESET  = "\033[0m"
RED    = "\033[1;31m"
YELLOW = "\033[0;33m"
GREEN  = "\033[0;32m"
CYAN   = "\033[0;36m"
GRAY   = "\033[0;90m"
BOLD   = "\033[1m"

def no_color(s: str) -> str:
    return re.sub(r'\033\[[0-9;]*m', '', s)

# ── Secret patterns ────────────────────────────────────────────────────────────
PATTERNS = [
    # Private keys
    ("Private Key",        "CRITICAL", re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----')),
    ("PGP Private Key",    "CRITICAL", re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----')),

    # Cloud providers
    ("AWS Access Key",     "CRITICAL", re.compile(r'(?:^|[^A-Z0-9])(AKIA[0-9A-Z]{16})(?:[^A-Z0-9]|$)')),
    ("AWS Secret Key",     "CRITICAL", re.compile(r'(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key[\s]*[=:]\s*["\']?([A-Za-z0-9/+=]{40})')),
    ("GCP API Key",        "HIGH",     re.compile(r'AIza[0-9A-Za-z\-_]{35}')),
    ("GCP Service Acct",   "HIGH",     re.compile(r'"type":\s*"service_account"')),
    ("Azure ConnStr",      "HIGH",     re.compile(r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]+')),

    # AI / ML
    ("OpenAI API Key",     "CRITICAL", re.compile(r'sk-(?:proj-)?[A-Za-z0-9]{32,}')),
    ("Anthropic API Key",  "CRITICAL", re.compile(r'sk-ant-[A-Za-z0-9\-_]{32,}')),
    ("HuggingFace Token",  "HIGH",     re.compile(r'hf_[A-Za-z0-9]{30,}')),

    # Payment
    ("Stripe Secret Key",  "CRITICAL", re.compile(r'sk_live_[0-9a-zA-Z]{24,}')),
    ("Stripe Test Key",    "MEDIUM",   re.compile(r'sk_test_[0-9a-zA-Z]{24,}')),
    ("Stripe Webhook",     "HIGH",     re.compile(r'whsec_[0-9a-zA-Z]{32,}')),
    ("PayPal Secret",      "HIGH",     re.compile(r'(?i)paypal[_\-\s]?(?:secret|client)[_\-\s]?(?:key|id)[\s]*[=:]\s*["\']?([A-Za-z0-9\-_]{16,})')),

    # Version control / CI
    ("GitHub Token",       "CRITICAL", re.compile(r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}')),
    ("GitHub PAT (old)",   "HIGH",     re.compile(r'(?i)github[_\-\s]?(?:token|key|secret)[\s]*[=:]\s*["\']?([a-f0-9]{40})')),
    ("GitLab Token",       "HIGH",     re.compile(r'glpat-[A-Za-z0-9\-_]{20,}')),
    ("CircleCI Token",     "HIGH",     re.compile(r'(?i)circle[_\-\s]?(?:ci[_\-\s]?)?token[\s]*[=:]\s*["\']?([A-Za-z0-9]{40})')),

    # Communication
    ("Slack Bot Token",    "HIGH",     re.compile(r'xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}')),
    ("Slack App Token",    "HIGH",     re.compile(r'xapp-[0-9]-[A-Z0-9]{10,13}-[0-9]{13}-[a-f0-9]{64}')),
    ("Slack Webhook",      "MEDIUM",   re.compile(r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+')),
    ("Twilio Auth Token",  "HIGH",     re.compile(r'(?i)twilio[_\-\s]?auth[_\-\s]?token[\s]*[=:]\s*["\']?([a-f0-9]{32})')),
    ("Discord Token",      "HIGH",     re.compile(r'(?i)discord[_\-\s]?(?:bot[_\-\s]?)?token[\s]*[=:]\s*["\']?([A-Za-z0-9\.\-_]{59,})')),
    ("Telegram Bot Token", "HIGH",     re.compile(r'[0-9]{8,10}:[A-Za-z0-9_\-]{35}')),

    # Database / credentials
    ("DB Password in URL", "CRITICAL", re.compile(r'(?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^:]+:([^@\s]{4,})@')),
    ("Generic Password",   "MEDIUM",   re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{6,})["\']')),
    ("Generic Secret",     "MEDIUM",   re.compile(r'(?i)(?:secret|api_secret|client_secret)\s*[=:]\s*["\']([^"\']{8,})["\']')),
    ("Generic API Key",    "MEDIUM",   re.compile(r'(?i)(?:api_key|apikey|api-key)\s*[=:]\s*["\']([A-Za-z0-9\-_]{16,})["\']')),
    ("Bearer Token",       "HIGH",     re.compile(r'(?i)Authorization:\s*Bearer\s+([A-Za-z0-9\-_\.]{20,})')),

    # Tokens / misc
    ("JWT Token",          "MEDIUM",   re.compile(r'eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+')),
    ("Mailgun API Key",    "HIGH",     re.compile(r'key-[0-9a-f]{32}')),
    ("SendGrid API Key",   "HIGH",     re.compile(r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}')),
    ("NPM Auth Token",     "HIGH",     re.compile(r'(?i)npm_[A-Za-z0-9]{36}')),
    ("Pinecone API Key",   "HIGH",     re.compile(r'(?i)pinecone[_\-\s]?(?:api[_\-\s]?)?key[\s]*[=:]\s*["\']?([a-f0-9\-]{36,})')),
    ("Private IPv4",       "LOW",      re.compile(r'(?:^|[^0-9])(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9]{1,3}\.[0-9]{1,3}(?:[^0-9]|$)')),
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLOR = {
    "CRITICAL": RED,
    "HIGH":     YELLOW,
    "MEDIUM":   CYAN,
    "LOW":      GRAY,
}

SKIP_EXTENSIONS = {
    '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.pdf',
    '.zip', '.tar', '.gz', '.bin', '.exe', '.dll', '.so',
    '.lock', '.sum', '.snap', '.woff', '.woff2', '.ttf', '.eot',
}


# ── Data structures ────────────────────────────────────────────────────────────
@dataclass
class Finding:
    commit:    str
    date:      str
    author:    str
    file:      str
    line_num:  int
    pattern:   str
    severity:  str
    raw_line:  str
    matched:   str = ""

    def redacted(self) -> str:
        if len(self.matched) > 8:
            return self.matched[:4] + "****" + self.matched[-2:]
        return "****"


# ── Entropy ────────────────────────────────────────────────────────────────────
def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


HIGH_ENTROPY_RE = re.compile(r'["\']([A-Za-z0-9+/=\-_]{20,})["\']')

def find_high_entropy(line: str, threshold: float = 4.5) -> list[str]:
    found = []
    for m in HIGH_ENTROPY_RE.finditer(line):
        token = m.group(1)
        if shannon_entropy(token) >= threshold:
            found.append(token)
    return found


# ── Git helpers ────────────────────────────────────────────────────────────────
def git_run(args: list[str], cwd: str) -> str:
    result = subprocess.run(
        ["git"] + args,
        capture_output=True, text=True, cwd=cwd, errors="replace"
    )
    return result.stdout


def get_commits(repo: str, branch: str, since: Optional[str]) -> list[dict]:
    args = ["log", branch, "--format=%H|%ai|%an", "--no-merges"]
    if since:
        args += [f"--since={since}"]
    output = git_run(args, repo)
    commits = []
    for line in output.strip().splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 2)
        if len(parts) == 3:
            commits.append({"hash": parts[0], "date": parts[1][:10], "author": parts[2]})
    return commits


def get_commit_diff(repo: str, commit_hash: str) -> str:
    return git_run(["show", "--unified=0", "--no-color", commit_hash], repo)


# ── Core scanner ──────────────────────────────────────────────────────────────
def scan_diff(diff: str, commit: dict, check_entropy: bool) -> list[Finding]:
    findings = []
    current_file = ""
    current_line = 0

    for raw_line in diff.splitlines():
        # Track current file
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:]
            current_line = 0
            continue
        if raw_line.startswith("@@ "):
            m = re.search(r'\+(\d+)', raw_line)
            if m:
                current_line = int(m.group(1)) - 1
            continue

        # Only scan added lines
        if not raw_line.startswith("+"):
            continue

        current_line += 1
        line = raw_line[1:]  # strip leading +

        # Skip binary / uninteresting files
        ext = os.path.splitext(current_file)[1].lower()
        if ext in SKIP_EXTENSIONS:
            continue

        # Skip .example and test fixture files
        if any(x in current_file for x in ['.example', 'fixtures/', 'testdata/', '__snapshots__']):
            continue

        # Run pattern checks
        for name, severity, pattern in PATTERNS:
            m = pattern.search(line)
            if m:
                matched = m.group(1) if m.lastindex else m.group(0)
                findings.append(Finding(
                    commit=commit["hash"][:8],
                    date=commit["date"],
                    author=commit["author"],
                    file=current_file,
                    line_num=current_line,
                    pattern=name,
                    severity=severity,
                    raw_line=line.strip(),
                    matched=matched,
                ))
                break  # one finding per line per pattern group

        # Entropy check
        if check_entropy:
            for token in find_high_entropy(line):
                # Skip if already caught by a named pattern
                already = any(f.file == current_file and f.line_num == current_line for f in findings)
                if not already:
                    findings.append(Finding(
                        commit=commit["hash"][:8],
                        date=commit["date"],
                        author=commit["author"],
                        file=current_file,
                        line_num=current_line,
                        pattern="High-Entropy String",
                        severity="MEDIUM",
                        raw_line=line.strip(),
                        matched=token,
                    ))

    return findings


# ── Output ────────────────────────────────────────────────────────────────────
def print_finding(f: Finding, use_color: bool) -> None:
    sc = SEVERITY_COLOR.get(f.severity, "") if use_color else ""
    rs = RESET if use_color else ""
    cy = CYAN if use_color else ""
    gy = GRAY if use_color else ""

    print(f"{sc}[{f.severity}]{rs} {BOLD if use_color else ''}{f.pattern}{rs}")
    print(f"  Commit : {cy}{f.commit}{rs}  {gy}{f.date}  {f.author}{rs}")
    print(f"  File   : {f.file}:{f.line_num}")
    print(f"  Secret : {sc}{f.redacted()}{rs}")
    print(f"  Line   : {gy}{f.raw_line[:120]}{rs}")
    print()


def print_summary(findings: list[Finding], elapsed: float, commits_scanned: int, use_color: bool) -> None:
    from collections import Counter
    counts = Counter(f.severity for f in findings)
    total  = len(findings)

    print("─" * 60)
    print(f"  Commits scanned : {commits_scanned}")
    print(f"  Time            : {elapsed:.1f}s")
    print(f"  Findings        : {total}")

    if total:
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev in counts:
                sc = SEVERITY_COLOR[sev] if use_color else ""
                rs = RESET if use_color else ""
                print(f"    {sc}{sev}{rs}: {counts[sev]}")
    else:
        ok = GREEN if use_color else ""
        rs = RESET if use_color else ""
        print(f"  {ok}No secrets found.{rs}")
    print("─" * 60)


# ── Main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    parser = argparse.ArgumentParser(
        prog="git-secret-scanner",
        description="Scan git history for accidentally committed secrets",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py .
  python scanner.py /path/to/repo --since "6 months ago"
  python scanner.py . --branch main --no-entropy
  python scanner.py . --format json > report.json
  python scanner.py . --whitelist .secretscanignore
        """,
    )
    parser.add_argument("path",           nargs="?", default=".",  help="Path to git repository (default: .)")
    parser.add_argument("--branch",       default="--all",          help="Branch to scan (default: all branches)")
    parser.add_argument("--since",                                   help='Scan commits since date, e.g. "1 year ago"')
    parser.add_argument("--format",       choices=["text", "json"], default="text")
    parser.add_argument("--no-entropy",   action="store_true",       help="Skip high-entropy string detection")
    parser.add_argument("--no-color",     action="store_true",       help="Disable colored output")
    parser.add_argument("--whitelist",                               help="File with commit hashes or path patterns to skip (one per line)")
    args = parser.parse_args()

    repo = os.path.abspath(args.path)
    if not os.path.isdir(os.path.join(repo, ".git")):
        print(f"Error: {repo} is not a git repository.", file=sys.stderr)
        sys.exit(2)

    use_color = not args.no_color and sys.stdout.isatty() and args.format == "text"

    # Load whitelist
    whitelist_commits: set[str] = set()
    whitelist_paths:   list[str] = []
    if args.whitelist and os.path.isfile(args.whitelist):
        with open(args.whitelist) as wf:
            for line in wf:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r'^[0-9a-f]{7,40}$', line):
                    whitelist_commits.add(line)
                else:
                    whitelist_paths.append(line)

    commits = get_commits(repo, args.branch, args.since)
    if not commits:
        print("No commits found.")
        sys.exit(0)

    if args.format == "text":
        print(f"\n{BOLD if use_color else ''}git-secret-scanner{RESET if use_color else ''}")
        print(f"Repository : {repo}")
        print(f"Commits    : {len(commits)}")
        print(f"Entropy    : {'off' if args.no_entropy else 'on'}")
        print()

    all_findings: list[Finding] = []
    start = __import__("time").monotonic()

    for i, commit in enumerate(commits):
        if commit["hash"] in whitelist_commits or commit["hash"][:8] in whitelist_commits:
            continue

        if args.format == "text" and sys.stderr.isatty():
            print(f"\r  Scanning {i+1}/{len(commits)} commits...", end="", file=sys.stderr)

        diff = get_commit_diff(repo, commit["hash"])
        findings = scan_diff(diff, commit, check_entropy=not args.no_entropy)

        # Apply path whitelist
        findings = [
            f for f in findings
            if not any(pat in f.file for pat in whitelist_paths)
        ]

        # Deduplicate: same secret value in multiple commits
        for f in findings:
            already = any(
                ef.pattern == f.pattern and ef.matched == f.matched and ef.file == f.file
                for ef in all_findings
            )
            if not already:
                all_findings.append(f)
                if args.format == "text":
                    if sys.stderr.isatty():
                        print(file=sys.stderr)
                    print_finding(f, use_color)

    if sys.stderr.isatty() and args.format == "text":
        print(file=sys.stderr)

    elapsed = __import__("time").monotonic() - start

    if args.format == "json":
        output = {
            "repository":      repo,
            "commits_scanned": len(commits),
            "elapsed_s":       round(elapsed, 2),
            "total_findings":  len(all_findings),
            "findings": [
                {
                    "severity": f.severity,
                    "pattern":  f.pattern,
                    "commit":   f.commit,
                    "date":     f.date,
                    "author":   f.author,
                    "file":     f.file,
                    "line":     f.line_num,
                    "secret":   f.redacted(),
                }
                for f in sorted(all_findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9))
            ],
        }
        print(json.dumps(output, indent=2))
    else:
        print_summary(all_findings, elapsed, len(commits), use_color)

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()
