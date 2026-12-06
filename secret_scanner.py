#!/usr/bin/env python3
"""
SecretHunter: a tiny terminal scanner for leaked secrets.
Usage: python secret_scanner.py [directory]   (defaults to current directory)
"""

import argparse
import os
import re
import sys

# Enable ANSI colors on Windows terminals
os.system("")

# ---------- Colors ----------
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"

# ---------- Config ----------
IGNORED_DIRS = {".git", "node_modules", "venv", "__pycache__", "dist", "build"}
IGNORED_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".mp4", ".ico"}
MAX_LINE_LEN = 60

PATTERNS = [
    ("Stripe Live Key", "💳", re.compile(r"sk_live_[A-Za-z0-9]+")),
    ("OpenAI Key", "🤖", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    (
        "Hardcoded Password",
        "🔑",
        re.compile(r"password\s*[=:]\s*([\"']).+?\1", re.IGNORECASE),
    ),
    (
        "Supabase Service Role Key",
        "⚡",
        re.compile(r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
    ),
    (
        "AWS Access Key ID",
        "☁️",
        re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ),
    (
        "GitHub Token",
        "🐙",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    (
        "Private Key Header",
        "🔐",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
]

BANNER = rf"""{GREEN}{BOLD}
  ____                        _   _   _             _
 / ___|  ___  ___ _ __ ___| |_| | | |_   _ _ __ | |_ ___ _ __
 \___ \ / _ \/ __| '__/ _ \ __| |_| | | | | '_ \| __/ _ \ '__|
  ___) |  __/ (__| | |  __/ |_|  _  | |_| | | | | ||  __/ |
 |____/ \___|\___|_|  \___|\__|_| |_|\__,_|_| |_|\__\___|_|
{RESET}{DIM}  >> sniffing out leaked secrets in your codebase <<{RESET}
"""


def redact(line: str, regex: re.Pattern) -> str:
    """Mask every match of `regex` in `line`, keeping only the first 4 characters."""
    return regex.sub(lambda m: m.group(0)[:4] + "…[redacted]", line)


def truncate(line: str) -> str:
    line = line.strip()
    if len(line) > MAX_LINE_LEN:
        return line[: MAX_LINE_LEN - 3] + "..."
    return line


def is_binary(path: str) -> bool:
    """Quick check for null bytes in the first 1KB."""
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(1024)
    except OSError:
        return True


def scan_file(path: str, show_secrets: bool = False):
    """Yield (line_number, vuln_type, emoji, line) for each finding in a file."""
    try:
        if is_binary(path):
            return
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for lineno, line in enumerate(f, start=1):
                for name, emoji, regex in PATTERNS:
                    if regex.search(line):
                        shown = line if show_secrets else redact(line, regex)
                        yield lineno, name, emoji, shown
    except (PermissionError, OSError):
        # Can't read it? Skip quietly.
        return


def walk_files(root: str, self_path: str):
    for dirpath, dirnames, filenames in os.walk(root):
        # Prune noise directories in place so os.walk skips them
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            if os.path.splitext(filename)[1].lower() in IGNORED_EXTS:
                continue
            full_path = os.path.join(dirpath, filename)
            if os.path.abspath(full_path) == self_path:
                continue  # don't flag the scanner's own patterns
            yield full_path


def score_color(score: int) -> str:
    if score >= 80:
        return GREEN
    if score >= 50:
        return YELLOW
    return RED


def main():
    parser = argparse.ArgumentParser(description="Scan a directory for leaked secrets.")
    parser.add_argument(
        "directory",
        nargs="?",
        default=".",
        help="Directory to scan (default: current directory)",
    )
    parser.add_argument(
        "--show-secrets",
        action="store_true",
        help="Print matches unredacted (default: secrets are masked)",
    )
    args = parser.parse_args()

    root = args.directory
    if not os.path.isdir(root):
        print(f"{RED}💀 Error: '{root}' is not a valid directory.{RESET}")
        sys.exit(2)

    print(BANNER)
    print(f"{CYAN}🎯 Target : {os.path.abspath(root)}{RESET}")
    print(f"{CYAN}🛰️  Status : scanning...{RESET}\n")
    print(f"{DIM}{'─' * 70}{RESET}")

    self_path = os.path.abspath(__file__)
    files_scanned = 0
    findings = 0

    for path in walk_files(root, self_path):
        files_scanned += 1
        for lineno, vuln, emoji, line in scan_file(path, args.show_secrets):
            findings += 1
            print(f"{RED}{BOLD}🚨 VULNERABILITY DETECTED{RESET}")
            print(f"  {MAGENTA}📂 File  :{RESET} {path}")
            print(f"  {MAGENTA}📍 Line  :{RESET} {lineno}")
            print(f"  {MAGENTA}{emoji} Type  :{RESET} {YELLOW}{vuln}{RESET}")
            print(f"  {MAGENTA}💬 Match :{RESET} {DIM}{truncate(line)}{RESET}")
            print(f"{DIM}{'─' * 70}{RESET}")

    score = max(0, 100 - findings * 10)
    color = score_color(score)

    print(f"\n{CYAN}📊 Files scanned : {files_scanned}{RESET}")
    print(f"{CYAN}🐞 Findings      : {findings}{RESET}")
    print(f"\n{color}{BOLD}🛡️  SECURITY SCORE: {score}/100{RESET}")

    if findings == 0:
        print(f"{GREEN}✅ Clean scan. No secrets spotted. Stay sharp! 😎{RESET}")
    else:
        print(f"{RED}⚠️  Rotate any exposed keys and move secrets to env vars! 🔥{RESET}")

    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
