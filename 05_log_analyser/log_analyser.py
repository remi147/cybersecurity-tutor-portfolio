"""
Security Log Analyser
======================
Tutor: Remigiusz Ungeheuer
Topic: SIEM Concepts, Intrusion Detection & Log Forensics

Learning Objectives:
  1. Parse real-world Apache/auth.log formats with regex
  2. Detect brute-force patterns (threshold-based alerting)
  3. Understand SIEM correlation rules
"""

import re
import json
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path


# ---------------------------------------------------------------------------
# Log Generators (create sample logs for demo without needing a real server)
# ---------------------------------------------------------------------------

SAMPLE_AUTH_LOG = """
May 20 10:01:32 server sshd[1234]: Failed password for root from 192.168.1.100 port 54321 ssh2
May 20 10:01:33 server sshd[1234]: Failed password for root from 192.168.1.100 port 54322 ssh2
May 20 10:01:34 server sshd[1234]: Failed password for root from 192.168.1.100 port 54323 ssh2
May 20 10:01:35 server sshd[1234]: Failed password for root from 192.168.1.100 port 54324 ssh2
May 20 10:01:36 server sshd[1234]: Failed password for root from 192.168.1.100 port 54325 ssh2
May 20 10:01:37 server sshd[1234]: Failed password for admin from 10.0.0.5 port 43210 ssh2
May 20 10:05:00 server sshd[1234]: Accepted password for alice from 10.0.0.10 port 22345 ssh2
May 20 10:10:00 server sshd[1234]: Failed password for bob from 203.0.113.50 port 11111 ssh2
May 20 10:10:01 server sshd[1234]: Failed password for bob from 203.0.113.50 port 11112 ssh2
May 20 10:10:02 server sshd[1234]: Failed password for bob from 203.0.113.50 port 11113 ssh2
"""

SAMPLE_HTTP_LOG = """
192.168.1.200 - - [20/May/2026:09:00:01 +0000] "GET /index.html HTTP/1.1" 200 1234
192.168.1.201 - - [20/May/2026:09:00:05 +0000] "GET /admin/config.php HTTP/1.1" 403 512
10.0.0.99  - - [20/May/2026:09:00:10 +0000] "GET /../../../etc/passwd HTTP/1.1" 400 0
10.0.0.99  - - [20/May/2026:09:00:11 +0000] "GET /cgi-bin/test.cgi?cmd=ls HTTP/1.1" 200 88
192.168.1.100 - - [20/May/2026:09:01:00 +0000] "POST /login HTTP/1.1" 401 0
192.168.1.100 - - [20/May/2026:09:01:01 +0000] "POST /login HTTP/1.1" 401 0
192.168.1.100 - - [20/May/2026:09:01:02 +0000] "POST /login HTTP/1.1" 401 0
"""


# ---------------------------------------------------------------------------
# SSH Auth Log Parser
# ---------------------------------------------------------------------------

def parse_auth_log(log_text: str, fail_threshold: int = 3) -> dict:
    """Parse SSH auth log lines and flag potential brute-force attacks."""
    fail_pattern = re.compile(
        r'Failed password for (\S+) from ([\d.]+)'
    )
    success_pattern = re.compile(
        r'Accepted password for (\S+) from ([\d.]+)'
    )

    failures = defaultdict(list)   # ip → list of usernames attempted
    successes = []

    for line in log_text.strip().splitlines():
        m = fail_pattern.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            failures[ip].append(user)
        m2 = success_pattern.search(line)
        if m2:
            successes.append({"user": m2.group(1), "ip": m2.group(2)})

    alerts = []
    for ip, attempts in failures.items():
        if len(attempts) >= fail_threshold:
            alerts.append({
                "type":    "BRUTE_FORCE",
                "ip":      ip,
                "count":   len(attempts),
                "targets": list(set(attempts)),
                "message": f"⚠️  {len(attempts)} failed SSH attempts from {ip}"
            })

    return {"alerts": alerts, "successful_logins": successes, "total_failures": sum(len(v) for v in failures.values())}


# ---------------------------------------------------------------------------
# HTTP Log Parser — detect common web attacks
# ---------------------------------------------------------------------------

ATTACK_PATTERNS = {
    "Path Traversal":    re.compile(r'\.\./|\.\.\\\\'  ),
    "Command Injection": re.compile(r'cmd=|exec=|system\(' ),
    "Admin Probe":       re.compile(r'/admin|/config|/wp-admin', re.I),
    "SQL Injection":     re.compile(r"'\s*(or|and)\s*'?\s*\d|union\s+select", re.I),
}


def parse_http_log(log_text: str) -> list:
    """Scan Apache-format HTTP access log for suspicious patterns."""
    findings = []
    for line in log_text.strip().splitlines():
        for attack_type, pattern in ATTACK_PATTERNS.items():
            if pattern.search(line):
                ip_match = re.match(r'([\d.]+)', line)
                ip = ip_match.group(1) if ip_match else "unknown"
                findings.append({"attack": attack_type, "ip": ip, "line": line.strip()})
    return findings


if __name__ == "__main__":
    print("=" * 60)
    print(" SSH Auth Log Analysis")
    print("=" * 60)
    result = parse_auth_log(SAMPLE_AUTH_LOG, fail_threshold=3)
    for alert in result["alerts"]:
        print(alert["message"])
    print(f"Total failed attempts : {result['total_failures']}")
    print(f"Successful logins     : {result['successful_logins']}")

    print("\n" + "=" * 60)
    print(" HTTP Access Log — Attack Detection")
    print("=" * 60)
    http_findings = parse_http_log(SAMPLE_HTTP_LOG)
    for f in http_findings:
        print(f"  [{f['attack']}] from {f['ip']}")
        print(f"    → {f['line'][:100]}")
