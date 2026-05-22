# Lesson Plan: Network Security Fundamentals
**Tutor:** Remigiusz Ungeheuer  
**Duration:** 6 weeks × 2 hours  
**Level:** Beginner → Intermediate

---

## Week 1 — TCP/IP & the OSI Model
- OSI layers 1–7 with real-world examples
- IP addressing, subnetting (CIDR notation)
- **Lab:** Wireshark capture on local network
- **Code demo:** `03_network_sniffer/sniffer_demo.py`

## Week 2 — Reconnaissance & Scanning
- Passive vs active reconnaissance
- Port scanning theory (SYN, connect, UDP scans)
- **Lab:** Scan localhost with our port scanner
- **Code demo:** `01_port_scanner/port_scanner.py`

## Week 3 — Vulnerability Assessment
- CVE / NVD / CVSS explained
- Nessus & OpenVAS walkthrough
- **Lab:** Scan a Metasploitable VM
- **Code demo:** `04_vulnerability_scanner/vuln_scanner.py`

## Week 4 — Authentication & Passwords
- Hashing algorithms: MD5 → SHA-3 → bcrypt → argon2
- MFA, password managers, credential stuffing
- **Lab:** Crack a SHA-1 hash with hashcat wordlist
- **Code demo:** `02_password_auditor/password_auditor.py`

## Week 5 — Cryptography in Practice
- Symmetric vs asymmetric encryption
- TLS/HTTPS handshake walkthrough
- **Lab:** Encrypt a file with AES-256-GCM
- **Code demo:** `06_cipher_toolkit/cipher_toolkit.py`

## Week 6 — Log Analysis & Incident Response
- SIEM concepts (Splunk / ELK overview)
- Brute-force detection rules
- **Lab:** Parse a real auth.log from a Raspberry Pi honeypot
- **Code demo:** `05_log_analyser/log_analyser.py`

---

## Assessment
- Weekly quiz (10 questions, auto-marked)
- Practical lab report (500 words + screenshots)
- Final project: full vulnerability assessment of a target VM
