"""
Phishing URL & Email Detector (Heuristic)
==========================================
Tutor: Remigiusz Ungeheuer
Topic: Social Engineering & Threat Intelligence

Learning Objectives:
  1. Understand URL manipulation techniques used in phishing
  2. Learn heuristic red-flag detection
  3. Appreciate why human + technical layers are both needed

NOTE: This is a heuristic demo, NOT a production anti-phishing engine.
"""

import re
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# URL Heuristic Analyser
# ---------------------------------------------------------------------------

SUSPICIOUS_KEYWORDS = [
    "secure", "login", "update", "verify", "account", "banking",
    "confirm", "unusual", "suspended", "paypal", "amazon", "microsoft",
]

LEGITIMATE_TLDS = {".com", ".org", ".net", ".edu", ".gov", ".co.uk"}
HIGH_RISK_TLDS  = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click"}


def analyse_url(url: str) -> dict:
    """Score a URL for phishing indicators."""
    flags = []
    score = 0

    parsed = urlparse(url if url.startswith("http") else "http://" + url)
    domain = parsed.netloc.lower()
    path   = parsed.path.lower()
    full   = url.lower()

    # 1. IP address instead of domain name
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}', domain):
        flags.append("IP address used instead of domain")
        score += 30

    # 2. Excessive subdomains (e.g. secure.paypal.login.evil.com)
    subdomain_count = domain.count(".") - 1
    if subdomain_count >= 3:
        flags.append(f"Excessive subdomains ({subdomain_count})")
        score += 20

    # 3. Suspicious keywords in domain
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in domain:
            flags.append(f"Suspicious keyword in domain: '{kw}'")
            score += 15
            break

    # 4. High-risk TLD
    for tld in HIGH_RISK_TLDS:
        if domain.endswith(tld):
            flags.append(f"High-risk TLD: {tld}")
            score += 25
            break

    # 5. Very long URL
    if len(url) > 100:
        flags.append(f"URL unusually long ({len(url)} chars)")
        score += 10

    # 6. @ symbol in URL (redirects to right-hand side)
    if "@" in full:
        flags.append("@ symbol in URL (credential bypass trick)")
        score += 30

    # 7. HTTPS absent
    if not url.lower().startswith("https"):
        flags.append("No HTTPS (plaintext connection)")
        score += 15

    # 8. Punycode / homograph
    if "xn--" in domain:
        flags.append("Punycode domain (possible homograph attack)")
        score += 25

    risk = "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    return {"url": url, "risk": risk, "score": score, "flags": flags}


def print_report(result: dict) -> None:
    print(f"\nURL     : {result['url']}")
    print(f"Risk    : {result['risk']} (score: {result['score']}/100+)")
    if result["flags"]:
        print("Flags   :")
        for f in result["flags"]:
            print(f"  ⚠  {f}")
    else:
        print("Flags   : None detected")


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com/search?q=cybersecurity",
        "http://192.168.1.1/login/verify-account",
        "http://secure-paypal-login.update.account.tk/confirm",
        "https://аpple.com/login",   # Cyrillic 'а' homograph
        "http://amazon.com@evil.com/account/update",
    ]
    for url in test_urls:
        print_report(analyse_url(url))
