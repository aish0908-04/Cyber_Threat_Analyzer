"""Local, explainable screening features for the academic Cyber Threat Analyser."""
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "banking",
    "password", "confirm", "wallet", "free", "gift", "urgent",
    "suspended", "unlock", "payment", "invoice", "limited"
]


def extract_urls(text):
    matches = re.findall(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", text or "", flags=re.IGNORECASE)
    return [item.rstrip(".,;:!?)]}") for item in matches]


def _parsed_url(value):
    value = (value or "").strip()
    if not value:
        raise ValueError("Please enter a URL.")
    if len(value) > 2048:
        raise ValueError("URL is too long (maximum 2,048 characters).")
    candidate = value if "://" in value else "https://" + value
    parsed = urlparse(candidate)
    host = parsed.hostname or ""
    if (parsed.scheme.lower() not in {"http", "https"} or not host
            or any(ch.isspace() for ch in host) or host.startswith(".") or ".." in host):
        raise ValueError("Enter a valid HTTP or HTTPS URL, such as https://example.com.")
    return parsed


def url_features(text):
    text = text or ""
    urls = extract_urls(text)
    sample = urls[0] if urls else text
    candidate = sample if "://" in sample else "http://" + sample
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    return [
        len(urls), int("@" in sample),
        int(bool(re.search(r"\d{1,3}(?:\.\d{1,3}){3}", host))),
        int(host.count("-") >= 2), int(len(host) > 25),
        int(parsed.scheme.lower() != "https"),
        sum(word in (sample + " " + text).lower() for word in SUSPICIOUS_WORDS),
        int(len(sample) > 75)
    ]


def inspect_url(value):
    parsed = _parsed_url(value)
    host = (parsed.hostname or "").lower()
    indicators, score = [], 0
    if parsed.scheme.lower() != "https":
        indicators.append("Connection is not using HTTPS")
        score += 15
    if "@" in parsed.netloc:
        indicators.append("An @ symbol appears in the authority section")
        score += 25
    if re.search(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        indicators.append("Host is an IP address rather than a conventional domain")
        score += 25
    if host.count("-") >= 2:
        indicators.append("Domain contains multiple hyphens")
        score += 15
    if len(host) > 25:
        indicators.append("Domain name is unusually long")
        score += 10
    if any(word in (host + parsed.path).lower() for word in SUSPICIOUS_WORDS):
        indicators.append("URL contains words often used in deceptive links")
        score += 15
    if host.startswith("xn--") or ".xn--" in host:
        indicators.append("Internationalised/punycode domain: verify the spelling carefully")
        score += 20
    if not parsed.path and not parsed.query and not parsed.fragment:
        indicators.append("No path or query indicators found")
    score = min(100, score)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return {
        "domain": host, "risk_score": score, "risk_level": level,
        "indicators": indicators,
        "note": "Heuristic screening only. The application does not visit this URL, resolve its reputation, or query live threat-intelligence feeds. A low score does not prove a link is safe."
    }


def analyse_password(password):
    if len(password) > 256:
        raise ValueError("Password sample is too long (maximum 256 characters).")
    checks = {
        "At least 10 characters": len(password) >= 10,
        "Contains lowercase letters": bool(re.search(r"[a-z]", password)),
        "Contains uppercase letters": bool(re.search(r"[A-Z]", password)),
        "Contains numbers": bool(re.search(r"\d", password)),
        "Contains special characters": bool(re.search(r"[^A-Za-z0-9]", password)),
        "Avoids common patterns": not bool(re.search(r"(1234|password|qwerty|admin|1111|letmein)", password, re.I)),
        "Avoids repeated characters": not bool(re.search(r"(.)\1{2,}", password)),
    }
    points = sum(checks.values())
    score = round(points / len(checks) * 100)
    strength = "Strong" if points >= 6 and len(password) >= 10 else "Moderate" if points >= 4 else "Weak"
    return {
        "strength": strength, "score": score, "checks": checks,
        "suggestions": [name for name, passed in checks.items() if not passed],
        "message": "Use a unique passphrase and a password manager. This sample is evaluated in memory only and is never stored."
    }
