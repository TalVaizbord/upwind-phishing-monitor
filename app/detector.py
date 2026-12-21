import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

# Commonly impersonated legitimate domains
TRUSTED_DOMAINS = {
    "paypal.com",
    "microsoft.com",
    "google.com",
    "gmail.com",
    "apple.com",
    "amazon.com",
    "aws.amazon.com",
    "netflix.com",
    "dhl.com",
    "upwind.io",
}

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ru", ".cn", ".click", ".zip", ".work", ".gq"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy"}

HIGH_RISK_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".msi", ".hta", ".iso"}
MEDIUM_RISK_EXTENSIONS = {".zip", ".rar", ".7z", ".docm", ".xlsm", ".html", ".htm"}

SUSPICIOUS_PHRASES = [
    "urgent",
    "immediately",
    "within 24 hours",
    "action required",
    "account suspended",
    "account has been suspended",
    "verify your account",
    "confirm your password",
    "unusual activity",
    "click here",
    "click below",
    "reset your password",
    "wire transfer",
    "update your billing",
    "unauthorized login",
]


def _normalize_lookalike(text: str) -> str:
    """Convert common character substitutions used in spoofing (e.g. paypa1 -> paypal)."""
    replacements = {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "@": "a",
        "rn": "m",
        "vv": "w",
    }
    normalized = text.lower()
    for fake, real in replacements.items():
        normalized = normalized.replace(fake, real)
    return normalized


def _extract_email_domain(header_value: str) -> str | None:
    match = re.search(r"[\w.+-]+@([\w.-]+\.[a-zA-Z]{2,})", header_value)
    return match.group(1).lower() if match else None

def _is_trusted_domain(domain: str) -> bool:
    """Return True for exact trusted domains and their legitimate subdomains (e.g. mail.paypal.com)."""
    return any(domain == trusted or domain.endswith(f".{trusted}") for trusted in TRUSTED_DOMAINS)

def parse_email_fields(raw_text: str) -> dict:
    """Extract basic headers (works for both plain-text files and standard .eml files)."""
    def find_header(name: str) -> str:
        match = re.search(rf"^{name}:\s*(.+)$", raw_text, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip() if match else ""

    return {
        "sender": find_header("From"),
        "reply_to": find_header("Reply-To"),
        "subject": find_header("Subject") or "(No Subject)",
    }


def check_suspicious_links(raw_text: str) -> list[dict]:
    indicators = []
    urls = re.findall(r"https?://[^\s<>\"']+", raw_text, re.IGNORECASE)
    ip_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

    seen_urls = set()
    for raw_url in urls:
        url = raw_url.rstrip(".,);]>")
        if url in seen_urls:
            continue
        seen_urls.add(url)

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue

        if ip_pattern.match(host):
            indicators.append({
                "category": "Suspicious Link",
                "severity": "High",
                "points": 25,
                "description": f"Link uses a raw IP address instead of a domain: {url}",
            })
            continue

        if host in URL_SHORTENERS:
            indicators.append({
                "category": "Suspicious Link",
                "severity": "Medium",
                "points": 15,
                "description": f"Link uses a URL shortener hiding its real destination: {url}",
            })

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            indicators.append({
                "category": "Suspicious Link",
                "severity": "Medium",
                "points": 15,
                "description": f"Link uses an uncommon or high-risk TLD ({host}): {url}",
            })

        if "@" in parsed.netloc:
            indicators.append({
                "category": "Suspicious Link",
                "severity": "High",
                "points": 25,
                "description": f"Link contains '@' credential/redirect obfuscation: {url}",
            })

    return indicators


def check_spoofed_sender(sender: str, reply_to: str) -> list[dict]:
    indicators = []
    sender_domain = _extract_email_domain(sender)
    reply_to_domain = _extract_email_domain(reply_to)

    if sender_domain and not _is_trusted_domain(sender_domain):
        normalized_sender = _normalize_lookalike(sender_domain)
        sender_root = normalized_sender.split(".")[0]

        for trusted in TRUSTED_DOMAINS:
            trusted_root = trusted.split(".")[0]

            # 1. Homoglyph / direct lookalike (e.g., paypa1.com, micros0ft.com)
            if normalized_sender == trusted:
                indicators.append({
                    "category": "Spoofed Sender",
                    "severity": "High",
                    "points": 35,
                    "description": f"Sender domain '{sender_domain}' mimics legitimate domain '{trusted}'.",
                })
                break

            # 2. Brand name embedded inside an untrusted domain (e.g., paypal-verify.xyz)
            if trusted_root in normalized_sender:
                indicators.append({
                    "category": "Spoofed Sender",
                    "severity": "High",
                    "points": 30,
                    "description": f"Sender domain '{sender_domain}' impersonates brand '{trusted_root}'.",
                })
                break

            # 3. Typosquatting similarity check (e.g., paypall.com)
            similarity = SequenceMatcher(None, sender_root, trusted_root).ratio()
            if similarity >= 0.80 and sender_root != trusted_root:
                indicators.append({
                    "category": "Spoofed Sender",
                    "severity": "High",
                    "points": 30,
                    "description": f"Sender domain '{sender_domain}' is suspiciously similar to '{trusted}'.",
                })
                break

    # 4. Reply-To mismatch
    if sender_domain and reply_to_domain and sender_domain != reply_to_domain:
        indicators.append({
            "category": "Spoofed Sender",
            "severity": "Medium",
            "points": 20,
            "description": f"Reply-To domain '{reply_to_domain}' does not match From domain '{sender_domain}'.",
        })

    return indicators


def check_suspicious_wording(raw_text: str) -> list[dict]:
    lowered = raw_text.lower()
    matched = [phrase for phrase in SUSPICIOUS_PHRASES if phrase in lowered]

    if not matched:
        return []

    # Cap wording score at 25 so legitimate emails with 1-2 urgent words don't cause false positives
    points = min(len(matched) * 8, 25)
    severity = "High" if len(matched) >= 3 else "Medium" if len(matched) == 2 else "Low"

    return [{
        "category": "Suspicious Wording",
        "severity": severity,
        "points": points,
        "description": f"Found {len(matched)} urgency/phishing phrase(s): {', '.join(matched[:5])}",
    }]


def check_attachments(raw_text: str) -> list[dict]:
    indicators = []
    # Match both simple "Attachment: file.ext" and MIME 'filename="file.ext"'
    patterns = [
        r"^Attachments?:\s*(.+)$",
        r'filename=["\']?([^"\'\s;]+)["\']?',
    ]

    found_files = set()
    for pattern in patterns:
        for match in re.findall(pattern, raw_text, re.IGNORECASE | re.MULTILINE):
            for item in match.split(","):
                filename = item.strip()
                if filename:
                    found_files.add(filename)

    for filename in sorted(found_files):
        lower = filename.lower()
        parts = lower.split(".")

        # Double extension trick (e.g., invoice.pdf.exe)
        if len(parts) >= 3 and f".{parts[-1]}" in HIGH_RISK_EXTENSIONS:
            indicators.append({
                "category": "Attachment Analysis",
                "severity": "High",
                "points": 35,
                "description": f"Suspicious double-extension executable attachment: {filename}",
            })
        elif any(lower.endswith(ext) for ext in HIGH_RISK_EXTENSIONS):
            indicators.append({
                "category": "Attachment Analysis",
                "severity": "High",
                "points": 30,
                "description": f"High-risk executable/script attachment detected: {filename}",
            })
        elif any(lower.endswith(ext) for ext in MEDIUM_RISK_EXTENSIONS):
            indicators.append({
                "category": "Attachment Analysis",
                "severity": "Medium",
                "points": 15,
                "description": f"Potentially risky archive or macro attachment detected: {filename}",
            })

    return indicators


def analyze_email(raw_text: str) -> dict:
    """Run all phishing checks on raw email text and return a structured risk report."""
    fields = parse_email_fields(raw_text)

    indicators = []
    indicators.extend(check_spoofed_sender(fields["sender"], fields["reply_to"]))
    indicators.extend(check_suspicious_links(raw_text))
    indicators.extend(check_suspicious_wording(raw_text))
    indicators.extend(check_attachments(raw_text))

    risk_score = min(sum(item["points"] for item in indicators), 100)

    if risk_score >= 60:
        risk_level = "High"
        is_phishing = True
        summary = "Likely PHISHING attempt detected. Do not click links or open attachments."
    elif risk_score >= 30:
        risk_level = "Medium"
        is_phishing = True
        summary = "Suspicious email with potential phishing indicators. Verify sender independently."
    else:
        risk_level = "Low"
        is_phishing = False
        summary = "Email appears legitimate. No major phishing indicators detected."

    return {
        "sender": fields["sender"] or "(Unknown)",
        "subject": fields["subject"],
        "risk_score": risk_score,
        "risk_level": risk_level,
        "is_phishing": is_phishing,
        "summary": summary,
        "indicators": indicators,
    }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python app/detector.py <path_to_email_file>")
        sys.exit(1)

    with open(sys.argv[1], "r", encoding="utf-8") as f:
        result = analyze_email(f.read())
    print(json.dumps(result, indent=2))