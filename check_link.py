from urllib.parse import urlparse
import re

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "free",
    "bonus",
    "kyc",
    "netbanking",
    "refund",
)

IP_ADDRESS_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def check_link(url: str) -> dict:
    cleaned = url.strip()
    if not cleaned:
        return {
            "url": url,
            "score": 0,
            "risk": "Invalid",
            "reasons": ["Empty URL provided."],
        }

    # Add a temporary scheme so urlparse can read the host reliably
    normalized = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlparse(normalized)

    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    reasons = []
    score = 0

    if not host or "." not in host:
        return {
            "url": cleaned,
            "score": 0,
            "risk": "Invalid",
            "reasons": ["Could not detect a valid domain name."],
        }

    # 1. Missing HTTPS
    if parsed.scheme != "https":
        score += 20
        reasons.append("Does not use HTTPS (connection is not encrypted).")

    # 2. Raw IP address instead of a domain name
    if IP_ADDRESS_PATTERN.match(host):
        score += 30
        reasons.append("Uses a raw IP address instead of a domain name.")

    # 3. '@' trick (text before '@' can mislead readers)
    authority = normalized.split("://", 1)[1].split("/", 1)[0]
    if "@" in authority:
        score += 25
        reasons.append("Contains '@' in the link authority (redirect/masking trick).")

    # 4. Punycode / internationalized lookalike domains
    if "xn--" in host:
        score += 25
        reasons.append("Contains punycode ('xn--'), often used in lookalike domains.")

    # 5. Too many subdomains
    subdomain_count = max(0, host.count(".") - 1)
    if subdomain_count >= 3:
        score += 15
        reasons.append(f"Has {subdomain_count} subdomains, which can hide the real site.")

    # 6. Unusually long URL
    if len(cleaned) > 90:
        score += 10
        reasons.append("URL is unusually long.")

    # 7. Suspicious phishing keywords in host or path
    matched_words = [word for word in SUSPICIOUS_KEYWORDS if word in f"{host}{path_and_query}"]
    if matched_words:
        score += min(20, 10 * len(matched_words))
        reasons.append(f"Contains suspicious keywords: {', '.join(matched_words)}.")

    score = min(100, score)

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    if not reasons:
        reasons.append("No basic heuristic red flags detected.")

    return {
        "url": cleaned,
        "score": score,
        "risk": risk,
        "reasons": reasons,
    }


def main() -> None:
    sample_urls = [
        "https://github.com",
        "http://192.168.1.10/login/verify",
        "https://accounts.google.com.security-check-update.example/signin",
        "https://xn--pypal-4ve.com/account",
    ]

    print("=== Sample Checks ===")
    for sample in sample_urls:
        result = check_link(sample)
        print(f"\nURL:   {result['url']}")
        print(f"Score: {result['score']}/100 ({result['risk']})")
        for reason in result["reasons"]:
            print(f"  - {reason}")

    print("\n=== Interactive Mode (press Enter on empty line to quit) ===")
    while True:
        user_url = input("\nEnter a URL to check: ").strip()
        if not user_url:
            break
        result = check_link(user_url)
        print(f"Score: {result['score']}/100 ({result['risk']})")
        for reason in result["reasons"]:
            print(f"  - {reason}")


if __name__ == "__main__":
    main()