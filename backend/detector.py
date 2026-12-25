"""Rule-based detection, hybrid scoring and the response playbook."""
import ipaddress
import re
from urllib.parse import urlparse

# Brand keyword -> official registered domains (extend this list as needed)
SBI = {"sbi.co.in", "sbi.bank.in", "onlinesbi.sbi", "onlinesbi.com"}
HDFC = {"hdfcbank.com", "hdfc.bank.in"}
ICICI = {"icicibank.com", "icici.bank.in"}
BRANDS = {
    "sbi": SBI, "onlinesbi": SBI, "hdfc": HDFC, "hdfcbank": HDFC,
    "icici": ICICI, "icicibank": ICICI,
    "google": {"google.com", "google.co.in"},
    "amazon": {"amazon.in", "amazon.com"},
    "paytm": {"paytm.com"}, "phonepe": {"phonepe.com"},
}
OFFICIAL = set().union(*BRANDS.values())
TWO_PART = {"co.in", "bank.in", "org.in", "net.in", "gov.in", "ac.in", "co.uk", "com.au"}
BAD_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "work", "buzz", "rest"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"}
URL_WORDS = ["login", "verify", "kyc", "update", "secure", "reward", "otp", "unblock", "refund"]
URL_REGEX = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b[\w-]+(?:\.[\w-]+)*\.(?:com|in|xyz|top|net|org|ly)\b(?:/[^\s<>\"']*)?", re.I)

# (pattern, points, explanation)
TEXT_RULES = [
    (r"urgent|immediately|today|within \d+ ?(hours?|hrs?)|last chance|expir", 15, "Creates urgency"),
    (r"blocked|suspended|deactivat|frozen|legal action|arrest|penalty", 20, "Threatens you"),
    (r"\bkyc\b|pan card|aadhaar|verify your (account|identity)", 20, "Asks for KYC / identity verification"),
    (r"(share|send|enter|confirm|provide).{0,30}\b(otp|pin|password|cvv|card number)", 30, "Asks for secret credentials"),
    (r"(registration|processing|joining|training|verification) (fee|charge)|security deposit|refundable|pay (rs|inr|₹)", 30, "Demands an upfront payment"),
    (r"congratulations|selected|shortlisted|internship|work from home|lottery|prize|cashback", 15, "Job, internship or prize lure"),
    (r"whatsapp|telegram", 15, "Moves you to a private chat app"),
    (r"\.apk\b|anydesk|teamviewer|quicksupport", 30, "Asks you to install an app or remote-access tool"),
]


def levenshtein(a: str, b: str) -> int:
    """Number of single-character edits needed to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def get_host(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    parts = host.split(".")
    size = 3 if ".".join(parts[-2:]) in TWO_PART else 2
    return ".".join(parts[-size:])


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_brand(host: str):
    """Return a reason if the host imitates a protected brand, else None."""
    for token in re.split(r"[.\-]", host):
        # Undo common look-alike tricks: rn->m, 0->o, 1->l
        clean = token.replace("rn", "m").replace("0", "o").replace("1", "l")
        for brand in BRANDS:
            allowed = 2 if len(brand) >= 9 else 1 if len(brand) >= 5 else 0
            if clean == brand or (len(brand) >= 4 and brand in clean) or levenshtein(clean, brand) <= allowed:
                return f"Impersonates '{brand}' but is not its official domain"
    return None


def analyze_url(url: str) -> dict:
    url = url.strip()
    host = get_host(url)
    if not host or ("." not in host and not is_ip(host)):
        return {"score": 40, "reasons": ["This is not a valid web address"]}

    score, reasons = 0, []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    if url.lower().startswith("http://"):
        add(15, "Uses unencrypted HTTP")
    if "@" in url.split("//")[-1].split("/")[0]:
        add(30, "'@' in the address hides the real destination")

    if registered_domain(host) in OFFICIAL:
        reasons.append("Domain is on the official brand list")
        return {"score": min(score, 100), "reasons": reasons}

    if is_ip(host):
        add(40, "Uses a raw IP address instead of a domain name")
    else:
        brand_reason = check_brand(host)
        if brand_reason:
            add(50, brand_reason)
        if host.split(".")[-1] in BAD_TLDS:
            add(20, "Domain ending is often abused by scammers")
        if "xn--" in host:
            add(30, "Punycode domain (possible look-alike characters)")
        if host.count(".") >= 4:
            add(15, "Unusually many subdomains")
        if host.count("-") >= 2:
            add(10, "Several hyphens in the domain")
        if registered_domain(host) in SHORTENERS:
            add(35, "Shortened link hides the destination")
    if any(word in url.lower() for word in URL_WORDS):
        add(15, "Contains bait words such as login, verify or KYC")
    if len(url) > 100:
        add(10, "Very long URL")
    return {"score": min(score, 100), "reasons": reasons or ["No suspicious URL patterns found"]}


def analyze_text(text: str) -> dict:
    lower = text.lower()
    # Genuine warnings like "never share your OTP" must not count against a message
    lower = re.sub(r"(do not|don't|never) (share|send)[^.!\n]*", "", lower)
    score, reasons = 0, []
    for pattern, points, reason in TEXT_RULES:
        if re.search(pattern, lower):
            score += points
            reasons.append(reason)

    if lower.startswith("upi://"):
        score += 35
        reasons.append("UPI payment request: scanning and entering your PIN SENDS money")

    links = [u.rstrip(".,)") for u in URL_REGEX.findall(text)]
    if links:
        worst = max((analyze_url(u) for u in links[:10]), key=lambda r: r["score"])
        score += int(worst["score"] * 0.6)
        if worst["score"] >= 35:
            reasons += ["Link: " + r for r in worst["reasons"]]
    return {"score": min(score, 100), "reasons": reasons or ["No common scam patterns found"]}


def risk_label(score: int) -> str:
    return "HIGH" if score >= 65 else "MEDIUM" if score >= 35 else "LOW"


def playbook(label: str) -> list:
    return {
        "LOW": [
            "No strong warning signs, but this does not prove it is safe.",
            "Open banking sites by typing the address yourself.",
            "Never share OTPs, PINs or passwords.",
        ],
        "MEDIUM": [
            "Do not click links, reply or pay yet.",
            "Verify with the organisation using contacts from its official website.",
            "Block and report the sender if you cannot verify it.",
        ],
        "HIGH": [
            "Stop: do not click, reply, pay or install anything.",
            "If money or bank details were shared, call 1930 immediately and contact your bank to freeze the card/account/UPI.",
            "Report at https://cybercrime.gov.in",
            "From a clean device, change exposed passwords, enable 2FA and sign out other sessions.",
            "Uninstall any app the sender asked you to install and run a security scan.",
            "Keep screenshots, messages, headers and transaction IDs as evidence.",
        ],
    }[label]


def build_result(rule: dict, ai) -> dict:
    """Hybrid score: 50% rules + 50% AI. Rules only if the AI is unavailable."""
    final = round(0.5 * rule["score"] + 0.5 * ai["score"]) if ai else rule["score"]
    label = risk_label(final)
    return {
        "score": final, "label": label,
        "rule_score": rule["score"], "ai_score": ai["score"] if ai else None,
        "reasons": rule["reasons"], "ai_reasons": ai["reasons"] if ai else [],
        "playbook": playbook(label),
    }
