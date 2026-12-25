"""WHOIS/SSL checks, QR decoding, screenshot OCR and .eml header analysis."""
import re
import socket
import ssl
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.utils import parseaddr
from functools import lru_cache

from backend.detector import analyze_text, get_host, is_ip, registered_domain


def domain_checks(url: str) -> dict:
    """Extra risk points from domain age (WHOIS) and the SSL certificate."""
    host = get_host(url)
    score, reasons = 0, []
    if not host or is_ip(host):
        return {"score": 0, "reasons": ["WHOIS/SSL skipped (no domain name)"]}

    try:
        import whois  # from the python-whois package
        created = whois.whois(registered_domain(host)).creation_date
        if isinstance(created, list):
            created = created[0]
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - created).days
        reasons.append(f"Domain age: {age} days")
        if age < 30:
            score += 30
            reasons.append("Domain was registered less than 30 days ago")
        elif age < 180:
            score += 15
            reasons.append("Domain is less than 6 months old")
    except Exception:  # WHOIS servers fail in many different ways
        reasons.append("Domain age unavailable")

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                expires = secure.getpeercert()["notAfter"]
        reasons.append(f"Valid SSL certificate (expires {expires})")
    except ssl.SSLCertVerificationError:
        score += 30
        reasons.append("SSL certificate is invalid, expired or mismatched")
    except (OSError, ValueError):
        reasons.append("Could not connect to check the SSL certificate")
    return {"score": score, "reasons": reasons}


def decode_qr(image_bytes: bytes) -> str:
    import cv2
    import numpy as np
    image = cv2.imdecode(np.frombuffer(image_bytes, np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Not a readable image")
    data, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
    if not data:
        raise ValueError("No QR code found. Try a sharper, straight image")
    return data


@lru_cache(maxsize=1)
def _ocr_reader():
    import easyocr  # lazy import: slow to load, so only when first needed
    return easyocr.Reader(["en"], gpu=False)


def extract_text(image_bytes: bytes) -> str:
    try:
        lines = _ocr_reader().readtext(image_bytes, detail=0)
    except Exception as error:
        raise ValueError(f"OCR failed: {error}")
    if not lines:
        raise ValueError("No text found in the image")
    return "\n".join(lines)


def analyze_eml(raw: bytes) -> dict:
    """Return rule score, reasons and a text version of the email."""
    message = message_from_bytes(raw, policy=policy.default)
    if not message.get("From"):
        raise ValueError("This does not look like a .eml email (no From header)")

    def domain_of(header):
        address = parseaddr(str(message.get(header, "")))[1].lower()
        return registered_domain(address.split("@")[-1]) if "@" in address else ""

    score, reasons = 0, []
    sender = domain_of("From")
    for header, points in (("Reply-To", 25), ("Return-Path", 20)):
        other = domain_of(header)
        if other and other != sender:
            score += points
            reasons.append(f"{header} domain ({other}) differs from From domain ({sender})")

    # These results are added by the receiving mail server
    auth = " ".join(str(v) for v in message.get_all("Authentication-Results", [])).lower()
    for check, points in (("spf", 20), ("dkim", 20), ("dmarc", 25)):
        found = re.search(rf"\b{check}=(\w+)", auth)
        result = found.group(1) if found else "missing"
        reasons.append(f"{check.upper()}: {result}")
        if result in ("fail", "softfail"):
            score += points

    try:
        part = message.get_body(preferencelist=("plain", "html"))
        body = part.get_content() if part else ""
    except (LookupError, ValueError):
        body = ""
    text = f"From: {message.get('From')}\nSubject: {message.get('Subject', '')}\n\n{body}"
    content = analyze_text(f"{message.get('Subject', '')}\n{body}")
    score += int(content["score"] * 0.6)
    if content["score"]:
        reasons += content["reasons"]
    return {"score": min(score, 100), "reasons": reasons, "text": text}
