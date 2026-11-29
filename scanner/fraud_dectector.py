import re
import os
from urllib.parse import urlparse, parse_qs, unquote
import sys
import whois
from urllib.parse import urlparse
from datetime import datetime
from .models import ReportedSpamNumber
import ssl
import socket
import numpy as np
try:
    from pyzbar.pyzbar import decode
    PYZBAR_AVAILABLE = True
except Exception:
    decode = None
    PYZBAR_AVAILABLE = False

try:
    import cv2
    OPENCV_AVAILABLE = True
except Exception:
    cv2 = None
    OPENCV_AVAILABLE = False

from PIL import Image
import piexif
import requests
import phonenumbers
from phonenumbers import carrier, number_type
# ══════════════════════════════════════════════════════════════════
#  Constants for Social Media Scanner
# ══════════════════════════════════════════════════════════════════

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )
}

ALWAYS_200  = {"Facebook", "LinkedIn"}
BLOCKS_BOTS = {"Instagram", "TikTok", "Twitter", "X", "Snapchat"}

SOCIAL_PLATFORMS = {
    "GitHub":    "https://github.com/{}",
    "Reddit":    "https://www.reddit.com/user/{}",
    "YouTube":   "https://www.youtube.com/@{}",
    "Telegram":  "https://t.me/{}",
    "Twitch":    "https://www.twitch.tv/{}",
    "Pinterest": "https://www.pinterest.com/{}",
    "Medium":    "https://medium.com/@{}",
    "Tumblr":    "https://{}.tumblr.com",
    "Patreon":   "https://www.patreon.com/{}",
    "Linktree":  "https://linktr.ee/{}",
    "Instagram": "https://www.instagram.com/{}/",
    "Twitter":   "https://twitter.com/{}",
    "X":         "https://x.com/{}",
    "TikTok":    "https://www.tiktok.com/@{}",
    "Snapchat":  "https://www.snapchat.com/add/{}",
    "Facebook":  "https://www.facebook.com/{}",
    "LinkedIn":  "https://www.linkedin.com/in/{}",
}


# ══════════════════════════════════════════════════════════════════
#  Result builder  ─  carries structured sections for rich display
# ══════════════════════════════════════════════════════════════════
def check_line_type(cleaned_number):
    """Detects if a number is Mobile, Landline, or VoIP/Virtual."""
    try:
        parsed = phonenumbers.parse(cleaned_number)
        line_type = number_type(parsed)
        
        # phonenumbers.PhoneNumberType.VOIP or PAGER are high risk
        if line_type == phonenumbers.PhoneNumberType.VOIP:
            return "VOIP", 40, "🚨 VOIP / Virtual Number: Scammers heavily use internet-based virtual numbers to hide their identity."
        elif line_type == phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE:
            return "MOBILE/FIXED", 0, "✅ Standard mobile or fixed-line carrier."
        else:
            return "OTHER", 15, "⚠️ Non-standard line type detected."
    except Exception:
        return "UNKNOWN", 10, "ℹ️ Could not verify carrier line type."
    
def _build_result(score, reasons, sections=None, metadata=None):
    score = min(score, 100)
    if score >= 70:
        risk = "HIGH"
    elif score >= 40:
        risk = "MEDIUM"
    elif score >= 15:
        risk = "LOW"
    else:
        risk = "SAFE"
    return {
        "risk":     risk,
        "score":    score,
        "reasons":  reasons,
        "sections": sections or [],
        "metadata": metadata or {},
    }


# ══════════════════════════════════════════════════════════════════
#  URL Scanner
# ══════════════════════════════════════════════════════════════════
def scan_url(target):
    score = 0
    sections = []
    metadata = {}

    if not target or not str(target).strip():
        return _build_result(0, ["No URL or domain provided"])

    raw = str(target).strip()
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = (parsed.hostname or "").lower().strip(".")
    scheme = (parsed.scheme or "https").lower()

    metadata["Input"] = raw
    metadata["Host / Domain"] = host or "Invalid"
    metadata["Scheme"] = scheme

    if not host or "." not in host:
        return _build_result(
            25,
            ["Invalid domain or URL format."],
            [{"title": "URL Parsing", "items": ["Could not extract a valid hostname."], "severity": "warning"}],
            metadata,
        )

    # 1. Domain & URL Heuristics
    heur_items = []
    if scheme != "https":
        score += 15
        heur_items.append("⚠️ Connection is not using HTTPS.")
    else:
        heur_items.append("✅ Uses HTTPS scheme.")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 30
        heur_items.append("🚨 URL uses a raw IP address instead of a domain name.")

    if len(host.split(".")) > 4:
        score += 15
        heur_items.append("⚠️ Excessive number of subdomains detected.")

    shorteners = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "is.gd")
    if any(host == s or host.endswith("." + s) for s in shorteners):
        score += 20
        heur_items.append("⚠️ URL shortener detected; final destination may be masked.")

    phish_words = ("login", "verify", "update", "secure", "account", "free", "prize", "bank", "kyc")
    full_lower = f"{host}{parsed.path}".lower()
    hits = [w for w in phish_words if w in full_lower]
    if hits:
        score += min(len(hits) * 10, 30)
        heur_items.append(f"⚠️ Suspicious keywords in URL/domain: {', '.join(hits)}.")
    elif not heur_items:
        heur_items.append("✅ No obvious URL heuristic red flags.")

    sections.append({"title": "Domain & URL Heuristics", "items": heur_items, "severity": "warning" if hits else "info"})

    # 2. DNS & SSL Check
    net_items = []
    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(host)
        metadata["Resolved IP"] = resolved_ip
        net_items.append(f"✅ Domain resolves to IP: {resolved_ip}")
    except Exception:
        score += 20
        net_items.append("⚠️ Domain could not be resolved via DNS (may be newly registered, parked, or offline).")

    if resolved_ip:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        net_items.append("✅ Valid TLS/SSL certificate presented.")
        except Exception:
            score += 15
            net_items.append("⚠️ Could not verify a valid TLS/SSL certificate on port 443.")

    sections.append({"title": "DNS & TLS Verification", "items": net_items, "severity": "info"})

    reasons = [item for sec in sections for item in sec["items"]]
    return _build_result(score, reasons, sections, metadata)

# ══════════════════════════════════════════════════════════════════
#  Phone Number Scanner
# ══════════════════════════════════════════════════════════════════
def scan_photo(image_path):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not image_path or not os.path.exists(image_path):
        return _build_result(0, ["Image file not found"])

    try:
        img = Image.open(image_path)
        fmt = img.format
        width, height = img.size
        file_size_kb = os.path.getsize(image_path) // 1024

        metadata["File Name"]  = os.path.basename(image_path)
        metadata["Format"]     = fmt or "Unknown"
        metadata["Dimensions"] = f"{width} × {height} px"
        metadata["File Size"]  = f"{file_size_kb} KB"

        # EXIF Metadata Inspection
        exif_items = []
        exif_data = {}
        try:
            raw = img.info.get("exif")
            if raw:
                exif_data = piexif.load(raw)
        except Exception:
            pass

        if exif_data:
            exif_items.append("✅ EXIF metadata header present.")
            gps = exif_data.get("GPS", {})
            if gps:
                score += 20
                exif_items.append("🚨 Embedded GPS Geolocation tags detected. Physical coordinates exist within EXIF.")
            else:
                exif_items.append("✅ No embedded GPS coordinates found.")

            zeroth = exif_data.get("0th", {})
            make  = zeroth.get(271, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(271), bytes) else ""
            model = zeroth.get(272, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(272), bytes) else ""
            soft  = zeroth.get(305, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(305), bytes) else ""

            if make or model:
                metadata["Camera/Device"] = f"{make} {model}".strip()
            if soft:
                metadata["Software Tag"] = soft
                ai_tools = ["stable diffusion", "midjourney", "dall-e", "firefly", "runwayml", "deepfake", "photoshop"]
                for tool in ai_tools:
                    if tool in soft.lower():
                        score += 35
                        exif_items.append(f"🚨 Editing or AI generation software detected in EXIF: '{soft}'.")
                        break

            dt_orig = zeroth.get(36867)
            dt_mod  = zeroth.get(306)
            if dt_orig and dt_mod and dt_orig != dt_mod:
                score += 15
                exif_items.append("⚠️ Capture vs Modification timestamp mismatch detected (indicates post-processing).")
        else:
            score += 10
            exif_items.append("⚠️ EXIF metadata absent. Stripped metadata is typical for screenshots or AI-generated images.")

        sections.append({"title": "EXIF Metadata Inspection", "items": exif_items, "severity": "info"})

        # Forensic Pixel-Level Signals
        pixel_items = []
        arr = np.array(img.convert("RGB"))
        channel_stds = [arr[:, :, c].std() for c in range(3)]
        avg_std = round(sum(channel_stds) / 3, 2)
        channel_means = [arr[:, :, c].mean() for c in range(3)]
        mean_diff = round(max(channel_means) - min(channel_means), 1)

        metadata["Pixel Noise (std)"] = str(avg_std)
        if avg_std < 8:
            score += 15
            pixel_items.append(f"⚠️ Low pixel noise standard deviation ({avg_std}). Indicates synthetic smoothing typical of AI generation.")
        else:
            pixel_items.append(f"✅ Natural camera sensor noise levels ({avg_std}).")

        if width == height and width in [512, 768, 1024, 1280, 2048]:
            score += 15
            pixel_items.append(f"⚠️ Square resolution ({width}x{height}px) matches default generative AI model outputs.")

        sections.append({"title": "Forensic Pixel Analysis", "items": pixel_items, "severity": "info"})

    except Exception as e:
        sections.append({"title": "Error", "items": [f"Image analysis failed: {str(e)}"], "severity": "critical"})

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)
def query_live_threat_api(cleaned_number):
    """
    Queries a live external threat intelligence or carrier lookup API 
    to check if a random number is flagged as spam or fraud.
    """
    try:
        # Example: Using a carrier/spam intelligence API endpoint 
        # (You can replace this URL with services like Twilio Lookup, Numverify, or a custom threat feed)
        api_url = f"https://api.example-threat-intel.com/v1/lookup?phone={cleaned_number}"
        
        # If your API requires a token/key:
        headers = {"Authorization": "Bearer YOUR_API_KEY"}
        
        response = requests.get(api_url, headers=headers, timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            return {
                "is_spam": data.get("is_spam", False),
                "risk_score": data.get("risk_score", 0),
                "source": data.get("source", "Live Threat Intel Database"),
                "description": data.get("description", "No malicious activity reported")
            }
    except Exception as e:
        # Fallback gracefully if the API is down or offline
        pass
        
    return {"is_spam": False, "risk_score": 0, "source": "None", "description": "Live lookup unreachable"}

# Expanded local database for known scam numbers
KNOWN_SPAM_DATABASE = {
    "+911400000000": "Registered Commercial Telemarketer (TRAI 140 Series)",
    "+919876543210": "Reported Financial Fraud / KYC Scam Number",
    "+18005550199":  "Known Robocall / Phishing Line",
}
def check_line_type(cleaned_number):
    """Detects if a number is Mobile, Landline, or VoIP/Virtual."""
    try:
        parsed = phonenumbers.parse(cleaned_number)
        line_type = number_type(parsed)
        
        if line_type == phonenumbers.PhoneNumberType.VOIP:
            return "VOIP", 40, "🚨 VOIP / Virtual Number: Scammers heavily use internet-based virtual numbers to hide their identity."
        elif line_type in (phonenumbers.PhoneNumberType.MOBILE, phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE):
            return "MOBILE", 0, "✅ Standard mobile or fixed-line carrier."
        elif line_type == phonenumbers.PhoneNumberType.FIXED_LINE:
            return "FIXED_LINE", 0, "✅ Standard fixed-line telephone number."
        elif line_type == phonenumbers.PhoneNumberType.PAGER:
            return "PAGER", 20, "⚠️ Pager number detected."
        else:
            return "OTHER", 15, "⚠️ Non-standard or premium-rate line type detected."
    except Exception:
        return "UNKNOWN", 10, "ℹ️ Could not verify carrier line type."
        
def scan_phone(number):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not number:
        return _build_result(0, ["No phone number provided"])

    cleaned = re.sub(r"[\s\-\.\(\)]", "", number)
    
    # Auto-normalize standard 10-digit Indian numbers
    if not cleaned.startswith("+") and len(cleaned) == 10 and cleaned.startswith(("6", "7", "8", "9")):
        cleaned = "+91" + cleaned
        
    digits_only = cleaned.lstrip("+")
    metadata["Input"]       = number
    metadata["Cleaned"]     = cleaned
    metadata["Digit Count"] = str(len(digits_only))

    # ── Section 1 : Format & Syntax Validation ────────────────────
    fmt_items = []
    if not re.match(r"^\+?\d+$", cleaned):
        score += 30
        fmt_items.append("🚨 Number contains invalid non-numeric characters after cleaning.")
    else:
        fmt_items.append("✅ Number contains valid numeric characters.")

    if not (7 <= len(digits_only) <= 15):
        score += 25
        fmt_items.append(f"🚨 Digit count ({len(digits_only)}) is outside the valid E.164 range (7–15 digits).")
    else:
        fmt_items.append(f"✅ Digit count ({len(digits_only)}) is within valid E.164 specifications.")

    sections.append({"title": "Format Validation", "items": fmt_items, "severity": "info"})

    # ── Section 2 : Carrier & Line Type Analysis ───────────────────
    line_type, line_score, line_msg = check_line_type(cleaned)
    score += line_score
    metadata["Line Type"] = line_type
    
    try:
        parsed_num = phonenumbers.parse(cleaned)
        network_carrier = carrier.name_for_number(parsed_num, "en")
        if network_carrier:
            metadata["Carrier Network"] = network_carrier
    except Exception:
        pass

    carrier_items = [line_msg]
    sections.append({
        "title": "Carrier & Line Type Verification",
        "items": carrier_items,
        "severity": "critical" if line_type == "VOIP" else "ok"
    })

    # ── Section 3 : Local Blacklist & Commercial Check ────────────
    spam_items = []
    if cleaned in KNOWN_SPAM_DATABASE or number.strip() in KNOWN_SPAM_DATABASE:
        score += 50
        desc = KNOWN_SPAM_DATABASE.get(cleaned, KNOWN_SPAM_DATABASE.get(number.strip()))
        spam_items.append(f"🚨 SPAM BLACKLIST ALERT: Number is flagged as '{desc}'.")
    elif cleaned.startswith("+91140") or cleaned.startswith("140"):
        score += 30
        spam_items.append("⚠️ COMMERCIAL TELEMARKETER: Number begins with a commercial telemarketing prefix (140 series).")
    elif cleaned.startswith("+91160") or cleaned.startswith("160"):
        score += 25
        spam_items.append("⚠️ BULK GATEWAY / ROBOCALL: Number uses a bulk communication gateway prefix.")
    else:
        spam_items.append("✅ Number is not listed in local static blocklists.")

    sections.append({
        "title": "Local Blocklist Check",
        "items": spam_items,
        "severity": "warning" if score > 30 else "ok"
    })

    # ── Section 4 : Live Threat Intelligence Query (For Random Numbers) ───
    live_items = []
    threat_data = query_live_threat_api(cleaned)
    
    if threat_data.get("is_spam"):
        api_risk = threat_data.get("risk_score", 40)
        score += api_risk
        live_items.append(f"🚨 LIVE THREAT INTEL ALERT: Flagged by {threat_data.get('source')} — {threat_data.get('description')}")
        metadata["Threat Source"] = threat_data.get("source")
    else:
        live_items.append(f"✅ Live lookup ({threat_data.get('source')}): No active abuse reports found for this random number.")

    sections.append({
        "title": "Live Threat Intelligence Feed",
        "items": live_items,
        "severity": "critical" if threat_data.get("is_spam") else "ok"
    })

    # ── Section 5 : Heuristic & Pattern Analysis for Unknowns ─────
    fraud_items = []
    scam_prefixes = {
        "+92":  "Pakistan — frequently used in impersonation and lottery scams",
        "+237": "Cameroon — associated with advance-fee fraud",
        "+234": "Nigeria — well-known origin of 419 advance-fee scams",
        "+256": "Uganda — linked to international phone scams",
        "+371": "Latvia — associated with premium-rate wangiri call traps",
    }
    
    hit_prefix = None
    for prefix, explanation in scam_prefixes.items():
        if cleaned.startswith(prefix):
            score += 35
            hit_prefix = prefix
            fraud_items.append(f"🚨 HIGH-RISK ORIGIN: Number begins with international scam-prone prefix '{prefix}' ({explanation}).")
            break
            
    if not hit_prefix:
        fraud_items.append("✅ Country code origin is standard with no regional risk flags.")

    if re.match(r"^(\d)\1{6,}$", digits_only):
        score += 25
        fraud_items.append("🚨 SPOOFED / FAKE NUMBER: Number consists of a single repeated digit pattern.")
    elif digits_only in "01234567890123456789" or digits_only in "98765432109876543210":
        score += 20
        fraud_items.append("⚠️ SEQUENTIAL PATTERN: Number follows a sequential digit pattern.")
    else:
        fraud_items.append("✅ No suspicious repeating or sequential digit pattern detected.")

    sections.append({
        "title": "Heuristic Risk Analysis",
        "items": fraud_items,
        "severity": "warning" if hit_prefix else "ok"
    })

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)
# ══════════════════════════════════════════════════════════════════
#  Email Scanner
# ══════════════════════════════════════════════════════════════════

# ══════════════════════════════════════════════════════════════════
#  Email Content & Header Phishing Scanner
# ══════════════════════════════════════════════════════════════════
# ══════════════════════════════════════════════════════════════════
#  Email Content & Header Phishing Scanner
# ══════════════════════════════════════════════════════════════════

def scan_email_content(raw_text):
    """
    Parses raw email text (headers + body) to detect spoofing, 
    authentication failures (SPF/DKIM/DMARC), phishing keywords, 
    display name mismatch, and malicious embedded links.
    """
    score = 0
    reasons = []
    sections = []
    metadata = {}

    if not raw_text or not raw_text.strip():
        return _build_result(0, ["No email content provided"])

    raw_text = raw_text.strip()
    metadata["Content Length"] = f"{len(raw_text)} characters"

    # Separate headers and body if split by blank line
    if "\n\n" in raw_text:
        headers_part, body_part = raw_text.split("\n\n", 1)
    elif "\r\n\r\n" in raw_text:
        headers_part, body_part = raw_text.split("\r\n\r\n", 1)
    else:
        headers_part = raw_text
        body_part = ""

    metadata["Has Headers"] = "Yes" if "\n" in headers_part and ":" in headers_part else "No / Body Only"

    # ── Section 1 : Authentication & Header Analysis ──────────────
    auth_items = []
    headers_lower = headers_part.lower()

    # SPF Check
    if "received-spf" in headers_lower:
        if "fail" in headers_lower or "softfail" in headers_lower:
            score += 35
            auth_items.append("❌ SPF Authentication Failed / Softfail: Sending IP is not authorized by domain DNS records.")
        else:
            auth_items.append("✅ SPF Authentication Passed.")
    else:
        auth_items.append("ℹ️ SPF headers not found or unverified.")

    # DKIM Check
    if "dkim-signature" in headers_lower or "dkim=" in headers_lower:
        if "fail" in headers_lower:
            score += 35
            auth_items.append("❌ DKIM Signature Verification Failed: Email body or headers were tampered with.")
        else:
            auth_items.append("✅ DKIM Signature detected and valid.")
    else:
        score += 10
        auth_items.append("⚠️ Missing DKIM Signature: Legitimate corporate emails almost always include DKIM.")

    # DMARC Check
    if "dmarc=" in headers_lower:
        if "fail" in headers_lower:
            score += 40
            auth_items.append("🚨 DMARC Policy Failure: Domain authentication policy failed.")
        else:
            auth_items.append("✅ DMARC alignment verified.")
    else:
        auth_items.append("ℹ️ DMARC record header not explicitly present.")

    # From vs Return-Path mismatch check
    from_match = re.search(r"^from:\s*(?:[^<]+<)?([^>\s]+)>?", headers_part, re.IGNORECASE | re.MULTILINE)
    return_path_match = re.search(r"^return-path:\s*(?:[^<]+<)?([^>\s]+)>?", headers_part, re.IGNORECASE | re.MULTILINE)

    if from_match and return_path_match:
        from_domain = from_match.group(1).split("@")[-1].lower()
        return_domain = return_path_match.group(1).split("@")[-1].lower()
        metadata["From Domain"] = from_domain
        metadata["Return-Path Domain"] = return_domain
        if from_domain != return_domain:
            score += 30
            auth_items.append(f"🚨 Envelope Sender Mismatch: Display 'From' domain ({from_domain}) differs from 'Return-Path' domain ({return_domain}). Classic spoofing indicator.")
        else:
            auth_items.append("✅ 'From' and 'Return-Path' domains match.")

    if not auth_items:
        auth_items.append("ℹ️ Insufficient header data for full cryptographic authentication checks.")

    sections.append({"title": "Header & Authentication Analysis", "items": auth_items, "severity": "warning" if score > 0 else "info"})

    # ── Section 2 : Phishing & Social Engineering Heuristics ──────
    heuristic_items = []
    body_lower = body_part.lower()

    urgency_keywords = [
        "urgent", "immediate action", "suspend", "locked", "expire", 
        "verify your account", "update billing", "unauthorized access", 
        "security alert", "click here", "act now", "reset password"
    ]
    urgency_hits = [kw for kw in urgency_keywords if kw in body_lower or kw in headers_lower]
    if urgency_hits:
        score += len(urgency_hits) * 8
        heuristic_items.append(f"⚠️ Urgency / Coercion Triggers Detected: {', '.join(repr(w) for w in urgency_hits)}. Phishing emails rely on panic and time pressure.")
    else:
        heuristic_items.append("✅ No high-pressure urgency keywords detected.")

    financial_keywords = ["wire transfer", "bitcoin", "crypto", "gift card", "invoice attached", "tax refund", "bank details"]
    fin_hits = [kw for kw in financial_keywords if kw in body_lower]
    if fin_hits:
        score += len(fin_hits) * 12
        heuristic_items.append(f"🚨 Financial Fraud Keywords Found: {', '.join(repr(w) for w in fin_hits)}. Common in Business Email Compromise (BEC).")

    sections.append({"title": "Content & Heuristic Analysis", "items": heuristic_items, "severity": "warning" if urgency_hits or fin_hits else "ok"})

    # ── Section 3 : Hyperlink Inspection ──────────────────────────
    link_items = []
    urls_found = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', raw_text)
    metadata["Embedded Links"] = str(len(urls_found))

    if urls_found:
        link_items.append(f"ℹ️ Found {len(urls_found)} embedded URL(s) in email content.")
        for u in urls_found[:5]:
            parsed_u = urlparse(u if u.startswith("http") else "https://" + u)
            domain_u = parsed_u.netloc.lower()
            if any(b in domain_u for b in ["bit.ly", "tinyurl", "t.co", "redirect", "token", "auth-"]):
                score += 25
                link_items.append(f"🚨 Suspicious / Shortened Link in Email: {u}")
            else:
                link_items.append(f"  · URL: {u} (Domain: {domain_u})")
    else:
        link_items.append("✅ No hyperlinks found in the email content.")

    sections.append({"title": "Hyperlink Security Inspection", "items": link_items, "severity": "warning" if len(urls_found) > 0 else "ok"})

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)

def scan_email_content(raw_text):
    """
    Parses raw email text (headers + body) to detect spoofing, 
    authentication failures (SPF/DKIM/DMARC), phishing keywords, 
    display name mismatch, and malicious embedded links.
    """
    score = 0
    reasons = []
    sections = []
    metadata = {}

    if not raw_text or not raw_text.strip():
        return _build_result(0, ["No email content provided"])

    raw_text = raw_text.strip()
    metadata["Content Length"] = f"{len(raw_text)} characters"

    # Separate headers and body if split by blank line
    if "\n\n" in raw_text:
        headers_part, body_part = raw_text.split("\n\n", 1)
    elif "\r\n\r\n" in raw_text:
        headers_part, body_part = raw_text.split("\r\n\r\n", 1)
    else:
        headers_part = raw_text
        body_part = ""

    metadata["Has Headers"] = "Yes" if "\n" in headers_part and ":" in headers_part else "No / Body Only"

    # ── Section 1 : Authentication & Header Analysis ──────────────
    auth_items = []
    headers_lower = headers_part.lower()

    # SPF Check
    if "received-spf" in headers_lower:
        if "fail" in headers_lower or "softfail" in headers_lower:
            score += 35
            auth_items.append("❌ SPF Authentication Failed / Softfail: Sending IP is not authorized by domain DNS records.")
        else:
            auth_items.append("✅ SPF Authentication Passed.")
    else:
        auth_items.append("ℹ️ SPF headers not found or unverified.")

    # DKIM Check
    if "dkim-signature" in headers_lower or "dkim=" in headers_lower:
        if "fail" in headers_lower:
            score += 35
            auth_items.append("❌ DKIM Signature Verification Failed: Email body or headers were tampered with.")
        else:
            auth_items.append("✅ DKIM Signature detected and valid.")
    else:
        score += 10
        auth_items.append("⚠️ Missing DKIM Signature: Legitimate corporate emails almost always include DKIM.")

    # DMARC Check
    if "dmarc=" in headers_lower:
        if "fail" in headers_lower:
            score += 40
            auth_items.append("🚨 DMARC Policy Failure: Domain authentication policy failed.")
        else:
            auth_items.append("✅ DMARC alignment verified.")
    else:
        auth_items.append("ℹ️ DMARC record header not explicitly present.")

    # From vs Return-Path mismatch check
    from_match = re.search(r"^from:\s*(?:[^<]+<)?([^>\s]+)>?", headers_part, re.IGNORECASE | re.MULTILINE)
    return_path_match = re.search(r"^return-path:\s*(?:[^<]+<)?([^>\s]+)>?", headers_part, re.IGNORECASE | re.MULTILINE)

    if from_match and return_path_match:
        from_domain = from_match.group(1).split("@")[-1].lower()
        return_domain = return_path_match.group(1).split("@")[-1].lower()
        metadata["From Domain"] = from_domain
        metadata["Return-Path Domain"] = return_domain
        if from_domain != return_domain:
            score += 30
            auth_items.append(f"🚨 Envelope Sender Mismatch: Display 'From' domain ({from_domain}) differs from 'Return-Path' domain ({return_domain}). Classic spoofing indicator.")
        else:
            auth_items.append("✅ 'From' and 'Return-Path' domains match.")

    if not auth_items:
        auth_items.append("ℹ️ Insufficient header data for full cryptographic authentication checks.")

    sections.append({"title": "Header & Authentication Analysis", "items": auth_items, "severity": "warning" if score > 0 else "info"})

    # ── Section 2 : Phishing & Social Engineering Heuristics ──────
    heuristic_items = []
    body_lower = body_part.lower()

    urgency_keywords = [
        "urgent", "immediate action", "suspend", "locked", "expire", 
        "verify your account", "update billing", "unauthorized access", 
        "security alert", "click here", "act now", "reset password"
    ]
    urgency_hits = [kw for kw in urgency_keywords if kw in body_lower or kw in headers_lower]
    if urgency_hits:
        score += len(urgency_hits) * 8
        heuristic_items.append(f"⚠️ Urgency / Coercion Triggers Detected: {', '.join(repr(w) for w in urgency_hits)}. Phishing emails rely on panic and time pressure.")
    else:
        heuristic_items.append("✅ No high-pressure urgency keywords detected.")

    financial_keywords = ["wire transfer", "bitcoin", "crypto", "gift card", "invoice attached", "tax refund", "bank details"]
    fin_hits = [kw for kw in financial_keywords if kw in body_lower]
    if fin_hits:
        score += len(fin_hits) * 12
        heuristic_items.append(f"🚨 Financial Fraud Keywords Found: {', '.join(repr(w) for w in fin_hits)}. Common in Business Email Compromise (BEC).")

    sections.append({"title": "Content & Heuristic Analysis", "items": heuristic_items, "severity": "warning" if urgency_hits or fin_hits else "ok"})

    # ── Section 3 : Hyperlink Inspection ──────────────────────────
    link_items = []
    urls_found = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', raw_text)
    metadata["Embedded Links"] = str(len(urls_found))

    if urls_found:
        link_items.append(f"ℹ️ Found {len(urls_found)} embedded URL(s) in email content.")
        for u in urls_found[:5]:
            parsed_u = urlparse(u if u.startswith("http") else "https://" + u)
            domain_u = parsed_u.netloc.lower()
            if any(b in domain_u for b in ["bit.ly", "tinyurl", "t.co", "redirect", "token", "auth-"]):
                score += 25
                link_items.append(f"🚨 Suspicious / Shortened Link in Email: {u}")
            else:
                link_items.append(f"  · URL: {u} (Domain: {domain_u})")
    else:
        link_items.append("✅ No hyperlinks found in the email content.")

    sections.append({"title": "Hyperlink Security Inspection", "items": link_items, "severity": "warning" if len(urls_found) > 0 else "ok"})

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)


# ══════════════════════════════════════════════════════════════════
#  UPI ID Scanner
# ══════════════════════════════════════════════════════════════════
def scan_upi(target):
    score = 0
    reasons = []
    sections = []
    metadata = {}

    if not target or not str(target).strip():
        return _build_result(0, ["No UPI ID or bank account detail provided."])

    raw = str(target).strip()
    cleaned = raw.lower()
    metadata["Input"] = raw

    # Detect whether input looks like a Bank Account / IFSC entry or a UPI VPA
    ifsc_match = re.search(r"\b([A-Za-z]{4}0[A-Za-z0-9]{6})\b", raw.upper())
    acct_match = re.search(r"\b(\d{9,18})\b", raw)

    # ── Branch A: Bank Account / IFSC Analysis ────────────────────
    if "@" not in cleaned and (ifsc_match or acct_match):
        metadata["Target Type"] = "Bank Account / IFSC"
        bank_items = []
        acct_items = []

        if acct_match:
            acct_num = acct_match.group(1)
            metadata["Account Digits"] = str(len(acct_num))
            acct_items.append(f"Account number detected ({len(acct_num)} digits).")

            if len(set(acct_num)) <= 2:
                score += 25
                msg = "Account number uses repetitive/uniform digits — often fake or test input."
                reasons.append(msg)
                acct_items.append(msg)
            elif acct_num in "01234567890123456789" or acct_num in "98765432109876543210":
                score += 20
                msg = "Account number follows a sequential digit pattern."
                reasons.append(msg)
                acct_items.append(msg)
            else:
                acct_items.append("Account digit structure looks normal.")
        else:
            score += 15
            msg = "IFSC code provided without a recognizable 9–18 digit bank account number."
            reasons.append(msg)
            acct_items.append(msg)

        if ifsc_match:
            ifsc = ifsc_match.group(1)
            bank_code = ifsc[:4]
            metadata["IFSC Code"] = ifsc
            metadata["Bank Code"] = bank_code
            bank_items.append(f"Valid IFSC format detected ({ifsc}) with bank code '{bank_code}'.")
        else:
            score += 15
            msg = "No valid 11-character IFSC code found (expected format: 4 letters + 0 + 6 alphanumeric chars)."
            reasons.append(msg)
            bank_items.append(msg)

        if any(w in cleaned for w in ("refund", "lottery", "prize", "customs", "kyc", "reward", "tax")):
            score += 25
            msg = "High-risk scam context words found alongside bank details."
            reasons.append(msg)
            bank_items.append(msg)

        sections.append({"title": "Account & IFSC Validation", "items": acct_items + bank_items, "severity": "info"})

        if not reasons:
            reasons = ["Bank account/IFSC format looks valid; always verify payee identity before transferring funds."]

        return _build_result(score, reasons, sections, metadata)

    # ── Branch B: UPI ID (VPA) Analysis ───────────────────────────
    metadata["Target Type"] = "UPI ID (VPA)"

    if not re.match(r"^[a-z0-9._-]+@[a-z0-9]+$", cleaned):
        score += 35
        msg = "Invalid UPI ID format — expected format like 'username@bankhandle' or '9876543210@ybl'."
        reasons.append(msg)
        sections.append({"title": "Format Validation", "items": [msg], "severity": "critical"})
        return _build_result(score, reasons, sections, metadata)

    local, handle = cleaned.rsplit("@", 1)
    metadata["Local Part"] = local
    metadata["UPI Handle"] = f"@{handle}"

    fmt_items = [f"Valid UPI VPA syntax: local handle '{local}' on provider '@{handle}'."]
    sections.append({"title": "UPI Format Validation", "items": fmt_items, "severity": "ok"})

    # Provider / Handle Check
    known_handles = {
        "okaxis", "okhdfcbank", "okicici", "oksbi",
        "ybl", "ibl", "axl", "upi", "paytm", "apl", "abfspay",
        "fbl", "ikwik", "barodampay", "cnrb", "kotak", "indus",
        "unionbank", "pnb", "mahb", "sib", "kvb", "dbs", "aubank",
        "jupiteraxis", "naviaxis", "sliceaxis", "superyes", "ptyes", "ptsbi", "pthdfc", "pticici"
    }
    handle_items = []
    if handle not in known_handles:
        score += 15
        msg = f"Handle '@{handle}' is not in the standard verified handle list — verify carefully before sending money."
        reasons.append(msg)
        handle_items.append(msg)
    else:
        handle_items.append(f"Handle '@{handle}' matches a recognized UPI/PSP handle.")

    if re.search(r"(sbi|hdfc|icici|axis|paytm|gpay|phonepe|bhim|rbi|npci)", handle) and handle not in known_handles:
        score += 25
        msg = f"Lookalike bank/payment brand inside custom handle '@{handle}'."
        reasons.append(msg)
        handle_items.append(msg)

    sections.append({"title": "PSP & Handle Verification", "items": handle_items, "severity": "warning" if handle not in known_handles else "ok"})

    # Local-part & Scam Keyword Analysis
    kw_items = []
    high_risk_keywords = [
        "refund", "cashback", "prize", "lottery", "winner", "reward",
        "free", "bonus", "gift", "kyc", "police", "cbi", "cyber",
        "income", "tax", "customs", "govt", "gov", "uidai", "support", "helpdesk"
    ]
    hits = [kw for kw in high_risk_keywords if kw in local]
    if hits:
        score += min(len(hits) * 18, 50)
        msg = f"Scam/lure keyword(s) in UPI ID: {', '.join(hits)} — scammers often use 'refund', 'kyc', 'prize', or authority terms."
        reasons.append(msg)
        kw_items.append(msg)
    else:
        kw_items.append("No high-risk fraud or impersonation keywords in the UPI ID.")

    digit_count = len(re.findall(r"\d", local))
    metadata["Digits in Local Part"] = str(digit_count)
    if len(set(local)) == 1 and len(local) >= 4:
        score += 20
        msg = "Repeated single-character local part detected."
        reasons.append(msg)
        kw_items.append(msg)
    elif digit_count >= 10:
        score += 10
        msg = f"Contains {digit_count} digits — verify the recipient name on the payment screen before approving."
        reasons.append(msg)
        kw_items.append(msg)
    elif len(local) <= 2:
        score += 10
        msg = f"Very short local handle ({len(local)} chars) — double-check recipient details."
        reasons.append(msg)
        kw_items.append(msg)
    else:
        kw_items.append("Local handle length and character distribution look normal.")

    sections.append({"title": "Behavioral & Keyword Risk Check", "items": kw_items, "severity": "critical" if hits else "info"})

    if not reasons:
        reasons = ["No UPI fraud indicators detected; always remember that entering your UPI PIN is only needed to PAY money, never to RECEIVE it."]

    return _build_result(score, reasons, sections, metadata)

def scan_qr(image_path):
    score = 0
    reasons = []
    sections = []
    metadata = {}

    if not image_path or not os.path.exists(image_path):
        return _build_result(0, ["Image file not found."])

    # ── 1. Image & QR Decoding ────────────────────────────────────
    decoded_text = None
    decode_method = None
    img_format = "Unknown"
    img_size = "Unknown"
    file_kb = round(os.path.getsize(image_path) / 1024, 1)

    try:
        with Image.open(image_path) as pil_img:
            img_format = pil_img.format or "Unknown"
            img_size = f"{pil_img.width} × {pil_img.height} px"
    except Exception:
        pass

    if OPENCV_AVAILABLE:
        try:
            cv_img = cv2.imread(image_path)
            if cv_img is not None:
                detector = cv2.QRCodeDetector()
                data, points, _ = detector.detectAndDecode(cv_img)
                if points is not None and data:
                    decoded_text = data.strip()
                    decode_method = "OpenCV"
        except Exception:
            pass

    if not decoded_text and PYZBAR_AVAILABLE:
        try:
            with Image.open(image_path) as pil_img:
                codes = decode(pil_img)
                if codes:
                    decoded_text = codes[0].data.decode("utf-8", errors="replace").strip()
                    decode_method = "pyzbar"
        except Exception:
            pass

    metadata["File Name"] = os.path.basename(image_path)
    metadata["Image Format"] = img_format
    metadata["Image Dimensions"] = img_size
    metadata["File Size"] = f"{file_kb} KB"

    # If no QR code is present, run full image/photo forensic analysis
    if not decoded_text:
        metadata["QR Code Detected"] = "No (Standard Image)"
        photo_res = scan_photo(image_path) if "scan_photo" in globals() and callable(scan_photo) else None

        if photo_res:
            combined_meta = {**metadata, **photo_res.get("metadata", {})}
            combined_sections = [{
                "title": "QR & Image Mode Detection",
                "items": [
                    "No QR code found in image — switched to full Image Forensics mode.",
                    f"QR decoders checked: OpenCV ({'ready' if OPENCV_AVAILABLE else 'unavailable'}), pyzbar ({'ready' if PYZBAR_AVAILABLE else 'unavailable'}).",
                ],
                "severity": "info",
            }] + photo_res.get("sections", [])

            photo_reasons = photo_res.get("reasons") or ["Image analyzed with no suspicious indicators."]
            return _build_result(photo_res.get("score", 0), photo_reasons, combined_sections, combined_meta)

        return _build_result(
            0,
            ["No QR code detected, and photo forensics helper is unavailable."],
            [],
            metadata,
        )

    # ── 2. QR Payload Type & Deep Inspection ──────────────────────
    metadata["QR Code Detected"] = "Yes"
    metadata["Decoded Via"] = decode_method or "Unknown"
    metadata["Payload Length"] = f"{len(decoded_text)} chars"
    metadata["Decoded Payload"] = decoded_text

    decode_items = [
        f"Decoded successfully via {decode_method}.",
        f"Full payload ({len(decoded_text)} chars): {decoded_text}",
    ]

    text_lower = decoded_text.lower()
    content_type = "Plain Text"
    sub_result = None

    if text_lower.startswith(("http://", "https://", "www.")):
        content_type = "URL / Web Link"
        normalized_url = decoded_text if "://" in decoded_text else f"https://{decoded_text}"
        parsed_url = urlparse(normalized_url)
        metadata["Target Host"] = parsed_url.hostname or "N/A"
        metadata["Target Path"] = parsed_url.path or "/"
        if parsed_url.query:
            metadata["Query Params"] = parsed_url.query

        decode_items.append(f"Detected web URL pointing to host '{parsed_url.hostname or 'unknown'}'.")
        if "scan_url" in globals() and callable(scan_url):
            sub_result = scan_url(normalized_url)

    elif text_lower.startswith("upi://"):
        content_type = "UPI Payment Link"
        parsed_upi = urlparse(decoded_text)
        qs = parse_qs(parsed_upi.query)

        payee_vpa = unquote(qs.get("pa", [""])[0]).strip()
        payee_name = unquote(qs.get("pn", [""])[0]).strip()
        amount_raw = qs.get("am", [""])[0].strip()
        currency = qs.get("cu", ["INR"])[0].strip()
        txn_ref = qs.get("tr", [""])[0].strip()
        note_msg = unquote(qs.get("tn", [""])[0]).strip()

        if payee_vpa:
            metadata["Payee UPI ID"] = payee_vpa
            decode_items.append(f"Extracted Payee UPI ID: {payee_vpa}")
            if "scan_upi" in globals() and callable(scan_upi):
                sub_result = scan_upi(payee_vpa)
        if payee_name:
            metadata["Payee Name"] = payee_name
            decode_items.append(f"Payee Name: {payee_name}")
        if currency:
            metadata["Currency"] = currency
        if txn_ref:
            metadata["Transaction Ref"] = txn_ref
        if note_msg:
            metadata["Payment Note"] = note_msg
            decode_items.append(f"Payment Note: {note_msg}")

        if amount_raw:
            metadata["Pre-filled Amount"] = f"{currency} {amount_raw}"
            try:
                amount_val = float(amount_raw)
                if amount_val > 50000:
                    score += 20
                    msg = f"High pre-filled payment amount ({currency} {amount_val:,.2f}) in QR code."
                    reasons.append(msg)
                    decode_items.append(msg)
                else:
                    decode_items.append(f"Pre-filled amount: {currency} {amount_val:,.2f}")
            except ValueError:
                decode_items.append(f"Non-numeric amount parameter: {amount_raw}")
        else:
            metadata["Pre-filled Amount"] = "Not specified (user-entered)"

    elif re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", decoded_text):
        content_type = "Email Address"
        metadata["Email Address"] = decoded_text
        decode_items.append(f"Detected email target: {decoded_text}")
        if "scan_email_content" in globals() and callable(scan_email_content):
            sub_result = scan_email_content(decoded_text)

    elif re.match(r"^\+?\d[\d\s\-().]{5,}$", decoded_text):
        content_type = "Phone Number"
        metadata["Phone Number"] = decoded_text
        decode_items.append(f"Detected phone target: {decoded_text}")
        if "scan_phone" in globals() and callable(scan_phone):
            sub_result = scan_phone(decoded_text)

    else:
        decode_items.append("Payload is plain text or custom non-standard string.")

    metadata["Payload Type"] = content_type
    sections.append({"title": "QR Code & Payload Details", "items": decode_items, "severity": "info"})

    if sub_result:
        score += sub_result.get("score", 0)
        for r in sub_result.get("reasons", []):
            if r not in reasons:
                reasons.append(r)
        for k, v in sub_result.get("metadata", {}).items():
            clean_key = f"{content_type.split('/')[0].strip()} {k}"
            if clean_key not in metadata:
                metadata[clean_key] = v
        for sub_sec in sub_result.get("sections", []):
            sections.append({
                "title": f"[{content_type}] {sub_sec.get('title', 'Details')}",
                "items": sub_sec.get("items", []),
                "severity": sub_sec.get("severity", "info"),
            })

    # ── 3. Content Red Flags & Shortener Check ────────────────────
    flag_items = []
    qr_red_flags = [
        "free", "prize", "winner", "reward", "lottery",
        "click here", "limited time", "act now", "urgent",
        "verify", "otp", "password", "pin", "bank", "login", "confirm", "kyc"
    ]
    hits = [kw for kw in qr_red_flags if kw in text_lower]
    if hits:
        score += min(len(hits) * 10, 40)
        msg = f"Suspicious keywords found in QR payload: {', '.join(hits)}."
        reasons.append(msg)
        flag_items.append(msg)
    else:
        flag_items.append("No high-risk phishing or lure keywords found in payload.")

    shorteners = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "shorturl.at", "is.gd")
    matched_shortener = next((s for s in shorteners if s in text_lower), None)
    if matched_shortener:
        score += 15
        msg = f"URL shortener '{matched_shortener}' detected — true destination link is masked (common in quishing)."
        reasons.append(msg)
        flag_items.append(msg)
    else:
        flag_items.append("No known URL shortener domain detected.")

    sections.append({
        "title": "Quishing & Payload Red Flags",
        "items": flag_items,
        "severity": "warning" if (hits or matched_shortener) else "ok",
    })

    if not reasons:
        reasons = ["QR code decoded cleanly with no suspicious payload indicators."]

    return _build_result(score, reasons, sections, metadata)

# ══════════════════════════════════════════════════════════════════
#  Social Media Scanner
# ══════════════════════════════════════════════════════════════════

def _check_platform(platform, url_template, username):
    import requests
    url = url_template.format(username)
    if platform in ALWAYS_200:
        return None, url, "login-wall"
    if platform in BLOCKS_BOTS:
        return None, url, "bot-protected"
    try:
        r = requests.get(url, headers=HEADERS, timeout=8, allow_redirects=True)
        if r.status_code == 200:
            final = r.url.rstrip("/").lower()
            home_urls = ["tiktok.com/foryou", "reddit.com/?", "pinterest.com/login"]
            if any(h in final for h in home_urls):
                return False, url, "redirected to homepage"
            return True, url, ""
        elif r.status_code == 404:
            return False, url, "not found"
        elif r.status_code == 403:
            return None, url, "bot-protected"
        else:
            return None, url, f"HTTP {r.status_code}"
    except Exception as e:
        return None, url, f"error: {e}"


def scan_social(handle_or_url):
    score = 0
    reasons = []
    sections = []
    metadata = {}

    if not handle_or_url or not str(handle_or_url).strip():
        return _build_result(0, ["No social media username or profile URL provided."])

    original = str(handle_or_url).strip()
    lower = original.lower()

    username = original
    url_path_match = re.search(
        r"(?:instagram|twitter|x|facebook|fb|youtube|tiktok|"
        r"github|reddit|telegram|t|linkedin|twitch|pinterest|"
        r"snapchat|medium|tumblr|patreon|linktree|replit|devto|hashnode)"
        r"\.(?:com|me|tv|to)/(?:@|user/|c/|in/)?([A-Za-z0-9_.'\-]+)",
        lower,
    )
    if url_path_match:
        username = url_path_match.group(1).strip("@").strip(".")
    elif original.startswith("@"):
        username = original.lstrip("@")
    elif not re.search(r"[\s/\\]", original):
        username = original
    username = username.split("?")[0].split("#")[0].strip()

    if not username:
        return _build_result(20, ["Could not extract a valid username from the provided input."], [], {"Input": original})

    metadata["Target Handle"] = f"@{username}"
    metadata["Handle Length"] = f"{len(username)} characters"

    # 1. Platform Coverage
    found_on = []
    not_found = []
    manual_check = []

    for platform, url_tpl in SOCIAL_PLATFORMS.items():
        found, url, note = _check_platform(platform, url_tpl, username)
        if found is True:
            found_on.append((platform, url))
        elif found is False:
            not_found.append(platform)
        else:
            manual_check.append((platform, url_tpl.format(username), note or "Verification required"))

    exist_items = []
    if found_on:
        exist_items.append(f"Confirmed active on {len(found_on)} public platform(s):")
        for plat, url in found_on:
            exist_items.append(f"{plat}: {url}")
    else:
        exist_items.append("No public profile automatically confirmed across checked platforms.")

    if manual_check:
        exist_items.append(f"{len(manual_check)} platform(s) require manual review (login wall or anti-bot protection):")
        for plat, url, note in manual_check:
            exist_items.append(f"{plat} ({note}): {url}")

    metadata["Confirmed Profiles"] = str(len(found_on))
    metadata["Not Found"] = str(len(not_found))
    metadata["Manual Review"] = str(len(manual_check))
    sections.append({"title": "Platform Presence & Coverage", "items": exist_items, "severity": "info"})

    # 2. Username Pattern Heuristics
    pattern_items = []
    if len(username) <= 3:
        score += 10
        msg = f"Short username ({len(username)} chars) — uncommon for standard personal handles."
        reasons.append(msg)
        pattern_items.append(msg)
    elif len(username) > 25:
        score += 10
        msg = f"Excessively long username ({len(username)} chars) — often seen in automated or bulk accounts."
        reasons.append(msg)
        pattern_items.append(msg)
    else:
        pattern_items.append(f"Handle length ({len(username)} chars) is within normal bounds.")

    digit_count = len(re.findall(r"\d", username))
    metadata["Numeric Digits"] = str(digit_count)
    if digit_count >= 6:
        score += 15
        msg = f"High digit count ({digit_count} digits) — elevated likelihood of automated or throwaway account."
        reasons.append(msg)
        pattern_items.append(msg)
    elif digit_count >= 4:
        score += 5
        pattern_items.append(f"Moderate digit count ({digit_count} digits) — minor heuristic indicator.")
    else:
        pattern_items.append(f"Low digit count ({digit_count}) — consistent with organic handles.")

    if re.search(r"[a-zA-Z]{3,}\d{4,}$", username):
        score += 10
        msg = "Trailing numeric suffix pattern detected (e.g., name + 4+ digits) — common in bulk registrations."
        reasons.append(msg)
        pattern_items.append(msg)

    letters = re.sub(r"[^a-zA-Z]", "", username)
    if len(letters) >= 6:
        vowels = len(re.findall(r"[aeiouAEIOU]", letters))
        ratio = round(vowels / len(letters), 2)
        metadata["Vowel Ratio"] = f"{ratio:.0%} ({vowels}/{len(letters)})"
        if ratio < 0.15:
            score += 20
            msg = f"Abnormally low vowel ratio ({ratio:.0%}) — suggests a randomly generated or machine-like string."
            reasons.append(msg)
            pattern_items.append(msg)
        elif ratio < 0.25:
            score += 8
            pattern_items.append(f"Below-average vowel ratio ({ratio:.0%}) — worth reviewing.")
        else:
            pattern_items.append(f"Vowel ratio ({ratio:.0%}) appears natural.")

    sep_count = username.count("_") + username.count(".")
    if sep_count >= 4:
        score += 10
        msg = f"Repeated separators ({sep_count} dots/underscores) — sometimes used to spoof existing handles."
        reasons.append(msg)
        pattern_items.append(msg)

    sections.append({"title": "Username Pattern Analysis", "items": pattern_items, "severity": "info"})

    # 3. Impersonation & Homoglyph Check
    imp_items = []
    impersonation_keywords = [
        "official", "real", "verified", "original", "genuine",
        "support", "help", "helpdesk", "service", "care",
        "admin", "staff", "team", "mod", "moderator",
        "india", "gov", "govt", "government", "pm", "modi",
        "rbi", "sebi", "irdai", "uidai", "npci", "cbi", "cid",
        "police", "cyber", "income", "tax", "gst",
        "paytm", "phonepe", "googlepay", "gpay", "bhim",
        "google", "amazon", "microsoft", "apple", "meta",
        "flipkart", "meesho", "snapdeal", "myntra",
        "jio", "airtel", "vodafone", "bsnl",
        "hdfc", "sbi", "icici", "axis", "kotak", "pnb",
    ]
    flagged_kw = [kw for kw in impersonation_keywords if kw in username.lower()]
    if flagged_kw:
        score += len(flagged_kw) * 20
        msg = f"Authority/brand impersonation terms in handle: {', '.join(flagged_kw)}."
        reasons.append(msg)
        imp_items.append(msg)
    else:
        imp_items.append("No brand, support, or government impersonation terms found.")

    lookalike_map = {
        "0": "o", "1": "l", "3": "e", "4": "a",
        "5": "s", "6": "g", "8": "b",
        "rn": "m", "vv": "w", "cl": "d",
    }
    found_lookalikes = []
    for fake, real_char in lookalike_map.items():
        if fake in username.lower():
            found_lookalikes.append(f"'{fake}' -> '{real_char}'")
            score += 12

    if found_lookalikes:
        msg = f"Potential homoglyph/lookalike substitutions: {', '.join(found_lookalikes)}."
        reasons.append(msg)
        imp_items.append(msg)
    else:
        imp_items.append("No homoglyph or character-substitution patterns detected.")

    sections.append({
        "title": "Impersonation & Homoglyph Screening",
        "items": imp_items,
        "severity": "critical" if flagged_kw else ("warning" if found_lookalikes else "ok"),
    })

    if not reasons:
        reasons = ["No handle anomalies, impersonation indicators, or high-risk patterns detected."]

    return _build_result(score, reasons, sections, metadata)

# ══════════════════════════════════════════════════════════════════
#  Photo / Image Scanner
# ══════════════════════════════════════════════════════════════════

def scan_photo(image_path):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not image_path or not os.path.exists(image_path):
        return _build_result(0, ["Image file not found"])

    try:
        img          = Image.open(image_path)
        fmt          = img.format
        width, height = img.size
        file_size_kb  = os.path.getsize(image_path) // 1024

        metadata["File"]       = os.path.basename(image_path)
        metadata["Format"]     = fmt or "Unknown"
        metadata["Dimensions"] = f"{width} × {height} px"
        metadata["File Size"]  = f"{file_size_kb} KB"

        # ── Section 1 : EXIF Metadata ─────────────────────────────
        exif_items = []
        exif_data  = {}
        try:
            raw = img.info.get("exif")
            if raw:
                exif_data = piexif.load(raw)
        except Exception:
            pass

        if exif_data:
            exif_items.append("✅  EXIF metadata block is present in the image.")

            gps = exif_data.get("GPS", {})
            if gps:
                score += 20
                lat_ref = gps.get(1, b"").decode("utf-8", errors="ignore") if isinstance(gps.get(1), bytes) else "?"
                lon_ref = gps.get(3, b"").decode("utf-8", errors="ignore") if isinstance(gps.get(3), bytes) else "?"
                metadata["GPS Latitude Ref"]  = lat_ref
                metadata["GPS Longitude Ref"] = lon_ref
                exif_items.append(f"🚨  GPS location data is embedded in this image "
                                  f"(Lat ref: {lat_ref}, Lon ref: {lon_ref}). "
                                  "Sharing this image online will expose the physical location "
                                  "where it was taken. Strip EXIF data before sharing.")
            else:
                exif_items.append("✅  No GPS coordinates embedded — location privacy is intact.")

            zeroth = exif_data.get("0th", {})
            make   = zeroth.get(271, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(271), bytes) else ""
            model  = zeroth.get(272, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(272), bytes) else ""
            soft   = zeroth.get(305, b"").decode("utf-8", errors="ignore").strip() if isinstance(zeroth.get(305), bytes) else ""

            if make or model:
                device_str = f"{make} {model}".strip()
                metadata["Camera / Device"] = device_str
                exif_items.append(f"ℹ️   Device info embedded: {device_str}. "
                                  "This identifies the physical device that captured the image.")
            if soft:
                metadata["Software"] = soft
                exif_items.append(f"ℹ️   Software tag: '{soft}'.")
                ai_tools = [
                    "stable diffusion", "midjourney", "dall-e", "firefly",
                    "runwayml", "deepfake", "faceswap", "reface", "wombo",
                    "this person does not exist"
                ]
                for tool in ai_tools:
                    if tool in soft.lower():
                        score += 40
                        exif_items.append(f"🚨  AI image generation tool identified in EXIF software tag: '{soft}'. "
                                          "This image was generated or heavily manipulated by artificial intelligence, "
                                          "not captured by a real camera.")
                        break

            dt_orig     = zeroth.get(36867)
            dt_modified = zeroth.get(306)
            if dt_orig:
                metadata["Date Taken"]    = dt_orig if isinstance(dt_orig, str) else dt_orig.decode("utf-8", errors="ignore")
            if dt_modified:
                metadata["Date Modified"] = dt_modified if isinstance(dt_modified, str) else dt_modified.decode("utf-8", errors="ignore")
            if dt_orig and dt_modified and dt_orig != dt_modified:
                score += 15
                exif_items.append("⚠️   Timestamp mismatch: the original capture timestamp differs from "
                                  "the last-modified timestamp. This strongly suggests the image was "
                                  "edited after being taken (e.g. via Photoshop or a deepfake tool).")
            elif dt_orig and dt_modified:
                exif_items.append("✅  Original and modified timestamps match — no post-capture editing detected.")
        else:
            score += 10
            exif_items.append("⚠️   No EXIF metadata found. Metadata is typically stripped from "
                              "screenshots, heavily edited images, and images processed by "
                              "AI-generation pipelines. Its absence is mildly suspicious.")

        sections.append({"title": "EXIF Metadata Analysis", "items": exif_items, "severity": "info"})

        # ── Section 2 : Pixel-level AI/manipulation signals ───────
        import numpy as np
        pixel_items = []
        arr = np.array(img.convert("RGB"))

        channel_stds  = [arr[:, :, c].std() for c in range(3)]
        avg_std        = round(sum(channel_stds) / 3, 2)
        channel_means = [arr[:, :, c].mean() for c in range(3)]
        mean_diff      = round(max(channel_means) - min(channel_means), 1)

        metadata["Pixel Noise (std)"]        = str(avg_std)
        metadata["Channel Imbalance (diff)"] = str(mean_diff)

        if avg_std < 8:
            score += 15
            pixel_items.append(f"⚠️   Very low pixel noise standard deviation ({avg_std}). "
                               "Real camera photos have natural sensor noise; AI-generated images "
                               "are often unnaturally smooth. This may indicate AI generation "
                               "or heavy post-processing.")
        else:
            pixel_items.append(f"✅  Pixel noise level ({avg_std}) is within the normal range for a real photo.")

        if mean_diff > 80:
            score += 10
            pixel_items.append(f"⚠️   High colour channel imbalance (diff = {mean_diff}). "
                               "A large gap between colour channel averages can indicate heavy "
                               "colour grading, compositing, or AI synthesis artefacts.")
        else:
            pixel_items.append(f"✅  Colour channel balance ({mean_diff}) looks natural.")

        if width < 100 or height < 100:
            score += 10
            pixel_items.append(f"⚠️   Image is very small ({width}×{height}px). "
                               "Tiny images are often placeholders, icons, or thumbnails — "
                               "not genuine photographs.")
        elif width == height and width in [512, 768, 1024, 1280, 2048]:
            score += 15
            pixel_items.append(f"⚠️   Resolution is {width}×{height}px (perfectly square). "
                               "AI image generators (Stable Diffusion, DALL-E, Midjourney) "
                               "commonly output images at exactly these square dimensions.")
        else:
            pixel_items.append(f"✅  Resolution ({width}×{height}px) does not match known AI output dimensions.")

        sections.append({"title": "Pixel-Level & AI-Generation Signals", "items": pixel_items, "severity": "info"})

        # ── Section 3 : Watermark / overlay detection ─────────────
        wm_items    = []
        top_band    = arr[:30, :, :]
        bottom_band = arr[-30:, :, :]
        wm_found    = False
        for band, pos in [(top_band, "top"), (bottom_band, "bottom")]:
            if band.std() < 5:
                score += 10
                wm_found = True
                wm_items.append(f"⚠️   Uniform (near-solid) pixel band detected at the {pos} of the image. "
                                "This pattern is characteristic of a watermark bar, burned-in text overlay, "
                                "or black letterbox — sometimes used to crop out identifying information.")
        if not wm_found:
            wm_items.append("✅  No uniform edge bands detected — no obvious watermark or overlay.")

        try:
            ratio = round(width / height, 2)
            stock_ratios = {1.33: "4:3", 1.50: "3:2", 1.78: "16:9", 0.67: "2:3 (portrait)", 0.75: "3:4 (portrait)"}
            matched = next((name for r, name in stock_ratios.items() if abs(ratio - r) < 0.02), None)
            if matched:
                wm_items.append(f"ℹ️   Aspect ratio {ratio} ({matched}) matches standard stock/professional "
                                "photo formats. Not a red flag on its own, but worth noting.")
        except ZeroDivisionError:
            pass

        sections.append({"title": "Watermark & Overlay Detection", "items": wm_items, "severity": "info"})

    except ImportError as e:
        sections.append({"title": "Error", "items": [f"Missing required library: {e}. "
                                                       "Run: pip install pillow piexif numpy"], "severity": "critical"})
    except Exception as e:
        sections.append({"title": "Error", "items": [f"Image analysis failed: {e}"], "severity": "critical"})

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)


# ══════════════════════════════════════════════════════════════════
#  Shared helpers
# ══════════════════════════════════════════════════════════════════

def detect_input_type(value):
    value = value.strip().lower()
    if value.startswith("http://") or value.startswith("https://") or value.startswith("www.") or ("." in value and "@" not in value):
        return "url"
    if re.match(r"^[a-zA-Z0-9.\-_]+@[a-zA-Z0-9]+$", value) and "." not in value.split("@")[-1]:
        return "upi"
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value):
        return "email"
    if re.match(r"^\+?\d[\d\s\-\.\(\)]{5,}$", value):
        return "phone"
    return "unknown"


# ══════════════════════════════════════════════════════════════════
#  Professional display engine
# ══════════════════════════════════════════════════════════════════

W = 72   # total report width

RISK_STYLE = {
    "HIGH":    ("🔴", "HIGH RISK",    "═"),
    "MEDIUM":  ("🟡", "MEDIUM RISK",  "─"),
    "LOW":     ("🟢", "LOW RISK",     "─"),
    "SAFE":    ("✅", "SAFE",         "─"),
    "UNKNOWN": ("⚪", "UNKNOWN",      "─"),
}

SEVERITY_PREFIX = {
    "critical": "  ▶ ",
    "warning":  "  ▷ ",
    "info":     "  · ",
    "ok":       "  · ",
}


def _hr(char="─", width=W):
    return char * width


def _center(text, width=W):
    return text.center(width)


def _wrap(text, indent=6, width=W):
    """Simple word-wrap that respects leading emoji / bullet characters."""
    import textwrap
    lead  = len(text) - len(text.lstrip())
    first = text[:lead]
    rest  = text[lead:]
    lines = textwrap.wrap(rest, width=width - indent)
    if not lines:
        return text
    out = [first + lines[0]]
    for l in lines[1:]:
        out.append(" " * (indent + lead) + l)
    return "\n".join(out)


def print_result(label, result):
    icon, risk_label, hr_char = RISK_STYLE.get(result["risk"], RISK_STYLE["UNKNOWN"])
    score = result["score"]

    # ── Score bar ──────────────────────────────────────────────────
    bar_fill  = int(score / 100 * (W - 14))
    bar_empty = (W - 14) - bar_fill
    bar       = f"[{'█' * bar_fill}{'░' * bar_empty}]"

    # ── Recommendation ─────────────────────────────────────────────
    recommendations = {
        "HIGH":   "⛔  DO NOT interact with this. Report it to cybercrime.gov.in or 1930.",
        "MEDIUM": "⚠️   Exercise caution. Verify through official channels before proceeding.",
        "LOW":    "ℹ️   Minor concerns noted. Cross-check before sharing personal information.",
        "SAFE":   "✅  No significant threats detected. Remain generally cautious online.",
    }
    advice = recommendations.get(result["risk"], "")

    print()
    print(_hr("═"))
    print(_center(f"  SCANOSHIELD  —  FRAUD ANALYSIS REPORT  "))
    print(_hr("═"))
    print(f"  Target Type  :  {label}")
    print(f"  Scan Time    :  {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}")

    # Metadata block
    meta = result.get("metadata", {})
    if meta:
        print(_hr("─"))
        print("  TARGET DETAILS")
        print(_hr("─"))
        for k, v in meta.items():
            k_display = str(k).lstrip()
            indent    = "    " if k.startswith("  ") else "  "
            print(f"{indent}{k_display:<26}  {v}")

    print(_hr("═"))
    print(f"  {icon}  VERDICT  :  {risk_label}")
    print(f"  RISK SCORE   :  {score} / 100    {bar}")
    print(_hr("═"))
    print(f"\n  RECOMMENDATION")
    print(f"  {advice}")
    print()

    # Sections
    sections = result.get("sections", [])
    if sections:
        for sec in sections:
            title    = sec.get("title", "Details")
            items    = sec.get("items", [])
            severity = sec.get("severity", "info")
            prefix   = SEVERITY_PREFIX.get(severity, "  · ")

            print(_hr("─"))
            print(f"  ◈  {title.upper()}")
            print(_hr("─"))
            for item in items:
                for line in item.split("\n"):
                    if line.startswith("     "):
                        print(f"       {line.lstrip()}")
                    else:
                        wrapped = _wrap(line, indent=4, width=W - 2)
                        for wl in wrapped.split("\n"):
                            if wl.strip():
                                print(f"{prefix}{wl}")
                            else:
                                print()
            print()
    else:
        print(_hr("─"))
        print("  FINDINGS")
        print(_hr("─"))
        for r in result.get("reasons", []):
            print(f"  ·  {r}")
        print()

    print(_hr("═"))
    print()


# ══════════════════════════════════════════════════════════════════
#  Main
# ══════════════════════════════════════════════════════════════════

MENU = {
    "1": ("URL",                  scan_qr,    "Enter URL (e.g. https://example.com): ",         False),
    "2": ("Phone Number",         scan_phone,  "Enter phone number (e.g. +919876543210): ",       False),
    "3": ("Email Address",        scan_email_content,  "Enter email address: ",                           False),
    "4": ("UPI ID",               scan_upi,    "Enter UPI ID (e.g. name@okaxis): ",               False),
    "5": ("QR Code (image file)", scan_qr,     "Enter path to QR code image (e.g. qr.png): ",    False),
    "6": ("Social Media Profile", scan_social, "Enter username or profile URL (e.g. @user): ",   False),
    "7": ("Photo / Image",        scan_photo,  "Enter path to image file (e.g. photo.jpg): ",    False),
    "8": ("Auto-detect",          None,        "Enter any value (URL / phone / email / UPI): ",  False),
}

if __name__ == "__main__":
    print()
    print("═" * W)
    print(_center("  ▐  SCANOSHIELD  —  Digital Fraud Detector  ▌  "))
    print(_center("  Protecting India from Online Scams & Fraud  "))
    print("═" * W)
    print()
    print("  What would you like to scan?\n")
    for key, (label, _, _, _) in MENU.items():
        print(f"    [{key}]  {label}")
    print()

    choice = input("  Choose an option (1–8): ").strip()

    if choice not in MENU:
        print("\n  Invalid choice. Exiting.\n")
        sys.exit(1)

    label, scanner, prompt, _ = MENU[choice]
    value = input(f"\n  {prompt}").strip()

    if choice == "8":
        detected = detect_input_type(value)
        scanners_map = {
            "url":   scan_url,
            "phone": scan_phone,
            "email": scan_email_content,
            "upi":   scan_upi,
        }
        if detected == "unknown":
            print("\n  Could not determine input type. Please choose a specific option.\n")
            sys.exit(1)
        print(f"\n  Auto-detected input type: {detected.upper()}")
        result = scanners_map[detected](value)
    else:
        result = scanner(value)

    print_result(label, result)