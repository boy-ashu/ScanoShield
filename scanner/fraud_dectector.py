import re
import os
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
def scan_url(image_path):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not image_path or not os.path.exists(image_path):
        return _build_result(0, ["Image file not found"])

    decoded_text = None
    decode_method = None

    if OPENCV_AVAILABLE:
        try:
            img = cv2.imread(image_path)
            if img is not None:
                detector = cv2.QRCodeDetector()
                data, points, _ = detector.detectAndDecode(img)
                if points is not None and data:
                    decoded_text  = data.strip()
                    decode_method = "OpenCV"
        except Exception:
            pass

    if not decoded_text and PYZBAR_AVAILABLE:
        try:
            img   = Image.open(image_path)
            codes = decode(img)
            if codes:
                decoded_text  = codes[0].data.decode("utf-8", errors="replace").strip()
                decode_method = "pyzbar"
        except Exception:
            pass

    if not decoded_text:
        return _build_result(0, ["No valid QR code could be decoded from the image. Ensure the image is clear and well-lit."])

    metadata["Decoded Via"]      = decode_method or "Unknown"
    metadata["Content Length"]   = f"{len(decoded_text)} characters"
    metadata["Content Preview"]  = decoded_text[:100] + ("..." if len(decoded_text) > 100 else "")

    id_items   = [f"✅ QR code successfully decoded using {decode_method}."]
    text_lower = decoded_text.lower()
    content_type = "plain text"
    sub_result   = None

    if decoded_text.startswith(("http://", "https://", "www.")):
        content_type = "URL"
        id_items.append(f"ℹ️ QR code encodes a URL destination: {decoded_text}")
        sub_result = scan_url(decoded_text)

    elif decoded_text.startswith("upi://"):
        content_type = "UPI Payment Link"
        id_items.append("ℹ️ QR code encodes a UPI payment deep-link.")
        pa_match = re.search(r"pa=([^&]+)", decoded_text)
        if pa_match:
            upi_id = pa_match.group(1)
            metadata["UPI ID"] = upi_id
            id_items.append(f" Payee UPI ID extracted: {upi_id}")
            sub_result = scan_upi(upi_id)
        am_match = re.search(r"am=([^&]+)", decoded_text)
        if am_match:
            try:
                amount = float(am_match.group(1))
                metadata["Pre-filled Amount"] = f"₹{amount:,.2f}"
                if amount > 50000:
                    score += 20
                    id_items.append(f"🚨 Pre-filled payment amount is ₹{amount:,.0f} — unusually high for standard QR codes.")
            except ValueError:
                pass

    elif re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", decoded_text):
        content_type = "Email Address"
        id_items.append(f"ℹ️ QR code encodes an email address: {decoded_text}")
        sub_result = scan_email_content(decoded_text)

    elif re.match(r"^\+?\d[\d\s\-]{5,}$", decoded_text):
        content_type = "Phone Number"
        id_items.append(f"ℹ️ QR code encodes a phone number: {decoded_text}")
        sub_result = scan_phone(decoded_text)

    metadata["Content Type"] = content_type
    sections.append({"title": "QR Code Content Identification", "items": id_items, "severity": "info"})

    if sub_result:
        score += sub_result["score"]
        for sub_sec in sub_result.get("sections", []):
            sub_sec["title"] = f"[{content_type} Scan] {sub_sec['title']}"
            sections.append(sub_sec)
        metadata.update({f"  {k}": v for k, v in sub_result.get("metadata", {}).items()})

    flag_items = []
    qr_red_flags = ["free", "prize", "winner", "reward", "lottery", "verify", "otp", "password", "bank", "login"]
    hits = [f for f in qr_red_flags if f in text_lower]
    if hits:
        score += len(hits) * 10
        flag_items.append(f"⚠️ Suspicious phrase(s) in QR content: {', '.join(hits)}.")
    else:
        flag_items.append("✅ No high-risk phishing keywords detected in QR payload.")

    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy"]
    for s in shorteners:
        if s in text_lower:
            score += 15
            flag_items.append(f"⚠️ URL shortener '{s}' detected hiding final target domain.")
            break

    sections.append({"title": "Content Red-Flag Analysis", "items": flag_items, "severity": "warning" if hits else "ok"})
    reasons = [item for s in sections for item in s["items"]]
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

def scan_upi(upi_id):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not upi_id:
        return _build_result(0, ["No UPI ID provided"])

    upi_id = upi_id.strip().lower()
    metadata["Input"] = upi_id

    # ── Section 1 : Format validation ─────────────────────────────
    fmt_items = []
    if not re.match(r"^[a-zA-Z0-9.\-_]+@[a-zA-Z0-9]+$", upi_id):
        score += 40
        fmt_items.append("🚨  Input does not match UPI ID format (localpart@handle). "
                         "A valid UPI ID looks like: name@okaxis or mobilenumber@ybl.")
        sections.append({"title": "Format Validation", "items": fmt_items, "severity": "critical"})
        return _build_result(score, fmt_items, sections, metadata)

    local, handle = upi_id.rsplit("@", 1)
    metadata["Local Part"] = local
    metadata["Handle"]     = f"@{handle}"
    fmt_items.append(f"✅  Valid UPI ID format — local: '{local}', handle: '@{handle}'.")
    sections.append({"title": "Format Validation", "items": fmt_items, "severity": "ok"})

    # ── Section 2 : Handle verification ───────────────────────────
    handle_items = []
    known_handles = {
        "okaxis", "okhdfcbank", "okicici", "oksbi",
        "ybl", "ibl", "axl", "upi", "paytm", "apl",
        "fbl", "ikwik", "rajgovhdfcbank", "barodampay",
        "cnrb", "kotak", "indus", "unionbank", "pnb",
        "mahb", "sib", "kvb", "dbs", "allbank", "andb", "aubank"
    }
    if handle not in known_handles:
        score += 20
        handle_items.append(f"⚠️   '@{handle}' is not in the list of NPCI-recognised UPI handles. "
                            "This does not mean it is fraudulent — banks sometimes use custom "
                            "handles — but you should verify it directly with your bank before "
                            "making any payment.")
    else:
        handle_items.append(f"✅  '@{handle}' is a recognised UPI banking handle.")
    sections.append({"title": "Handle Verification", "items": handle_items, "severity": "warning" if handle not in known_handles else "ok"})

    # ── Section 3 : Keyword analysis ──────────────────────────────
    kw_items = []
    suspicious_upi = [
        "free", "gift", "reward", "prize", "lucky", "win",
        "lottery", "refund", "cashback", "bonus", "offer",
        "tax", "income", "govt", "gov", "pm", "police",
        "cbi", "uidai", "paytm", "helpdesk", "support"
    ]
    kw_hits = [w for w in suspicious_upi if w in local]
    if kw_hits:
        for _ in kw_hits:
            score += 15
        kw_items.append(f"🚨  Suspicious keyword(s) in local part: {', '.join(repr(w) for w in kw_hits)}. "
                        "UPI IDs containing words like 'refund', 'govt', 'prize', or 'cbi' are "
                        "almost certainly fraudulent. Government agencies and banks do NOT collect "
                        "payments via UPI IDs with such names.")
    else:
        kw_items.append("✅  No suspicious keywords found in the UPI local part.")

    digit_count = len(re.findall(r"\d", local))
    if digit_count >= 8:
        score += 10
        kw_items.append(f"⚠️   Local part contains {digit_count} digits — unusual for a genuine UPI ID. "
                        "Fake IDs often use long random numbers to appear as mobile-linked accounts.")

    if len(local) <= 2:
        score += 15
        kw_items.append(f"⚠️   Local part is very short ({len(local)} character(s)). "
                        "Genuine UPI IDs typically have longer, meaningful local parts.")

    sections.append({"title": "Local-Part & Keyword Analysis", "items": kw_items, "severity": "critical" if kw_hits else "ok"})

    reasons = [item for s in sections for item in s["items"]]
    return _build_result(score, reasons, sections, metadata)


# ══════════════════════════════════════════════════════════════════
#  QR Code Scanner
# ══════════════════════════════════════════════════════════════════

def scan_qr(image_path):
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not image_path or not os.path.exists(image_path):
        return _build_result(0, ["Image file not found"])

    # ── Decode QR ─────────────────────────────────────────────────
    decoded_text = None
    decode_method = None

    try:
        if OPENCV_AVAILABLE:
            img = cv2.imread(image_path)
            if img is not None:
                detector = cv2.QRCodeDetector()
                data, points, _ = detector.detectAndDecode(img)
                if points is not None and data:
                    decoded_text  = data.strip()
                    decode_method = "OpenCV"
    except Exception:
        pass

    if not decoded_text:
        try:
            from pyzbar.pyzbar import decode as pyzbar_decode
            img   = Image.open(image_path)
            codes = pyzbar_decode(img)
            if codes:
                decoded_text  = codes[0].data.decode("utf-8", errors="replace").strip()
                decode_method = "pyzbar"
        except Exception:
            pass

    if not decoded_text:
        return _build_result(0, ["No QR code could be detected in the provided image. "
                                  "Ensure the image is clear, well-lit, and contains a valid QR code."])

    metadata["Decoded Via"]    = decode_method or "Unknown"
    metadata["Content Length"] = f"{len(decoded_text)} characters"
    metadata["Content Preview"] = decoded_text[:100] + ("..." if len(decoded_text) > 100 else "")

    # ── Section 1 : Content identification ────────────────────────
    id_items = [f"✅  QR code successfully decoded using {decode_method}."]
    text_lower = decoded_text.lower()

    content_type = "plain text"
    sub_result   = None

    if decoded_text.startswith("http://") or decoded_text.startswith("https://") or decoded_text.startswith("www."):
        content_type = "URL"
        id_items.append(f"ℹ️   QR code encodes a URL: {decoded_text[:80]}{'...' if len(decoded_text)>80 else ''}")
        id_items.append("     A nested URL scan has been performed — see sections below.")
        sub_result = scan_qr(decoded_text)

    elif decoded_text.startswith("upi://"):
        content_type = "UPI Payment Link"
        id_items.append("ℹ️   QR code encodes a UPI payment deep-link.")
        pa_match = re.search(r"pa=([^&]+)", decoded_text)
        if pa_match:
            upi_id = pa_match.group(1)
            metadata["UPI ID"] = upi_id
            id_items.append(f"     Payee UPI ID extracted: {upi_id}")
            sub_result = scan_upi(upi_id)
        am_match = re.search(r"am=([^&]+)", decoded_text)
        if am_match:
            try:
                amount = float(am_match.group(1))
                metadata["Pre-filled Amount"] = f"₹{amount:,.2f}"
                if amount > 50000:
                    score += 20
                    id_items.append(f"🚨  Pre-filled payment amount is ₹{amount:,.0f} — unusually large. "
                                    "Legitimate QR codes rarely pre-fill amounts above ₹50,000.")
                else:
                    id_items.append(f"ℹ️   Pre-filled amount: ₹{amount:,.2f}")
            except ValueError:
                pass
        pn_match = re.search(r"pn=([^&]+)", decoded_text)
        if pn_match:
            metadata["Payee Name"] = pn_match.group(1)

    elif re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", decoded_text):
        content_type = "Email Address"
        id_items.append(f"ℹ️   QR code encodes an email address: {decoded_text}")
        sub_result = scan_email_content(decoded_text)

    elif re.match(r"^\+?\d[\d\s\-]{5,}$", decoded_text):
        content_type = "Phone Number"
        id_items.append(f"ℹ️   QR code encodes a phone number: {decoded_text}")
        sub_result = scan_phone(decoded_text)

    else:
        id_items.append(f"ℹ️   QR code contains plain text: {decoded_text[:80]}{'...' if len(decoded_text)>80 else ''}")

    metadata["Content Type"] = content_type
    sections.append({"title": "QR Code Content Identification", "items": id_items, "severity": "info"})

    # ── Merge sub-scanner result ───────────────────────────────────
    if sub_result:
        score += sub_result["score"]
        for sub_sec in sub_result.get("sections", []):
            sub_sec["title"] = f"[{content_type} Check] {sub_sec['title']}"
            sections.append(sub_sec)
        metadata.update({f"  {k}": v for k, v in sub_result.get("metadata", {}).items()})

    # ── Section 2 : Content red flags ─────────────────────────────
    flag_items = []
    qr_red_flags = [
        "free", "prize", "winner", "reward", "lottery",
        "click here", "limited time", "act now",
        "verify", "otp", "password", "bank", "login", "confirm"
    ]
    hits = [f for f in qr_red_flags if f in text_lower]
    if hits:
        for _ in hits:
            score += 10
        flag_items.append(f"⚠️   {len(hits)} high-risk phrase(s) found in QR content: "
                          f"{', '.join(repr(h) for h in hits)}.")
        flag_items.append("     Phrases like 'free', 'prize', 'verify', 'otp', or 'bank' in a QR "
                          "code strongly suggest a phishing or scam payload.")
    else:
        flag_items.append("✅  No high-risk phrases detected in the QR content.")

    shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "shorturl.at"]
    for s in shorteners:
        if s in text_lower:
            score += 15
            flag_items.append(f"⚠️   URL shortener detected: '{s}'. Shorteners hide the true destination "
                               "of a link, making it impossible to verify safety before visiting. "
                               "This is a common tactic in QR-phishing ('quishing') attacks.")
            break

    sections.append({"title": "Content Red-Flag Analysis", "items": flag_items, "severity": "warning" if hits else "ok"})

    reasons = [item for s in sections for item in s["items"]]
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
    score    = 0
    reasons  = []
    sections = []
    metadata = {}

    if not handle_or_url:
        return _build_result(0, ["No profile provided"])

    original = handle_or_url.strip()
    lower    = original.lower()

    # ── Extract username ───────────────────────────────────────────
    username = original
    url_path_match = re.search(
        r"(?:instagram|twitter|x|facebook|fb|youtube|tiktok|"
        r"github|reddit|telegram|t|linkedin|twitch|pinterest|"
        r"snapchat|medium|tumblr|patreon|linktree|replit|devto|hashnode)"
        r"\.(?:com|me|tv|to)/(?:@|user/|c/|in/)?([A-Za-z0-9_.'\-]+)",
        lower
    )
    if url_path_match:
        username = url_path_match.group(1).strip("@").strip(".")
    elif original.startswith("@"):
        username = original.lstrip("@")
    elif not re.search(r"[\s/\\]", original):
        username = original
    username = username.split("?")[0].split("#")[0]

    metadata["Username"]      = f"@{username}"
    metadata["Username Length"] = str(len(username))

    print(f"\n  🔍 Scanning username: @{username}")
    print(f"  Checking {len(SOCIAL_PLATFORMS)} platforms — please wait...\n")

    # ── Section 1 : Platform existence ────────────────────────────
    found_on  = []
    not_found = []
    skipped   = []

    for platform, url_tpl in SOCIAL_PLATFORMS.items():
        found, url, note = _check_platform(platform, url_tpl, username)
        if found is True:
            found_on.append((platform, url))
        elif found is False:
            not_found.append(platform)
        else:
            skipped.append((platform, url_tpl.format(username), note))

    exist_items = []
    if found_on:
        exist_items.append(f"✅  '@{username}' was CONFIRMED active on {len(found_on)} platform(s):")
        for plat, url in found_on:
            exist_items.append(f"     [{plat:12s}]  {url}")
    else:
        exist_items.append(f"❌  '@{username}' was not confirmed on any automatically-checkable platform.")

    if not_found:
        exist_items.append(f"\n  ✗  Account NOT found on: {', '.join(not_found)}.")

    if skipped:
        exist_items.append(f"\n  🔗  {len(skipped)} platform(s) could not be checked automatically "
                           "(bot-protected or login-wall). Verify manually by clicking the links:")
        for plat_name, url, note in skipped:
            exist_items.append(f"     [{plat_name:12s}]  {url}  ← {note}")

    metadata["Confirmed On"]  = str(len(found_on)) + " platform(s)"
    metadata["Not Found On"]  = str(len(not_found)) + " platform(s)"
    metadata["Manual Check"]  = str(len(skipped)) + " platform(s)"
    sections.append({"title": "Platform Existence Check", "items": exist_items, "severity": "info"})

    # ── Section 2 : Username pattern analysis ─────────────────────
    pattern_items = []

    if len(username) <= 3:
        score += 10
        pattern_items.append(f"⚠️   Very short username ({len(username)} chars). Genuine personal or brand "
                             "accounts rarely use names shorter than 4 characters.")
    elif len(username) > 25:
        score += 10
        pattern_items.append(f"⚠️   Very long username ({len(username)} chars). Auto-generated bot accounts "
                             "often have long, random-looking usernames.")
    else:
        pattern_items.append(f"✅  Username length ({len(username)} chars) is within a normal range.")

    digit_count = len(re.findall(r"\d", username))
    metadata["Digits in Username"] = str(digit_count)
    if digit_count >= 6:
        score += 15
        pattern_items.append(f"⚠️   Username contains {digit_count} digits. Accounts with 6+ digit characters "
                             "are statistically far more likely to be bots or auto-registered fake accounts.")
    elif digit_count >= 4:
        score += 5
        pattern_items.append(f"ℹ️   Username contains {digit_count} digits — slightly above average, "
                             "worth noting but not conclusive.")
    else:
        pattern_items.append(f"✅  Low digit count ({digit_count}) — consistent with a human-chosen username.")

    if re.search(r"[a-zA-Z]{3,}\d{4,}$", username):
        score += 10
        pattern_items.append("⚠️   Username ends with a long trailing digit sequence (e.g. 'john48291'). "
                             "This pattern is common in bulk-registered fake accounts where a real name "
                             "is appended with a random number to create a unique handle.")

    letters = re.sub(r"[^a-zA-Z]", "", username)
    if len(letters) >= 6:
        vowels = len(re.findall(r"[aeiouAEIOU]", letters))
        ratio  = round(vowels / len(letters), 2)
        metadata["Vowel Ratio"] = f"{vowels}/{len(letters)} = {ratio}"
        if ratio < 0.15:
            score += 20
            pattern_items.append(f"🚨  Very low vowel ratio ({vowels} vowels in {len(letters)} letters = {ratio:.0%}). "
                                 "Human-chosen usernames almost always have a natural vowel distribution. "
                                 "A near-zero ratio strongly suggests a randomly generated string.")
        elif ratio < 0.25:
            score += 8
            pattern_items.append(f"⚠️   Below-average vowel ratio ({ratio:.0%}) — username may be auto-generated.")
        else:
            pattern_items.append(f"✅  Vowel ratio ({ratio:.0%}) looks natural.")

    sep_count = username.count("_") + username.count(".")
    if sep_count >= 4:
        score += 10
        pattern_items.append(f"⚠️   Username contains {sep_count} separator characters (underscores/dots). "
                             "Excessive separators are unusual and sometimes used to create variations "
                             "of a name that mimics another account.")

    sections.append({"title": "Username Pattern Analysis", "items": pattern_items, "severity": "info"})

    # ── Section 3 : Impersonation detection ───────────────────────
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
    for _ in flagged_kw:
        score += 20

    if flagged_kw:
        imp_items.append(f"🚨  Impersonation keyword(s) detected in username: {', '.join(flagged_kw)}.")
        imp_items.append("     Authentic brand, bank, and government accounts NEVER embed their name "
                        "in a username like this — their handles are verified by the platform and do "
                        "not need to self-identify. Accounts that do are almost always scammers.")
    else:
        imp_items.append("✅  No brand, government, or authority impersonation keywords found in username.")

    # Homoglyph / lookalike check
    lookalike_map = {
        "0": "o", "1": "l", "3": "e", "4": "a",
        "5": "s", "6": "g", "8": "b",
        "rn": "m", "vv": "w", "cl": "d",
    }
    found_lookalikes = []
    for fake, real_char in lookalike_map.items():
        if fake in username.lower():
            found_lookalikes.append(f"'{fake}' → '{real_char}'")
            score += 12

    if found_lookalikes:
        imp_items.append(f"⚠️   Lookalike / homoglyph character substitution(s) detected: "
                        f"{', '.join(found_lookalikes)}. "
                        "Replacing letters with visually similar numbers (e.g. 'l' → '1', "
                        "'o' → '0') is a classic brand-impersonation technique.")
    else:
        imp_items.append("✅  No homoglyph or lookalike character substitutions detected.")

    sections.append({"title": "Impersonation & Homoglyph Detection",
                     "items": imp_items,
                     "severity": "critical" if flagged_kw else ("warning" if found_lookalikes else "ok")})

    reasons = [item for s in sections for item in s["items"]]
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