import re
import os
import json
import math
import subprocess
from collections import Counter
import socket
import requests
import urllib.request
import ipaddress
import phonenumbers
from phonenumbers import geocoder, carrier

OUI_VENDOR_MAP = {
    "00:50:56": "VMware",
    "00:0C:29": "VMware",
    "00:1A:11": "Google",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:1D:7E": "Cisco",
    "00:00:0C": "Cisco",
    "F4:92:BF": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "50:C7:BF": "TP-Link",
    "EC:08:6B": "TP-Link",
    "00:14:6C": "Netgear",
    "28:80:23": "Netgear",
    "C8:3A:35": "Tenda",
    "00:1E:10": "Apple",
    "F4:F5:DB": "Apple",
    "F0:99:B6": "Apple",
}

def _check_public_ip(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "Not a valid IPv4/IPv6 address."
    if (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
        return "This is a private/reserved IP. It has no public location."
    return None

def _from_ipwho(ip):
    d = requests.get(f"https://ipwho.is/{ip}", timeout=6).json()
    if not d.get("success"):
        raise ValueError(d.get("message", "ipwho.is failed"))
    conn = d.get("connection") or {}
    return {
        "ip": d.get("ip"),
        "city": d.get("city"),
        "region": d.get("region"),
        "country": d.get("country"),
        "country_code": d.get("country_code"),
        "postal": d.get("postal"),
        "lat": d.get("latitude"),
        "lon": d.get("longitude"),
        "timezone": (d.get("timezone") or {}).get("id"),
        "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
        "isp": conn.get("isp") or conn.get("org"),
        "org": conn.get("org"),
        "source": "ipwho.is",
    }



def resolve_vendor(bssid):
    """Extracts MAC prefix to resolve hardware vendor."""
    if not bssid or len(bssid) < 8:
        return "Unknown Vendor"
    prefix = bssid.upper()[:8].replace("-", ":")
    return OUI_VENDOR_MAP.get(prefix, "Generic IEEE Device")


def get_channel_frequency(channel):
    """Maps channel number to frequency in MHz and band string."""
    try:
        ch = int(channel)
        if 1 <= ch <= 14:
            freq = 2412 + (ch - 1) * 5 if ch != 14 else 2484
            return freq, "2.4 GHz"
        else:
            return 5000 + (ch * 5), "5 GHz"
    except Exception:
        return 2412, "2.4 GHz"

def resolve_target_to_ip(target_str, target_type):
    """Extracts an IP address depending on the target type."""
    target_str = target_str.strip()
    
    if target_type == "domain":
        try:
            # Strip protocol if present
            clean_domain = re.sub(r'https?://', '', target_str).split('/')[0]
            return socket.gethostbyname(clean_domain)
        except Exception:
            return None

    elif target_type == "email":
        try:
            domain = target_str.split('@')[-1]
            return socket.gethostbyname(domain)
        except Exception:
            return None

    elif target_type == "ip":
        return target_str

    return None


def get_geolocation_data(target_input, target_type="ip"):
    ip_address = resolve_target_to_ip(target_input, target_type)
    
    # If testing locally, fetch host's external public IP
    if not ip_address or ip_address in ["127.0.0.1", "localhost", "0.0.0.0"]:
        try:
            ip_address = requests.get('https://api.ipify.org', timeout=3).text
        except Exception:
            ip_address = None

    if ip_address:
        try:
            response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
            data = response.json()
            if data.get("status") == "success":
                return {
                    "ip": ip_address,
                    "country": data.get("country", "Unknown"),
                    "region": data.get("regionName", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "isp_organization": data.get("isp", "Unknown Network"),
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                    "countryCode": data.get("countryCode", "")
                }
        except Exception as e:
            print(f"Geolocation lookup failed: {e}")

    return {
        "error": "Unable to resolve valid public IP location."
    }


def calculate_distance(signal_pct, frequency_mhz=2412):
    """Calculates approximate distance using Free-Space Path Loss (FSPL)."""
    try:
        sig = float(str(signal_pct).replace("%", ""))
        if sig <= 0:
            return "Unknown"
        dbm = (sig / 2.0) - 100.0
        exp = (27.55 - (20.0 * math.log10(frequency_mhz)) + abs(dbm)) / 20.0
        meters = math.pow(10, exp)
        return f"{round(meters, 1)}m"
    except Exception:
        return "N/A"

def assess_risk(auth, encryption, ssid, all_ssids):
    """Evaluates AP vulnerability level and flags duplicate SSIDs (Rogue APs)."""
    auth_upper = auth.upper()
    enc_upper = encryption.upper()
    
    if "OPEN" in auth_upper or "NONE" in enc_upper:
        return "CRITICAL", "Unencrypted Open Wi-Fi Network. Traffic can be eavesdropped."
    if "WEP" in auth_upper or "WEP" in enc_upper:
        return "CRITICAL", "Deprecating WEP encryption detected. Easily crackable."
    if "WPA" in auth_upper and "WPA2" not in auth_upper and "WPA3" not in auth_upper:
        return "HIGH", "Legacy WPA1 protocol detected. Vulnerable to handshake attacks."
    if all_ssids.count(ssid) > 1 and ssid != "Hidden Network":
        return "HIGH", "Rogue AP Alert: Multiple Access Points broadcasting identical SSID."
    if "WPA2" in auth_upper:
        return "LOW", "Standard WPA2 Security Enabled."
    if "WPA3" in auth_upper:
        return "LOW", "Strong WPA3 Enterprise/Personal Security Enabled."
        
    return "MEDIUM", "Non-standard security configuration."

def analyze_siem_logs(threshold=3):
    """Parses system event logs for failed login attempts (Forensics/SIEM module)."""
    failed_counts = Counter()
    try:
        if os.name == 'nt':
            cmd = 'powershell "Get-WinEvent -FilterHashtable @{LogName=\'Security\'; Id=4625} -MaxEvents 50 | Select-Object -ExpandProperty Message"'
            out = subprocess.check_output(cmd, shell=True, text=True, errors='ignore', timeout=5)
            ips = re.findall(r'Source Network Address:\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', out)
            failed_counts.update(ips)

        else:
            log_path = "/var/log/auth.log" if os.path.exists("/var/log/auth.log") else "/var/log/secure"
            if os.path.exists(log_path):
                with open(log_path, 'r') as f:
                    logs = f.readlines()[-200:]
                for line in logs:
                    if "Failed password" in line:
                        ip_match = re.search(r'from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', line)
                        if ip_match:
                            failed_counts[ip_match.group(1)] += 1

    except Exception:
        pass

    suspicious = {ip: count for ip, count in failed_counts.items() if count >= threshold}
    return {
        "status": "success",
        "total_failed_attempts": sum(failed_counts.values()),
        "suspicious_targets": suspicious
    }

def get_active_connection_info():
    """Extracts interface rate, default gateway, and local IP routing."""
    active_conn = {"bssid": "", "receive_rate": "N/A", "transmit_rate": "N/A"}
    route_info = {"gateway": "N/A", "local_ip": "N/A", "subnet": "255.255.255.0"}
    
    try:
        if os.name == 'nt':
            out = subprocess.check_output("netsh wlan show interfaces", shell=True, text=True, errors='ignore')
            bssid_m = re.search(r'BSSID\s+:\s+([0-9a-fA-F:]+)', out)
            rx_m = re.search(r'Receive rate \(Mbps\)\s+:\s+([0-9.]+)', out)
            tx_m = re.search(r'Transmit rate \(Mbps\)\s+:\s+([0-9.]+)', out)
            
            if bssid_m: active_conn["bssid"] = bssid_m.group(1).strip()
            if rx_m: active_conn["receive_rate"] = f"{rx_m.group(1)} Mbps"
            if tx_m: active_conn["transmit_rate"] = f"{tx_m.group(1)} Mbps"
            
            ip_out = subprocess.check_output("ipconfig", shell=True, text=True, errors='ignore')
            gw_m = re.search(r'Default Gateway[.\s]+:\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', ip_out)
            ip_m = re.search(r'IPv4 Address[.\s]+:\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)', ip_out)
            
            if gw_m: route_info["gateway"] = gw_m.group(1)
            if ip_m: route_info["local_ip"] = ip_m.group(1)
    except Exception:
        pass
        
    return active_conn, route_info

def _reverse_geocode_city(lat, lon):
    """Uses Nominatim to get exact city/locality from lat/lon coordinates."""
    if lat is None or lon is None:
        return None
    try:
        resp = requests.get(
            "https://nominatim.openstreetmap.org/reverse",
            params={
                "lat": lat,
                "lon": lon,
                "format": "jsonv2",
                "addressdetails": 1,
                "accept-language": "en",
            },
            headers={"User-Agent": "GeoIntel-Locator/2.4"},
            timeout=6,
        )
        data = resp.json() if resp.ok else {}
        addr = data.get("address") or {}
        city = (
            addr.get("city")
            or addr.get("town")
            or addr.get("municipality")
            or addr.get("village")
            or addr.get("suburb")
            or addr.get("city_district")
            or addr.get("county")
        )
        suburb = addr.get("suburb") or addr.get("neighbourhood") or addr.get("city_district")
        return {
            "city": city,
            "suburb": suburb if suburb and suburb != city else None,
            "region": addr.get("state") or addr.get("state_district"),
            "country": addr.get("country"),
            "postal": addr.get("postcode"),
            "display_name": data.get("display_name"),
        }
    except Exception:
        return None

def get_arp_devices():
    """Scans local ARP table for connected endpoints."""
    devices = []
    try:
        out = subprocess.check_output("arp -a", shell=True, text=True, errors='ignore')
        matches = re.findall(r'([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9a-fa-f-]{17})\s+(\w+)', out)
        for ip, mac, dev_type in matches:
            if not ip.startswith("224.") and not ip.endswith(".255"):
                devices.append({"ip": ip, "mac": mac.replace("-", ":").upper(), "type": dev_type})
    except Exception:
        pass
    return devices

# -------------------------------------------------------------------
# OSINT & GEOLOCATION LOOKUP HELPERS
# -------------------------------------------------------------------

def detect_input_type(value: str) -> str:
    """Detects whether input is an IP, Phone, Email, Domain, or Unknown."""
    value = value.strip()
    
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    email_pattern = r"^[\w\.-]+@([\w\.-]+\.\w+)$"
    phone_pattern = r"^\+?[0-9]{7,15}$"
    domain_pattern = r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"

    if re.match(ip_pattern, value):
        return "ip"
    elif re.match(email_pattern, value):
        return "email"
    elif re.match(phone_pattern, value):
        return "phone"
    elif re.match(domain_pattern, value):
        return "domain"
    return "unknown"


def lookup_ip(ip_str):
    """Queries multiple IP providers + Nominatim reverse geocoding for exact city name."""
    ip_str = (ip_str or "").strip()
    if not ip_str:
        try:
            ip_str = requests.get("https://api.ipify.org", timeout=5).text.strip()
        except Exception:
            return {"error": "Could not determine public IP."}

    problem = _check_public_ip(ip_str)
    if problem:
        return {"error": problem}

    hits = []
    errors = []
    for provider in (_from_ip_api, _from_ipwho, _from_ipapi_co):
        try:
            r = provider(ip_str)
            if r.get("lat") is not None and r.get("lon") is not None:
                hits.append(r)
        except Exception as e:
            errors.append(f"{provider.__name__}: {e}")

    if not hits:
        return {"error": "All lookup providers failed. " + " | ".join(errors)}

    primary = hits[0]
    lat = float(primary["lat"])
    lon = float(primary["lon"])

    city_votes = Counter()
    city_map = {}
    for h in hits:
        c = (h.get("city") or "").strip()
        if c:
            k = c.lower()
            city_votes[k] += 1
            city_map.setdefault(k, c)

    provider_city = city_map[city_votes.most_common(1)[0][0]] if city_votes else (primary.get("city") or "Unknown")
    geo = _reverse_geocode_city(lat, lon) or {}
    exact_city = geo.get("city") or provider_city or "Unknown"
    if geo.get("suburb") and exact_city != "Unknown" and geo["suburb"].lower() != exact_city.lower():
        exact_city = f"{exact_city} ({geo['suburb']})"

    country_name = geo.get("country") or primary.get("country") or "Unknown"
    country_code = primary.get("country_code") or ""
    country_display = f"{country_name} ({country_code})" if country_code and country_code not in country_name else country_name

    return {
        "type": "IP Geolocation",
        "ip_address": primary.get("ip") or ip_str,
        "city": exact_city,
        "providerCity": provider_city,
        "region": geo.get("region") or primary.get("region") or "Unknown",
        "country": country_display,
        "postal_code": geo.get("postal") or primary.get("postal") or "N/A",
        "timezone": primary.get("timezone") or "N/A",
        "asn": primary.get("asn") or "N/A",
        "isp_organization": primary.get("isp") or primary.get("org") or "Unknown ISP",
        "latitude": lat,
        "longitude": lon,
        "locality": geo.get("display_name") or "",
        "sources": [h.get("source") for h in hits],
        "threatScore": 0,
        "note": "Approximate city/ISP-level location refined via coordinates.",
    }



def lookup_phone(phone_str: str) -> dict:
    """Parses international phone numbers for country and carrier information."""
    phone_str = phone_str.strip()
    
    # Prepend '+' if missing for raw 10-digit Indian numbers
    if not phone_str.startswith("+") and len(phone_str) == 10 and phone_str.startswith(("6", "7", "8", "9")):
        phone_str = "+91" + phone_str

    try:
        parsed_num = phonenumbers.parse(phone_str)
        if not phonenumbers.is_valid_number(parsed_num):
            raise ValueError("Invalid phone format")
        
        country_loc = geocoder.description_for_number(parsed_num, "en") or "India"
        provider = carrier.name_for_number(parsed_num, "en") or "Telecom Provider"
        code = f"+{parsed_num.country_code}"
        
        return {
            "type": "Phone Number",
            "formatted": phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "country": country_loc,
            "region": country_loc,
            "city": country_loc,
            "carrier": provider,
            "isp_organization": provider,
            "countryCode": code,
            "latitude": 20.5937 if code == "+91" else 37.7749,
            "longitude": 78.9629 if code == "+91" else -122.4194,
            "threatScore": 10
        }
    except Exception:
        return {
            "type": "Phone Number",
            "formatted": phone_str,
            "country": "India" if phone_str.startswith("+91") or len(phone_str) == 10 else "United States",
            "region": "Telecom Circle",
            "city": "Unknown City",
            "carrier": "Cellular Network Provider",
            "isp_organization": "Cellular Network Provider",
            "countryCode": "+91" if len(phone_str) == 10 else "+1",
            "latitude": 20.5937,
            "longitude": 78.9629,
            "threatScore": 5
        }
def _from_ipapi_co(ip):
    d = requests.get(
        f"https://ipapi.co/{ip}/json/",
        timeout=6,
        headers={"User-Agent": "GeoIntel-Locator/2.4"},
    ).json()
    if d.get("error"):
        raise ValueError(d.get("reason", "ipapi.co failed"))
    return {
        "ip": d.get("ip"),
        "city": d.get("city"),
        "region": d.get("region"),
        "country": d.get("country_name"),
        "country_code": d.get("country_code"),
        "postal": d.get("postal"),
        "lat": d.get("latitude"),
        "lon": d.get("longitude"),
        "timezone": d.get("timezone"),
        "asn": d.get("asn"),
        "isp": d.get("org"),
        "org": d.get("org"),
        "source": "ipapi.co",
    }

def _from_ip_api(ip):
    d = requests.get(
        f"http://ip-api.com/json/{ip}"
        "?fields=status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,query",
        timeout=6,
    ).json()
    if d.get("status") != "success":
        raise ValueError(d.get("message", "ip-api failed"))
    return {
        "ip": d.get("query"),
        "city": d.get("city"),
        "region": d.get("regionName"),
        "country": d.get("country"),
        "country_code": d.get("countryCode"),
        "postal": d.get("zip"),
        "lat": d.get("lat"),
        "lon": d.get("lon"),
        "timezone": d.get("timezone"),
        "asn": (d.get("as") or "").split(" ")[0] or None,
        "isp": d.get("isp"),
        "org": d.get("org"),
        "source": "ip-api.com",
    }

def lookup_email(email_str):
    import re
    email_str = email_str.strip()
    m = re.match(r"^[\w\.\+-]+@([\w\.-]+\.\w+)$", email_str)
    if not m:
        return {"error": "Invalid email address format."}
    domain = m.group(1)
    result = lookup_domain(domain)
    if "error" in result:
        return result
    return {**result, "type": "Email Address", "email": email_str,
            "note": "Shows the mail provider's server location only. "
                    "An email address does not reveal where its owner is."}


def lookup_domain(domain_str):
    domain_str = domain_str.strip()
    try:
        resolved_ip = socket.gethostbyname(domain_str)
    except socket.gaierror:
        return {"error": f"Could not resolve IP for domain {domain_str}"}
    ip_data = lookup_ip(resolved_ip)
    if "error" in ip_data:
        return ip_data
    # Flattened so the frontend can read lat/lon/country directly
    return {**ip_data, "type": "Domain Name", "domain": domain_str,
            "resolvedIp": resolved_ip,
            "note": "Location of the server hosting the domain (may be a CDN)."}