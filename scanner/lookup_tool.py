from collections import Counter
import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder
    HAS_PHONENUMBERS = True
except ImportError:
    HAS_PHONENUMBERS = False

# Optional MaxMind GeoLite2 support
try:
    import geoip2.database
    import geoip2.errors
    HAS_GEOIP2 = True
except ImportError:
    HAS_GEOIP2 = False

# -------------------------------------------------------------------
# Lookup Functions
# -------------------------------------------------------------------

_maxmind_reader = None
_maxmind_db_path = None


def _get_script_dir():
    return os.path.dirname(os.path.abspath(__file__))


def _find_maxmind_db():
    """Look for GeoLite2-City.mmdb in common locations."""
    candidates = [
        os.path.join(_get_script_dir(), "GeoLite2-City.mmdb"),
        os.path.join(_get_script_dir(), "data", "GeoLite2-City.mmdb"),
        os.path.join(_get_script_dir(), "geoip", "GeoLite2-City.mmdb"),
        os.path.expanduser("~/GeoLite2-City.mmdb"),
        os.path.expanduser("~/geoip/GeoLite2-City.mmdb"),
        "/usr/share/GeoIP/GeoLite2-City.mmdb",
        "/var/lib/GeoIP/GeoLite2-City.mmdb",
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _get_maxmind_reader():
    """Lazy-load and cache the MaxMind GeoLite2 City database reader."""
    global _maxmind_reader, _maxmind_db_path
    if not HAS_GEOIP2:
        return None
    if _maxmind_reader is not None:
        return _maxmind_reader

    db_path = _find_maxmind_db()
    if not db_path:
        return None

    try:
        _maxmind_reader = geoip2.database.Reader(db_path)
        _maxmind_db_path = db_path
        return _maxmind_reader
    except Exception:
        return None


def _get_reverse_dns(ip_str):
    try:
        host, _, _ = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return "No PTR record"


def _get_env_key(*names):
    """Read an API key from environment variables or a local .env file."""
    for name in names:
        val = os.getenv(name, "").strip()
        if val:
            return val

    env_path = os.path.join(_get_script_dir(), ".env")
    if os.path.isfile(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, val = line.split("=", 1)
                    if key.strip() in names:
                        return val.strip().strip('"').strip("'")
        except OSError:
            pass
    return ""


def _get_vt_api_key():
    return _get_env_key("VIRUSTOTAL_API_KEY", "VT_API_KEY")


def _get_ipinfo_token():
    return _get_env_key("IPINFO_TOKEN", "IPINFO_API_KEY")


def _get_ipgeolocation_key():
    return _get_env_key("IPGEOLOCATION_API_KEY", "IPGEOLOCATION_KEY")


def _fetch_windows_device_location():
    ps_script = """
    Add-Type -AssemblyName System.Device
    $watcher = New-Object System.Device.Location.GeoCoordinateWatcher
    $watcher.Start()
    $deadline = (Get-Date).AddSeconds(6)
    while ((Get-Date) -lt $deadline) {
        if ($watcher.Position.Location.IsUnknown -eq $false) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    $loc = $watcher.Position.Location
    if ($loc.IsUnknown) {
        Write-Output "UNKNOWN"
    } else {
        Write-Output "$($loc.Latitude)|$($loc.Longitude)|$($loc.HorizontalAccuracy)"
    }
    $watcher.Stop()
    """
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        text=True,
        timeout=12,
    )
    out = (completed.stdout or "").strip()
    if not out or out == "UNKNOWN":
        raise RuntimeError(
            "Windows location unavailable. Check that Windows Location Services is enabled and allowed for desktop apps."
        )
    parts = out.split("|")
    if len(parts) < 2:
        raise RuntimeError(f"Unexpected location output: {out}")
    lat = float(parts[0])
    lon = float(parts[1])
    acc = parts[2] if len(parts) > 2 else "Unknown"
    return lat, lon, acc


def _fetch_json(url, headers=None, timeout=8):
    req_headers = {
        "User-Agent": "Python-Locator-App/1.2",
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _extract_city_from_nominatim_address(addr):
    if not isinstance(addr, dict):
        return None
    for key in ("city", "town", "municipality", "village", "suburb", "city_district", "county"):
        if addr.get(key):
            return addr.get(key)
    return None


def reverse_geocode_coords(lat, lon):
    """Reverse-geocodes coordinates via OpenStreetMap Nominatim to get exact city/locality."""
    if lat is None or lon is None:
        return None
    query = urllib.parse.urlencode({
        "lat": lat,
        "lon": lon,
        "format": "jsonv2",
        "addressdetails": 1,
        "accept-language": "en",
    })
    url = f"https://nominatim.openstreetmap.org/reverse?{query}"
    data = _fetch_json(url, timeout=8)
    if not isinstance(data, dict) or data.get("error"):
        return None

    addr = _as_dict(data.get("address"))
    city = _extract_city_from_nominatim_address(addr)
    suburb = addr.get("suburb") or addr.get("neighbourhood") or addr.get("city_district")
    return {
        "city": city,
        "suburb": suburb if suburb and suburb != city else None,
        "region": addr.get("state") or addr.get("state_district"),
        "country": addr.get("country"),
        "postal": addr.get("postcode"),
        "display_name": data.get("display_name"),
    }


def _is_non_public_ip(ip_str):
    try:
        addr = ipaddress.ip_address(ip_str)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
            or addr.is_unspecified
        )
    except ValueError:
        return False


def _has_useful_location(info):
    has_coords = info.get("lat") is not None and info.get("lon") is not None
    has_place = any(info.get(k) for k in ("city", "region", "country", "org"))
    return has_coords or has_place


def check_virustotal_ip(ip_address):
    """Queries VirusTotal v3 API for IP reputation and detection stats."""
    api_key = _get_vt_api_key()
    if not api_key:
        return [
            "\n--- VIRUSTOTAL THREAT INTEL ---",
            "VT Status   : API key not set (set VIRUSTOTAL_API_KEY, VT_API_KEY, or .env)",
        ]

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
    try:
        payload = _fetch_json(url, headers={"x-apikey": api_key}, timeout=10)
        attrs = _as_dict(_as_dict(payload.get("data")).get("attributes"))
        stats = _as_dict(attrs.get("last_analysis_stats"))

        return [
            "\n--- VIRUSTOTAL THREAT INTEL ---",
            (
                f"Detections  : {stats.get('malicious', 0)} malicious, "
                f"{stats.get('suspicious', 0)} suspicious, "
                f"{stats.get('harmless', 0)} harmless, "
                f"{stats.get('undetected', 0)} undetected"
            ),
            f"Reputation  : {attrs.get('reputation', 0)}",
            f"AS Owner    : {attrs.get('as_owner', 'Unknown')}",
            f"Network     : {attrs.get('network', 'Unknown')}",
        ]
    except urllib.error.HTTPError as e:
        return ["\n--- VIRUSTOTAL THREAT INTEL ---", f"VT Error    : HTTP {e.code} ({e.reason})"]
    except Exception as e:
        return ["\n--- VIRUSTOTAL THREAT INTEL ---", f"VT Error    : {e}"]


# -------------------------------------------------------------------
# Provider query functions
# -------------------------------------------------------------------


def _query_maxmind(ip_str):
    reader = _get_maxmind_reader()
    if reader is None:
        raise RuntimeError("GeoLite2-City.mmdb not found or geoip2 not installed")

    try:
        response = reader.city(ip_str)
    except geoip2.errors.AddressNotFoundError:
        raise RuntimeError("IP not found in MaxMind database")
    except Exception as e:
        raise RuntimeError(str(e))

    city = response.city.name
    region = response.subdivisions.most_specific.name if response.subdivisions else None
    country = response.country.name
    postal = response.postal.code
    timezone = response.location.time_zone
    lat = response.location.latitude
    lon = response.location.longitude

    org = None
    asn_display = "Unknown"
    if hasattr(response, "traits") and response.traits:
        org = getattr(response.traits, "isp", None) or getattr(response.traits, "organization", None)
        asn = getattr(response.traits, "autonomous_system_number", None)
        asn_org = getattr(response.traits, "autonomous_system_organization", None)
        if asn and asn_org:
            asn_display = f"AS{asn} ({asn_org})"
        elif asn_org:
            asn_display = asn_org
        elif asn:
            asn_display = f"AS{asn}"

    return {
        "ip": ip_str,
        "city": city,
        "region": region,
        "country": country,
        "postal": postal,
        "timezone": timezone,
        "org": org,
        "asn": asn_display,
        "flags": "Local MaxMind GeoLite2 (offline)",
        "lat": lat,
        "lon": lon,
        "source": "MaxMind GeoLite2",
    }


def _query_ip_api_com(ip_str):
    url = f"http://ip-api.com/json/{ip_str}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query,mobile,proxy,hosting"
    data = _fetch_json(url, timeout=8)

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from ip-api.com")
    if data.get("status") != "success":
        raise RuntimeError(data.get("message") or "ip-api.com lookup failed")

    flags = []
    if data.get("mobile"):
        flags.append("Mobile")
    if data.get("proxy"):
        flags.append("Proxy")
    if data.get("hosting"):
        flags.append("Datacenter/Hosting")

    return {
        "ip": data.get("query") or ip_str,
        "city": data.get("city"),
        "region": data.get("regionName"),
        "country": data.get("country"),
        "postal": data.get("zip"),
        "timezone": data.get("timezone"),
        "org": data.get("isp") or data.get("org"),
        "asn": data.get("as") or "Unknown",
        "flags": ", ".join(flags) if flags else "Standard / Unflagged",
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "source": "ip-api.com",
    }


def _query_db_ip_free(ip_str):
    url = f"http://api.db-ip.com/v2/free/{ip_str}"
    data = _fetch_json(url, timeout=8)

    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from db-ip")
    if data.get("errorCode") or data.get("error"):
        raise RuntimeError(data.get("error") or data.get("errorCode") or "db-ip error")

    return {
        "ip": data.get("ipAddress") or ip_str,
        "city": data.get("city"),
        "region": data.get("stateProv"),
        "country": data.get("countryName"),
        "postal": data.get("zipCode") or data.get("postal"),
        "timezone": data.get("timeZone") or data.get("timezone"),
        "org": data.get("organization") or data.get("isp"),
        "asn": data.get("asNumber") or "Unknown",
        "flags": "Basic free lookup (db-ip)",
        "lat": data.get("latitude") or data.get("lat"),
        "lon": data.get("longitude") or data.get("lon"),
        "source": "db-ip free",
    }


def _query_ipapi_is(ip_str):
    url = f"https://api.ipapi.is/?q={ip_str}" if ip_str else "https://api.ipapi.is/"
    data = _fetch_json(url, timeout=8)
    if isinstance(data, str):
        raise RuntimeError(data)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected response format: {type(data).__name__}")
    if data.get("error"):
        raise RuntimeError(str(data.get("error")))

    loc = _as_dict(data.get("location"))
    company = _as_dict(data.get("company"))
    asn = _as_dict(data.get("asn"))

    flags = []
    if data.get("is_mobile"):
        flags.append("Mobile/CGNAT")
    if data.get("is_vpn"):
        flags.append("VPN")
    if data.get("is_proxy"):
        flags.append("Proxy")
    if data.get("is_tor"):
        flags.append("Tor")
    if data.get("is_datacenter"):
        flags.append("Datacenter/Hosting")
    if data.get("is_satellite"):
        flags.append("Satellite")

    asn_num = asn.get("asn")
    asn_org = asn.get("org")
    asn_display = f"AS{asn_num} ({asn_org})" if asn_num and asn_org else (asn_org or "Unknown")

    return {
        "ip": data.get("ip") or ip_str,
        "city": loc.get("city"),
        "region": loc.get("state"),
        "country": loc.get("country"),
        "postal": loc.get("zip"),
        "timezone": loc.get("timezone"),
        "org": company.get("name") or asn_org,
        "asn": asn_display,
        "flags": ", ".join(flags) if flags else "Standard / Unflagged",
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
        "source": "ipapi.is",
    }


def _query_ipwho_is(ip_str):
    url = f"https://ipwho.is/{ip_str}" if ip_str else "https://ipwho.is/"
    data = _fetch_json(url, timeout=8)
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from ipwho.is")
    if not data.get("success", True):
        raise RuntimeError(data.get("message") or "ipwho.is lookup failed")

    conn = _as_dict(data.get("connection"))
    tz = _as_dict(data.get("timezone"))
    asn_num = conn.get("asn")
    asn_org = conn.get("org")
    asn_display = f"AS{asn_num} ({asn_org})" if asn_num and asn_org else (asn_org or "Unknown")

    return {
        "ip": data.get("ip") or ip_str,
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "postal": data.get("postal"),
        "timezone": tz.get("id"),
        "org": conn.get("isp") or asn_org,
        "asn": asn_display,
        "flags": "Basic lookup (no carrier/VPN flag breakdown)",
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "source": "ipwho.is",
    }


def _query_ipapi_co(ip_str):
    url = f"https://ipapi.co/{ip_str}/json/" if ip_str else "https://ipapi.co/json/"
    data = _fetch_json(url, timeout=8)
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from ipapi.co")
    if "error" in data or data.get("reserved"):
        raise RuntimeError(data.get("reason") or "ipapi.co returned an error/reserved IP")

    return {
        "ip": data.get("ip") or ip_str,
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country_name"),
        "postal": data.get("postal"),
        "timezone": data.get("timezone"),
        "org": data.get("org"),
        "asn": data.get("asn") or "Unknown",
        "flags": "Basic lookup",
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "source": "ipapi.co",
    }


def _query_ipinfo(ip_str):
    token = _get_ipinfo_token()
    if token:
        url = f"https://ipinfo.io/{ip_str}/json?token={token}" if ip_str else f"https://ipinfo.io/json?token={token}"
    else:
        url = f"https://ipinfo.io/{ip_str}/json" if ip_str else "https://ipinfo.io/json"

    data = _fetch_json(url, timeout=8)
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from ipinfo.io")
    if data.get("error"):
        raise RuntimeError(str(data.get("error")))

    loc = data.get("loc") or ""
    lat = lon = None
    if loc and "," in loc:
        try:
            parts = loc.split(",")
            lat = float(parts[0].strip())
            lon = float(parts[1].strip())
        except (ValueError, IndexError):
            pass

    return {
        "ip": data.get("ip") or ip_str,
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country"),
        "postal": data.get("postal"),
        "timezone": data.get("timezone"),
        "org": data.get("org"),
        "asn": data.get("org") or "Unknown",
        "flags": "ipinfo.io lookup",
        "lat": lat,
        "lon": lon,
        "source": "ipinfo.io",
    }


def _query_ipgeolocation(ip_str):
    api_key = _get_ipgeolocation_key()
    if not api_key:
        raise RuntimeError("IPGEOLOCATION_API_KEY not set")

    url = f"https://api.ipgeolocation.io/ipgeo?apiKey={api_key}"
    if ip_str:
        url += f"&ip={ip_str}"

    data = _fetch_json(url, timeout=8)
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected response format from ipgeolocation.io")
    if data.get("message") and "error" in str(data.get("message")).lower():
        raise RuntimeError(data.get("message"))

    return {
        "ip": data.get("ip") or ip_str,
        "city": data.get("city"),
        "region": data.get("state_prov"),
        "country": data.get("country_name"),
        "postal": data.get("zipcode"),
        "timezone": data.get("time_zone", {}).get("name") if isinstance(data.get("time_zone"), dict) else data.get("time_zone"),
        "org": data.get("isp") or data.get("organization"),
        "asn": data.get("asn") or "Unknown",
        "flags": "ipgeolocation.io lookup",
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "source": "ipgeolocation.io",
    }


def _build_consensus_city(results, geo_info):
    """Combines multi-provider city votes and Nominatim reverse-geocoded city/locality."""
    city_votes = Counter()
    city_canonical = {}

    for item in results:
        raw_city = (item.get("city") or "").strip()
        if raw_city:
            key = raw_city.lower()
            city_votes[key] += 1
            city_canonical.setdefault(key, raw_city)

    top_provider_city = None
    if city_votes:
        top_key, _ = city_votes.most_common(1)[0]
        top_provider_city = city_canonical[top_key]

    geo_city = (geo_info or {}).get("city")
    geo_suburb = (geo_info or {}).get("suburb")

    best_city = geo_city or top_provider_city or "Unknown"
    if geo_suburb and best_city != "Unknown" and geo_suburb.lower() != best_city.lower():
        exact_display = f"{best_city} ({geo_suburb})"
    else:
        exact_display = best_city

    all_cities = []
    for k, count in city_votes.most_common():
        label = city_canonical[k]
        all_cities.append(f"{label} ({count})" if count > 1 else label)

    return exact_display, top_provider_city, all_cities


def analyze_ip(ip_str):
    """Queries multiple IP geolocation providers, resolves consensus city + Nominatim locality, and checks VirusTotal."""
    ip_str = ip_str.strip()

    if ip_str and _is_non_public_ip(ip_str):
        return (
            "=== NON-PUBLIC / LOCAL IP ===\n"
            f"IP Address : {ip_str}\n"
            "Status     : Private, loopback, or reserved address (not routable on the public internet).\n"
            "Tip        : Leave the input blank to check your own public IP, or enter a public IPv4/IPv6 address.",
            None,
            None,
        )

    providers = []
    if HAS_GEOIP2 and _find_maxmind_db():
        providers.append(("MaxMind GeoLite2", _query_maxmind))
    providers.append(("ip-api.com", _query_ip_api_com))
    providers.append(("ipapi.is", _query_ipapi_is))
    providers.append(("ipwho.is", _query_ipwho_is))
    providers.append(("ipinfo.io", _query_ipinfo))
    providers.append(("db-ip free", _query_db_ip_free))
    providers.append(("ipapi.co", _query_ipapi_co))
    if _get_ipgeolocation_key():
        providers.append(("ipgeolocation.io", _query_ipgeolocation))

    successful_results = []
    errors = []

    # Query top providers to get accurate city consensus (stop once we have 3 valid hits)
    for provider_name, fn in providers:
        if len(successful_results) >= 3:
            break
        try:
            info = fn(ip_str)
            if not _has_useful_location(info):
                errors.append(f"{provider_name} (empty location)")
                continue
            successful_results.append(info)
        except Exception as e:
            errors.append(f"{provider_name} ({e})")

    if not successful_results:
        return "IP Lookup Failed across providers:\n- " + "\n- ".join(errors), None, None

    primary = successful_results[0]
    resolved_ip = primary.get("ip")
    lat = primary.get("lat")
    lon = primary.get("lon")

    # Prefer coordinates from a result that also matched the consensus city
    geo_info = reverse_geocode_coords(lat, lon) if (lat is not None and lon is not None) else None
    exact_city, provider_city, all_cities = _build_consensus_city(successful_results, geo_info)

    flags_text = primary.get("flags") or "Unknown"
    for r in successful_results:
        r_flags = r.get("flags") or ""
        if any(k in r_flags for k in ("Mobile", "VPN", "Proxy", "Tor", "Datacenter", "Satellite")):
            flags_text = r_flags
            break

    risk_tags = ("Mobile", "Mobile/CGNAT", "VPN", "Proxy", "Tor", "Satellite", "Datacenter")
    if any(tag in flags_text for tag in risk_tags):
        accuracy_note = (
            f"Low local accuracy likely ({flags_text}) — traffic may exit via carrier NAT, VPN/proxy, or datacenter."
        )
    else:
        accuracy_note = (
            "IP geolocation estimates ISP/routing hub area, not exact GPS/street location."
        )

    region_val = (geo_info or {}).get("region") or primary.get("region") or "Unknown"
    country_val = (geo_info or {}).get("country") or primary.get("country") or "Unknown"
    postal_val = (geo_info or {}).get("postal") or primary.get("postal") or "Unknown"
    sources_used = ", ".join(r.get("source", "Unknown") for r in successful_results)

    output = [
        f"=== IP GEOLOCATION ({sources_used}) ===",
        f"IP Address   : {resolved_ip}",
        f"Reverse DNS  : {_get_reverse_dns(resolved_ip)}" if resolved_ip else "Reverse DNS  : Unknown",
        f"Exact City   : {exact_city}",
    ]
    if all_cities and len(all_cities) > 1:
        output.append(f"Provider Hits: {', '.join(all_cities)}")
    elif provider_city and provider_city.lower() not in exact_city.lower():
        output.append(f"ISP Hub City : {provider_city}")

    output.extend([
        f"Region       : {region_val}",
        f"Country      : {country_val}",
        f"Postal Code  : {postal_val}",
        f"Timezone     : {primary.get('timezone') or 'Unknown'}",
        f"ISP / Org    : {primary.get('org') or 'Unknown'}",
        f"ASN          : {primary.get('asn') or 'Unknown'}",
        f"Net Flags    : {flags_text}",
        f"Coordinates  : {lat}, {lon}",
    ])

    if geo_info and geo_info.get("display_name"):
        output.append(f"Map Locality : {geo_info['display_name']}")

    output.append(f"\n* Note: {accuracy_note}")

    if resolved_ip:
        output.extend(check_virustotal_ip(resolved_ip))

    return "\n".join(output), lat, lon


def analyze_phone(phone_str):
    """Parses phone number metadata (Country and Carrier)."""
    if not HAS_PHONENUMBERS:
        return "Phone lookup requires the 'phonenumbers' package.\nInstall with: pip install phonenumbers"

    try:
        parsed_num = phonenumbers.parse(phone_str.strip())
        if not phonenumbers.is_valid_number(parsed_num):
            return "Invalid phone number format. Please include international country code (e.g., +919876543210)."

        country_location = geocoder.description_for_number(parsed_num, "en")
        service_provider = carrier.name_for_number(parsed_num, "en")

        output = [
            "=== PHONE NUMBER ANALYSIS ===",
            f"Formatted Number : {phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}",
            f"Country / Region : {country_location or 'Unknown'}",
            f"Carrier / Provider: {service_provider or 'Unknown or Ported'}",
            "\n* Note: Live GPS location requires device-level permissions or carrier access.",
        ]
        return "\n".join(output)
    except Exception as e:
        return f"Phone Parsing Error: {e}\nMake sure to include country code (e.g., +91...)"


def analyze_email(email_str):
    """Validates email format and checks domain resolution."""
    email_str = email_str.strip()
    pattern = r"^[\w\.-]+@([\w\.-]+\.\w+)$"
    match = re.match(pattern, email_str)

    if not match:
        return "Invalid email address format."

    domain = match.group(1)
    output = [
        "=== EMAIL DOMAIN ANALYSIS ===",
        f"Email Address : {email_str}",
        f"Domain        : {domain}",
    ]

    try:
        socket.gethostbyname(domain)
        output.append("Domain Status : Active (Resolves to IP)")
    except socket.gaierror:
        output.append("Domain Status : Unreachable or invalid domain")

    output.append("\n* Note: Email addresses do not broadcast physical location data.")
    return "\n".join(output)


# -------------------------------------------------------------------
# GUI Implementation
# -------------------------------------------------------------------


class LocatorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Information & Geolocation Lookup")
        self.root.geometry("700x680")

        self.current_lat = None
        self.current_lon = None

        frame = ttk.Frame(root, padding="15")
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="Select Data Type:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.type_var = tk.StringVar(value="IP Address")
        type_dropdown = ttk.Combobox(
            frame,
            textvariable=self.type_var,
            state="readonly",
            values=["IP Address", "Phone Number", "Email Address"],
        )
        type_dropdown.grid(row=0, column=1, columnspan=2, sticky=tk.EW, pady=5)

        ttk.Label(frame, text="Enter Value:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.entry_val = ttk.Entry(frame, width=40)
        self.entry_val.grid(row=1, column=1, columnspan=2, sticky=tk.EW, pady=5)
        self.entry_val.bind("<Return>", lambda _e: self.perform_lookup())

        self.search_btn = ttk.Button(frame, text="Execute Lookup", command=self.perform_lookup)
        self.search_btn.grid(row=2, column=0, columnspan=2, pady=8, padx=(0, 4), sticky=tk.EW)

        self.my_loc_btn = ttk.Button(
            frame, text="📡 My Device Location", command=self.lookup_my_device_location
        )
        self.my_loc_btn.grid(row=2, column=2, pady=8, sticky=tk.EW)

        self.map_btn = ttk.Button(
            frame, text="📍 Open Location in Map", command=self.open_map_browser, state=tk.DISABLED
        )
        self.map_btn.grid(row=3, column=0, columnspan=2, pady=2, padx=(0, 4), sticky=tk.EW)

        self.copy_btn = ttk.Button(
            frame, text="📋 Copy Coords", command=self.copy_coordinates, state=tk.DISABLED
        )
        self.copy_btn.grid(row=3, column=2, pady=2, sticky=tk.EW)

        mm_status = "MaxMind: Ready" if (HAS_GEOIP2 and _find_maxmind_db()) else "MaxMind: DB not found (optional)"
        ttk.Label(frame, text=mm_status, foreground="gray").grid(
            row=4, column=0, columnspan=3, sticky=tk.W, pady=(4, 0)
        )

        ttk.Label(frame, text="Results:").grid(row=5, column=0, sticky=tk.W, pady=(10, 5))
        self.result_text = tk.Text(frame, height=18, width=70, wrap=tk.WORD)
        self.result_text.grid(row=6, column=0, columnspan=3, sticky=tk.NSEW, pady=5)

        frame.columnconfigure(1, weight=1)
        frame.columnconfigure(2, weight=0)
        frame.rowconfigure(6, weight=1)

    def perform_lookup(self):
        val = self.entry_val.get().strip()
        category = self.type_var.get()

        self.current_lat = None
        self.current_lon = None
        self.map_btn.config(state=tk.DISABLED)
        self.copy_btn.config(state=tk.DISABLED)
        self.search_btn.config(state=tk.DISABLED)
        self.my_loc_btn.config(state=tk.DISABLED)

        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, "Processing query...\n")

        threading.Thread(target=self._run_lookup_worker, args=(category, val), daemon=True).start()

    def _run_lookup_worker(self, category, val):
        lat = lon = None
        if category == "IP Address":
            result, lat, lon = analyze_ip(val)
        elif category == "Phone Number":
            result = (
                "Please enter a phone number including country code (e.g., +919876543210)."
                if not val
                else analyze_phone(val)
            )
        elif category == "Email Address":
            result = "Please enter an email address." if not val else analyze_email(val)
        else:
            result = "Unknown category selected."

        self.root.after(0, self._render_result, result, lat, lon)

    def lookup_my_device_location(self):
        self.current_lat = None
        self.current_lon = None
        self.map_btn.config(state=tk.DISABLED)
        self.copy_btn.config(state=tk.DISABLED)
        self.search_btn.config(state=tk.DISABLED)
        self.my_loc_btn.config(state=tk.DISABLED)

        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, "Requesting Windows device location...\n")

        def worker():
            try:
                lat, lon, acc = _fetch_windows_device_location()
                geo = reverse_geocode_coords(lat, lon)
                city_str = (geo or {}).get("city") or "Unknown"
                if geo and geo.get("suburb"):
                    city_str = f"{city_str} ({geo['suburb']})"

                lines = [
                    "=== MY DEVICE LOCATION (WINDOWS) ===",
                    f"Exact City  : {city_str}",
                    f"Region      : {(geo or {}).get('region') or 'Unknown'}",
                    f"Country     : {(geo or {}).get('country') or 'Unknown'}",
                    f"Postal Code : {(geo or {}).get('postal') or 'Unknown'}",
                    f"Coordinates : {lat}, {lon}",
                    f"Accuracy (m): {acc}",
                ]
                if geo and geo.get("display_name"):
                    lines.append(f"Full Address: {geo['display_name']}")
                lines.append("\n* Note: Uses local device location services (Wi-Fi/GPS), not IP geolocation.")

                self.root.after(0, self._render_result, "\n".join(lines), lat, lon)
            except Exception as e:
                self.root.after(0, self._render_result, f"Device Location Error:\n{e}", None, None)

        threading.Thread(target=worker, daemon=True).start()

    def _render_result(self, result, lat, lon):
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, result)
        if lat is not None and lon is not None:
            self.current_lat = lat
            self.current_lon = lon
            self.map_btn.config(state=tk.NORMAL)
            self.copy_btn.config(state=tk.NORMAL)
        self.search_btn.config(state=tk.NORMAL)
        self.my_loc_btn.config(state=tk.NORMAL)

    def copy_coordinates(self):
        if self.current_lat is not None and self.current_lon is not None:
            coords = f"{self.current_lat}, {self.current_lon}"
            self.root.clipboard_clear()
            self.root.clipboard_append(coords)
            messagebox.showinfo("Copied", f"Coordinates copied: {coords}")
        else:
            messagebox.showwarning("Copy Error", "No valid coordinates to copy.")

    def open_map_browser(self):
        if self.current_lat is not None and self.current_lon is not None:
            map_url = (
                f"https://www.openstreetmap.org/?mlat={self.current_lat}&mlon={self.current_lon}"
                f"#map=12/{self.current_lat}/{self.current_lon}"
            )
            webbrowser.open(map_url)
        else:
            messagebox.showwarning("Map Error", "No valid geographic coordinates available for this lookup.")


if __name__ == "__main__":
    root = tk.Tk()
    app = LocatorApp(root)
    root.mainloop()