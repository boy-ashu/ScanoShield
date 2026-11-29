import json
import os
import re
import socket
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import urllib.error
import urllib.request
import webbrowser
import phonenumbers
from phonenumbers import carrier, geocoder

# -------------------------------------------------------------------
# Lookup Functions
# -------------------------------------------------------------------


def _get_vt_api_key():
    """Reads VirusTotal API key from environment variables or a local .env file."""
    for name in ("VIRUSTOTAL_API_KEY", "VT_API_KEY"):
        val = os.getenv(name, "").strip()
        if val:
            return val

    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.isfile(env_path):
        try:
            with open(env_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, val = line.split("=", 1)
                    if key.strip() in ("VIRUSTOTAL_API_KEY", "VT_API_KEY"):
                        return val.strip().strip('"').strip("'")
        except OSError:
            pass

    return ""


def _fetch_json(url, headers=None, timeout=8):
    req_headers = {"User-Agent": "Python-Locator-App/1.0", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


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
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})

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


def _query_ipapi_co(ip_str):
    url = f"https://ipapi.co/{ip_str}/json/" if ip_str else "https://ipapi.co/json/"
    data = _fetch_json(url, timeout=8)
    if "error" in data or data.get("reserved"):
        raise RuntimeError(data.get("reason") or "ipapi.co returned an error/reserved IP")
    return {
        "ip": data.get("ip") or ip_str,
        "city": data.get("city"),
        "region": data.get("region"),
        "country": data.get("country_name"),
        "postal": data.get("postal"),
        "org": data.get("org"),
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
    }


def _query_ipapi_is(ip_str):
    url = f"https://api.ipapi.is/?q={ip_str}" if ip_str else "https://api.ipapi.is/"
    data = _fetch_json(url, timeout=8)
    loc = data.get("location", {})
    company = data.get("company", {})
    asn = data.get("asn", {})
    return {
        "ip": data.get("ip") or ip_str,
        "city": loc.get("city"),
        "region": loc.get("state"),
        "country": loc.get("country"),
        "postal": loc.get("zip"),
        "org": company.get("name") or asn.get("org"),
        "lat": loc.get("latitude"),
        "lon": loc.get("longitude"),
    }


def analyze_ip(ip_str):
    """Queries IP geolocation with fallback and checks VirusTotal reputation."""
    ip_str = ip_str.strip()
    errors = []

    for provider_name, fn in (("ipapi.co", _query_ipapi_co), ("ipapi.is", _query_ipapi_is)):
        try:
            info = fn(ip_str)
            resolved_ip = info.get("ip")
            lat = info.get("lat")
            lon = info.get("lon")

            output = [
                f"=== IP GEOLOCATION ({provider_name}) ===",
                f"IP Address  : {resolved_ip}",
                f"City        : {info.get('city')}",
                f"Region      : {info.get('region')}",
                f"Country     : {info.get('country')}",
                f"Postal Code : {info.get('postal')}",
                f"ISP / Org   : {info.get('org')}",
                f"Coordinates : {lat}, {lon}",
                "\n* Note: IP locations represent internet routing points, not exact physical addresses.",
            ]

            if resolved_ip:
                output.extend(check_virustotal_ip(resolved_ip))

            return "\n".join(output), lat, lon
        except Exception as e:
            errors.append(f"{provider_name}: {e}")

    return "IP Lookup Failed across providers:\n- " + "\n- ".join(errors), None, None


def analyze_phone(phone_str):
    """Parses phone number metadata (Country and Carrier)."""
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
        self.root.geometry("620x620")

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
        type_dropdown.grid(row=0, column=1, sticky=tk.EW, pady=5)

        ttk.Label(frame, text="Enter Value:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.entry_val = ttk.Entry(frame, width=40)
        self.entry_val.grid(row=1, column=1, sticky=tk.EW, pady=5)
        self.entry_val.bind("<Return>", lambda _e: self.perform_lookup())

        self.search_btn = ttk.Button(frame, text="Execute Lookup", command=self.perform_lookup)
        self.search_btn.grid(row=2, column=0, columnspan=2, pady=8, sticky=tk.EW)

        self.map_btn = ttk.Button(
            frame, text="📍 Open Location in Map", command=self.open_map_browser, state=tk.DISABLED
        )
        self.map_btn.grid(row=3, column=0, columnspan=2, pady=2, sticky=tk.EW)

        ttk.Label(frame, text="Results:").grid(row=4, column=0, sticky=tk.W, pady=(10, 5))
        self.result_text = tk.Text(frame, height=18, width=70, wrap=tk.WORD)
        self.result_text.grid(row=5, column=0, columnspan=2, sticky=tk.NSEW, pady=5)

        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(5, weight=1)

    def perform_lookup(self):
        val = self.entry_val.get().strip()
        category = self.type_var.get()

        self.current_lat = None
        self.current_lon = None
        self.map_btn.config(state=tk.DISABLED)
        self.search_btn.config(state=tk.DISABLED)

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

    def _render_result(self, result, lat, lon):
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, result)
        if lat is not None and lon is not None:
            self.current_lat = lat
            self.current_lon = lon
            self.map_btn.config(state=tk.NORMAL)
        self.search_btn.config(state=tk.NORMAL)

    def open_map_browser(self):
        """Opens coordinates directly in default browser on OpenStreetMap."""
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