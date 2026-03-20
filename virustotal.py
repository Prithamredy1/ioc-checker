import requests
from config import VIRUSTOTAL_KEY

BASE = "https://www.virustotal.com/api/v3"
HEADERS = {"x-apikey": VIRUSTOTAL_KEY}

def check_ip(ip):
    try:
        r = requests.get(f"{BASE}/ip_addresses/{ip}", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {
            "source":     "VirusTotal",
            "type":       "ip",
            "ioc":        ip,
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless":   stats.get("harmless", 0),
            "country":    data.get("country", "Unknown"),
            "owner":      data.get("as_owner", "Unknown"),
            "reputation": data.get("reputation", 0),
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}

def check_domain(domain):
    try:
        r = requests.get(f"{BASE}/domains/{domain}", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {
            "source":     "VirusTotal",
            "type":       "domain",
            "ioc":        domain,
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless":   stats.get("harmless", 0),
            "reputation": data.get("reputation", 0),
            "categories": list(data.get("categories", {}).values())[:3],
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}

def check_hash(filehash):
    try:
        r = requests.get(f"{BASE}/files/{filehash}", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data = r.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return {
            "source":      "VirusTotal",
            "type":        "hash",
            "ioc":         filehash,
            "malicious":   stats.get("malicious", 0),
            "suspicious":  stats.get("suspicious", 0),
            "harmless":    stats.get("harmless", 0),
            "name":        data.get("meaningful_name", "Unknown"),
            "type_tag":    data.get("type_tag", "Unknown"),
            "size":        data.get("size", 0),
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}
