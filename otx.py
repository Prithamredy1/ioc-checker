import requests
from config import OTX_KEY

BASE    = "https://otx.alienvault.com/api/v1"
HEADERS = {"X-OTX-API-KEY": OTX_KEY}

def check_ip(ip):
    try:
        r = requests.get(f"{BASE}/indicators/IPv4/{ip}/general", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data  = r.json()
        pulses = data.get("pulse_info", {}).get("pulses", [])
        threat_actors = list(set([
            p.get("author", {}).get("username", "")
            for p in pulses[:5] if p.get("author")
        ]))
        malware_families = []
        for p in pulses[:5]:
            for tag in p.get("tags", []):
                if tag not in malware_families:
                    malware_families.append(tag)
        return {
            "source":           "AlienVault OTX",
            "type":             "ip",
            "ioc":              ip,
            "pulse_count":      data.get("pulse_info", {}).get("count", 0),
            "threat_actors":    threat_actors[:3],
            "malware_families": malware_families[:5],
            "country":          data.get("country_name", "Unknown"),
            "asn":              data.get("asn", "Unknown"),
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "error": str(e)}

def check_domain(domain):
    try:
        r = requests.get(f"{BASE}/indicators/domain/{domain}/general", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data   = r.json()
        pulses = data.get("pulse_info", {}).get("pulses", [])
        return {
            "source":       "AlienVault OTX",
            "type":         "domain",
            "ioc":          domain,
            "pulse_count":  data.get("pulse_info", {}).get("count", 0),
            "whois":        data.get("whois", "Unknown")[:100],
            "alexa":        data.get("alexa", "Unknown"),
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "error": str(e)}

def check_hash(filehash):
    try:
        r = requests.get(f"{BASE}/indicators/file/{filehash}/general", headers=HEADERS, timeout=10)
        if r.status_code != 200:
            return None
        data = r.json()
        return {
            "source":           "AlienVault OTX",
            "type":             "hash",
            "ioc":              filehash,
            "pulse_count":      data.get("pulse_info", {}).get("count", 0),
            "malware_families": data.get("malware_families", [])[:5],
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "error": str(e)}
