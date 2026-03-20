import requests
from config import ABUSEIPDB_KEY

BASE = "https://api.abuseipdb.com/api/v2"
HEADERS = {"Key": ABUSEIPDB_KEY, "Accept": "application/json"}

CATEGORY_MAP = {
    "3":  "Fraud Orders",
    "4":  "DDoS Attack",
    "5":  "FTP Brute-Force",
    "6":  "Ping of Death",
    "7":  "Phishing",
    "9":  "Open Proxy",
    "10": "Web Spam",
    "11": "Email Spam",
    "14": "Port Scan",
    "15": "Hacking",
    "18": "Brute-Force",
    "19": "Bad Web Bot",
    "20": "Exploited Host",
    "21": "Web App Attack",
    "22": "SSH Brute-Force",
    "23": "IoT Targeted",
}

def check_ip(ip):
    try:
        r = requests.get(
            f"{BASE}/check",
            headers=HEADERS,
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            timeout=10
        )
        if r.status_code != 200:
            return None
        data = r.json().get("data", {})
        reports = data.get("reports", [])
        categories = []
        for report in reports[:5]:
            for cat in report.get("categories", []):
                name = CATEGORY_MAP.get(str(cat), str(cat))
                if name not in categories:
                    categories.append(name)
        return {
            "source":           "AbuseIPDB",
            "type":             "ip",
            "ioc":              ip,
            "abuse_score":      data.get("abuseConfidenceScore", 0),
            "total_reports":    data.get("totalReports", 0),
            "country":          data.get("countryCode", "Unknown"),
            "isp":              data.get("isp", "Unknown"),
            "domain":           data.get("domain", "Unknown"),
            "is_tor":           data.get("isTor", False),
            "last_reported":    data.get("lastReportedAt", "Never"),
            "attack_types":     categories[:5],
        }
    except Exception as e:
        return {"source": "AbuseIPDB", "error": str(e)}
