# Threat Intelligence IOC Checker

Automated IOC (Indicator of Compromise) triage tool that queries 3 real threat intelligence platforms simultaneously and produces a verdict for any IP, domain, or file hash.

## Features

| Feature | Detail |
|---|---|
| Multi-source intel | VirusTotal + AbuseIPDB + AlienVault OTX |
| IOC types | IP addresses, domains, file hashes (MD5/SHA1/SHA256) |
| Auto verdict | MALICIOUS / SUSPICIOUS / CLEAN with confidence score |
| Bulk mode | Check hundreds of IOCs from a file at once |
| JSON export | All results saved for further analysis |
| Color output | Red/Yellow/Green verdict display in terminal |

## Usage
```bash
# Check single IP
python3 ioc_checker.py -i 185.220.101.45

# Check domain
python3 ioc_checker.py -d malware.com

# Check file hash
python3 ioc_checker.py -H abc123def456...

# Bulk check from file
python3 ioc_checker.py --bulk ips.txt
```

## Sample Output
```
IOC:     185.220.101.45
Type:    IP
Verdict: MALICIOUS  (Score: 164)

[VirusTotal]
  Malicious:  17 engines
  Country:    DE
  Owner:      Stiftung Erneuerbare Freiheit

[AbuseIPDB]
  Abuse Score:   100%
  Total Reports: 101
  Is Tor:        True
  Attack Types:  Port Scan, Web App Attack, Brute-Force

[AlienVault OTX]
  Pulse Count:   50
  Threat Actors: ladarrellmiller, david3, dm_lacia
  Malware:       Bruteforce, SSH, Honeypot
```

## Setup
```bash
# Install dependencies
pip install requests --break-system-packages

# Add your API keys to config.py (free accounts)
# - VirusTotal: virustotal.com/gui/join-us
# - AbuseIPDB:  abuseipdb.com/register
# - OTX:        otx.alienvault.com
```

## Tech Stack

Python 3 | VirusTotal API | AbuseIPDB API | AlienVault OTX API

**Total cost: Rs.0**

## Legal

For authorized security research only. See DISCLAIMER.md.
