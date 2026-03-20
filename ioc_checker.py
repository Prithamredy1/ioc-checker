import argparse, json, re, sys
from datetime import datetime
import virustotal, abuseipdb, otx

BANNER = "IOC CHECKER v1.0 - VirusTotal + AbuseIPDB + AlienVault OTX"

SEVERITY_THRESHOLDS = {
    "MALICIOUS":  {"vt_malicious": 5,  "abuse_score": 80},
    "SUSPICIOUS": {"vt_malicious": 1,  "abuse_score": 30},
    "CLEAN":      {"vt_malicious": 0,  "abuse_score": 0},
}

def detect_ioc_type(ioc):
    ip_pattern   = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    hash_pattern = re.compile(r"^[a-fA-F0-9]{32,64}$")
    if ip_pattern.match(ioc):
        return "ip"
    elif hash_pattern.match(ioc):
        return "hash"
    else:
        return "domain"

def calculate_verdict(vt_result, abuse_result, otx_result):
    vt_mal    = vt_result.get("malicious", 0)      if vt_result    else 0
    vt_sus    = vt_result.get("suspicious", 0)     if vt_result    else 0
    abuse_sc  = abuse_result.get("abuse_score", 0) if abuse_result else 0
    otx_pulse = otx_result.get("pulse_count", 0)   if otx_result   else 0
    score = (vt_mal * 3) + (vt_sus * 1) + (abuse_sc // 10) + (otx_pulse * 2)
    if vt_mal >= 5 or abuse_sc >= 80 or otx_pulse >= 10:
        verdict = "MALICIOUS"
    elif vt_mal >= 1 or abuse_sc >= 30 or otx_pulse >= 3:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"
    return verdict, score

def print_result(ioc, ioc_type, vt, abuse, otx_r):
    verdict, score = calculate_verdict(vt, abuse, otx_r)
    colors = {"MALICIOUS": "\033[91m", "SUSPICIOUS": "\033[93m", "CLEAN": "\033[92m"}
    reset  = "\033[0m"
    color  = colors.get(verdict, "")
    print("\n" + "=" * 60)
    print(f"  IOC:     {ioc}")
    print(f"  Type:    {ioc_type.upper()}")
    print(f"  Verdict: {color}{verdict}{reset}  (Score: {score})")
    print("=" * 60)
    if vt:
        print(f"\n  [VirusTotal]")
        if "error" in vt:
            print(f"    Error: {vt['error']}")
        else:
            print(f"    Malicious:  {vt.get('malicious', 0)} engines")
            print(f"    Suspicious: {vt.get('suspicious', 0)} engines")
            print(f"    Harmless:   {vt.get('harmless', 0)} engines")
            if vt.get("country"):    print(f"    Country:    {vt['country']}")
            if vt.get("owner"):      print(f"    Owner:      {vt['owner']}")
            if vt.get("name"):       print(f"    File name:  {vt['name']}")
            if vt.get("categories"): print(f"    Categories: {', '.join(vt['categories'])}")
    if abuse:
        print(f"\n  [AbuseIPDB]")
        if "error" in abuse:
            print(f"    Error: {abuse['error']}")
        else:
            print(f"    Abuse Score:   {abuse.get('abuse_score', 0)}%")
            print(f"    Total Reports: {abuse.get('total_reports', 0)}")
            print(f"    Country:       {abuse.get('country', 'Unknown')}")
            print(f"    ISP:           {abuse.get('isp', 'Unknown')}")
            print(f"    Is Tor:        {abuse.get('is_tor', False)}")
            print(f"    Last Reported: {abuse.get('last_reported', 'Never')}")
            if abuse.get("attack_types"):
                print(f"    Attack Types:  {', '.join(abuse['attack_types'])}")
    if otx_r:
        print(f"\n  [AlienVault OTX]")
        if "error" in otx_r:
            print(f"    Error: {otx_r['error']}")
        else:
            print(f"    Pulse Count:      {otx_r.get('pulse_count', 0)}")
            if otx_r.get("threat_actors"):
                print(f"    Threat Actors:    {', '.join(otx_r['threat_actors'])}")
            if otx_r.get("malware_families"):
                print(f"    Malware Families: {', '.join(otx_r['malware_families'])}")
            if otx_r.get("country"):
                print(f"    Country:          {otx_r['country']}")
    print()
    return {"ioc": ioc, "type": ioc_type, "verdict": verdict, "score": score,
            "virustotal": vt, "abuseipdb": abuse, "otx": otx_r}

def check_ioc(ioc):
    ioc_type = detect_ioc_type(ioc)
    print(f"\n[*] Checking {ioc_type.upper()}: {ioc}")
    print(f"    Querying VirusTotal...")
    vt = (virustotal.check_ip(ioc)     if ioc_type == "ip"     else
          virustotal.check_domain(ioc) if ioc_type == "domain" else
          virustotal.check_hash(ioc))
    print(f"    Querying AbuseIPDB...")
    abuse = abuseipdb.check_ip(ioc) if ioc_type == "ip" else None
    print(f"    Querying AlienVault OTX...")
    otx_r = (otx.check_ip(ioc)     if ioc_type == "ip"     else
             otx.check_domain(ioc) if ioc_type == "domain" else
             otx.check_hash(ioc))
    return print_result(ioc, ioc_type, vt, abuse, otx_r)

def main():
    print(f"\n  {BANNER}\n")
    parser = argparse.ArgumentParser(description="Threat Intelligence IOC Checker")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-i", "--ip",     help="Check an IP address")
    group.add_argument("-d", "--domain", help="Check a domain")
    group.add_argument("-H", "--hash",   help="Check a file hash")
    group.add_argument("--bulk",         help="Check multiple IOCs from file")
    parser.add_argument("-o", "--output", help="Save results to JSON file")
    args = parser.parse_args()
    results   = []
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.bulk:
        try:
            with open(args.bulk) as f:
                iocs = [line.strip() for line in f if line.strip()]
            print(f"[*] Bulk mode: checking {len(iocs)} IOCs...")
            for ioc in iocs:
                results.append(check_ioc(ioc))
        except FileNotFoundError:
            print(f"[!] File not found: {args.bulk}")
            sys.exit(1)
    else:
        ioc = args.ip or args.domain or args.hash
        results.append(check_ioc(ioc))
    if len(results) > 1:
        print("\n" + "=" * 60)
        print("  BULK SCAN SUMMARY")
        print("=" * 60)
        for r in results:
            verdict = r.get("verdict", "UNKNOWN")
            colors  = {"MALICIOUS": "\033[91m", "SUSPICIOUS": "\033[93m", "CLEAN": "\033[92m"}
            color   = colors.get(verdict, "")
            reset   = "\033[0m"
            print(f"  {r['ioc']:<40} {color}{verdict}{reset}")
    out_file = args.output or f"ioc_results_{timestamp}.json"
    with open(out_file, "w") as f:
        json.dump({"timestamp": timestamp, "results": results}, f, indent=2)
    print(f"\n[+] Results saved -> {out_file}")

if __name__ == "__main__":
    main()
