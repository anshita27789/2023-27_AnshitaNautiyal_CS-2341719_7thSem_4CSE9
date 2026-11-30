#!/usr/bin/env python3
"""Basic public domain/IP footprint lookup. No scanning or exploitation."""
import argparse
import ipaddress
import json
import socket
import sys
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError

def dns_records(domain):
    result = {"A": [], "AAAA": [], "MX": [], "NS": []}
    try:
        import dns.resolver
        for kind in result:
            try:
                answers = dns.resolver.resolve(domain, kind, lifetime=4)
                result[kind] = [str(answer) for answer in answers]
            except Exception as exc:
                result[kind] = [f"Unavailable: {type(exc).__name__}"]
    except ImportError:
        try:
            result["A"] = sorted({item[4][0] for item in socket.getaddrinfo(domain, None, socket.AF_INET)})
        except OSError as exc:
            result["A"] = [f"Unavailable: {exc}"]
        result["AAAA"] = []
        result["MX"] = ["Install dnspython for MX lookup"]
        result["NS"] = ["Install dnspython for NS lookup"]
    return result

def rdap_summary(domain):
    url = "https://rdap.org/domain/" + domain
    request = Request(url, headers={"User-Agent": "Anshita-OSINT-Toolkit/1.0"})
    try:
        with urlopen(request, timeout=8) as response:
            data = json.loads(response.read(1_000_000).decode("utf-8", errors="replace"))
        events = data.get("events", [])
        return {
            "handle": data.get("handle"),
            "ldhName": data.get("ldhName"),
            "status": data.get("status", []),
            "events": [{"action": e.get("eventAction"), "date": e.get("eventDate")} for e in events[:8]],
            "nameservers": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
        }
    except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
        return {"note": f"RDAP lookup unavailable: {type(exc).__name__}"}

def lookup(target):
    try:
        address = ipaddress.ip_address(target)
        try:
            reverse = socket.gethostbyaddr(str(address))[0]
        except (socket.herror, socket.gaierror):
            reverse = None
        return {"target": str(address), "type": "ip", "is_global": address.is_global,
                "reverse_dns": reverse, "note": "No geolocation or ownership inference is performed."}
    except ValueError:
        domain = target.rstrip(".").lower()
        if not domain or len(domain) > 253 or any(not label or len(label) > 63 for label in domain.split(".")):
            raise ValueError("Provide a valid domain name or IP address.")
        return {"target": domain, "type": "domain", "dns": dns_records(domain), "rdap": rdap_summary(domain)}

def main():
    parser = argparse.ArgumentParser(description="Basic public DNS/RDAP footprint lookup")
    parser.add_argument("target", help="Domain name or IP address")
    parser.add_argument("--json", action="store_true", help="Print structured JSON")
    args = parser.parse_args()
    try:
        result = lookup(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"Target: {result['target']} ({result['type']})")
    if result["type"] == "ip":
        print(f"Globally routable: {result['is_global']}")
        print(f"Reverse DNS: {result['reverse_dns'] or 'Not available'}")
    else:
        for record, values in result["dns"].items():
            print(f"{record}: {', '.join(values) if values else 'No records returned'}")
        print("RDAP:")
        print(json.dumps(result["rdap"], indent=2))
if __name__ == "__main__":
    main()
