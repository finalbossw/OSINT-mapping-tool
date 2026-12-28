from concurrent.futures import ThreadPoolExecutor
import dns.exception
import dns.resolver
import requests
SHARED_PROVIDERS = ("cloudflare", "akamai", "fastly", "amazon", "aws", "google", "microsoft", "github")
def lookup(name, kind):
    try:
        return sorted(str(a).rstrip(".").lower() for a in dns.resolver.resolve(name, kind, lifetime=4))
    except dns.exception.DNSException:
        return []
def network_owner(address):
    try:
        response = requests.get(f"https://rdap.org/ip/{address}", timeout=15)
        response.raise_for_status()
        data = response.json()
    except (requests.RequestException, ValueError):
        return "unknown"
    for entity in data.get("entities", []):
        if "registrant" in entity.get("roles", []):
            for field in entity.get("vcardArray", [None, []])[1]:
                if field[0] == "fn":
                    return field[3]
    return data.get("name", "unknown")
def collect(domain, records):
    with ThreadPoolExecutor(max_workers=10) as pool:
        cnames = dict(zip(records, pool.map(lambda n: lookup(n, "CNAME"), records)))
        servers = dict(zip(records, pool.map(lambda n: lookup(n, "NS"), records)))
    firsts = sorted({addresses[0] for addresses in records.values() if addresses})
    with ThreadPoolExecutor(max_workers=3) as pool:
        owners = dict(zip(firsts, pool.map(network_owner, firsts)))
    return {
        name: {
            "ips": addresses,
            "cname": cnames[name][0] if cnames[name] else "",
            "ns": servers[name],
            "owner": owners[addresses[0]] if addresses else "unknown",
        }
        for name, addresses in records.items()
    }
def classify(domain, name, clues):
    main = clues[domain]
    item = clues[name]
    status = "Live" if item["ips"] else "No IPv4 found"
    alias = item["cname"]
    shared = any(word in item["owner"].lower() for word in SHARED_PROVIDERS)
    if name == domain:
        return status, "Main domain", "this is the domain you entered"
    if alias and alias != domain and not alias.endswith("." + domain):
        return status, "Third-party platform", f"alias points to {alias}"
    if not item["ips"]:
        return status, "Unclear", "no address to check"
    if shared:
        return status, "Shared provider", f"address belongs to {item['owner']}"
    if set(item["ips"]) & set(main["ips"]):
        return status, "Same as main domain", "shares an IP with the main domain"
    if item["owner"] != "unknown" and item["owner"] == main["owner"]:
        return status, "Same network as main", "same network owner as the main domain"
    return status, "Unclear", "not enough evidence"
