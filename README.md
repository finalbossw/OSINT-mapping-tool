# Domain Map

**See what a domain exposes publicly, and where each part is hosted.**

Domain Map is a passive reconnaissance tool. Enter a domain and it finds subdomains from public certificate records, resolves them, draws the connections and explains where each name appears to be hosted.

![Domain Map showing owasp.org](docs/screenshot.png)

## Features

- **Subdomain discovery** from certificate transparency records (crt.sh, with Cert Spotter as backup)
- **Interactive network map** of domains, subdomains and IPv4 addresses
- **Hosting labels** with a plain-English reason for each
- **Ownership clues:** DNS aliases (CNAME) and IP network owner (RDAP)

## How it works

    Domain -> Certificate records -> DNS lookups -> Network owner lookup -> Map and table

## Quick start

Requires Python 3.9 or newer. GitHub Codespaces works if you do not want to install anything.

    pip install -r requirements.txt
    python -m streamlit run app.py

## Reading the results

**Map**

| Marker | Meaning |
|---|---|
| Red circle | The domain you entered |
| Teal circle | Subdomain with a public IPv4 address |
| Grey circle | No public IPv4 address found |
| Yellow square | IPv4 address |

**Hosting labels**

| Label | Meaning |
|---|---|
| Main domain | The domain you entered |
| Third-party platform | Alias points outside the domain |
| Shared provider | Address belongs to a large cloud or CDN provider |
| Same as main domain | Shares an IP with the main domain |
| Same network as main | Same network owner as the main domain |
| Unclear | Not enough evidence |

## Tech stack

Python, Streamlit, NetworkX, PyVis, dnspython, Requests

## Limitations

- Results depend on free public services, which can be slow or unavailable.
- Only names that appear in the certificate records returned are found.
- IPv6 addresses are not checked.
- Labels are rule-based estimates and their accuracy has not been measured yet.
- A network owner of "unknown" means the lookup returned no answer.

## Roadmap

- [ ] Flag aliases whose target no longer exists
- [ ] Save scans and show changes over time
- [ ] Measure label accuracy on a hand-labelled dataset
- [ ] CSV export and saved demo scans

## Responsible use

This tool reads public records and performs DNS lookups. A result is **not** permission to test anything. Only run security tests on systems you own or are authorised to assess.
