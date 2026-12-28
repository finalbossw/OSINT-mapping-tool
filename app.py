import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
import dns.exception
import dns.resolver
import networkx as nx
import requests
import streamlit as st
from pyvis.network import Network
import scoring
DOMAIN_PATTERN = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
def clean_names(names, domain):
    found = set()
    for name in names:
        name = name.strip().lower().removeprefix("*.").rstrip(".")
        if DOMAIN_PATTERN.fullmatch(name) and (name == domain or name.endswith("." + domain)):
            found.add(name)
    return found
def from_crtsh(domain):
    response = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=40)
    response.raise_for_status()
    return [name for row in response.json() for name in row["name_value"].splitlines()]
def from_certspotter(domain):
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    response = requests.get("https://api.certspotter.com/v1/issuances", params=params, timeout=30)
    response.raise_for_status()
    return [name for row in response.json() for name in row["dns_names"]]
@st.cache_data(ttl=3600, show_spinner=False)
def find_subdomains(domain):
    errors = []
    for label, source in (("crt.sh", from_crtsh), ("Cert Spotter", from_certspotter)):
        try:
            return sorted(clean_names(source(domain), domain)), label
        except (requests.RequestException, ValueError, KeyError) as error:
            errors.append(f"{label}: {error}")
    raise RuntimeError("; ".join(errors))
def resolve(name):
    try:
        answers = dns.resolver.resolve(name, "A", lifetime=4)
        return name, sorted(a.address for a in answers if ipaddress.ip_address(a.address).is_global)
    except dns.exception.DNSException:
        return name, []
def build_graph(domain, records):
    graph = nx.Graph()
    graph.add_node(domain, color="#e4572e", size=30)
    for name, addresses in records.items():
        if name != domain:
            graph.add_node(name, color="#17bebb" if addresses else "#999999", size=15)
            graph.add_edge(domain, name)
        for address in addresses:
            graph.add_node(address, color="#ffc914", size=18, shape="square")
            graph.add_edge(name, address)
    return graph
def render(graph):
    network = Network(height="600px", width="100%", cdn_resources="in_line")
    network.from_nx(graph)
    return network.generate_html()
def main():
    st.set_page_config(page_title="Domain Map", layout="wide")
    st.title("Domain Map")
    st.caption("Passive certificate records plus DNS lookups. Check only domains you own or may assess.")
    domain = st.text_input("Domain", placeholder="example.com").strip().lower()
    limit = st.slider("Maximum names to look up", 10, 300, 100)
    if st.button("Map it"):
        if not DOMAIN_PATTERN.fullmatch(domain):
            st.error("Enter a plain domain such as example.com")
            return
        try:
            with st.spinner("Searching certificate records"):
                names, source = find_subdomains(domain)
        except RuntimeError as error:
            st.error(f"Both sources failed. Try again in a few minutes. {error}")
            return
        targets = sorted(set(names) | {domain}, key=lambda n: (n != domain, n))[:limit]
        with st.spinner("Resolving names"):
            with ThreadPoolExecutor(max_workers=20) as pool:
                records = dict(pool.map(resolve, targets))
        graph = build_graph(domain, records)
        st.success(f"{len(names)} names found via {source}, {len(targets)} looked up")
        st.iframe(render(graph), height=620)
        with st.spinner("Collecting ownership clues"):
            clues = scoring.collect(domain, records)
        rows = []
        for name, item in clues.items():
            status, hosting, reason = scoring.classify(domain, name, clues)
            rows.append({"name": name, "status": status, "hosting": hosting, "why": reason, "owner": item["owner"], "alias": item["cname"], "ips": ", ".join(item["ips"])})
        rows.sort(key=lambda row: (row["hosting"], row["name"]))
        st.subheader("Where is each name hosted?")
        st.caption("Rule-based estimate. It is not permission to test anything.")
        st.dataframe(rows, width="stretch")
if __name__ == "__main__":
    main()
