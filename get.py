"""
get.py — DFIR URL analyzer.
Usage:  python get.py <URL> [--no-enrich] [--json]

Extracts IPs, domains, and URLs from a webpage.
Optionally enriches results via gruts.py (VirusTotal, Shodan).
"""

import sys

# ── Python version guard ───────────────────────────────────────────────────────
if sys.version_info < (3, 10):
    print(
        f"[ERROR] Python 3.10+ is required. "
        f"You are running Python {sys.version_info.major}.{sys.version_info.minor}.\n"
        f"Upgrade: https://www.python.org/downloads/",
        file=sys.stderr,
    )
    sys.exit(1)

import re
import json
import argparse
import warnings
from urllib.parse import urljoin

import requests
import tldextract
from bs4 import BeautifulSoup

# ── CLI ───────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="DFIR URL analyzer with optional enrichment."
    )
    parser.add_argument("url", help="Target URL to analyze")
    parser.add_argument(
        "--no-enrich",
        action="store_true",
        default=False,
        help="Disable enrichment via gruts.py (enrichment is ON by default)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output results as JSON (disables all status messages to stdout)",
    )
    return parser.parse_args()


# ── Fetch ─────────────────────────────────────────────────────────────────────

def fetch_page(url: str, timeout: int = 10) -> tuple[str, str]:
    """Fetch URL, return (final_url, html_text). Raises on failure."""
    headers = {"User-Agent": "Mozilla/5.0 (DFIR-Analyzer/1.0)"}
    resp = requests.get(url, headers=headers, timeout=timeout)
    resp.raise_for_status()
    return resp.url, resp.text


# ── Extraction ────────────────────────────────────────────────────────────────

_URL_ATTRS = ("href", "src", "action", "data-src", "data-href")
_IPV4_RE   = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def extract_urls(base_url: str, html: str) -> set[str]:
    """Return all absolute URLs found in HTML tag attributes."""
    soup = BeautifulSoup(html, "html.parser")
    found = set()
    for tag in soup.find_all(True):
        for attr in _URL_ATTRS:
            val = tag.get(attr, "")
            if val and val.startswith(("http", "/", "./")):
                found.add(urljoin(base_url, val))
    return found


def extract_ips(text: str) -> set[str]:
    """Extract valid IPv4 addresses from raw text (validates each octet 0-255)."""
    found = set()
    for match in _IPV4_RE.finditer(text):
        octets = [int(match.group(i)) for i in range(1, 5)]
        if all(0 <= o <= 255 for o in octets):
            found.add(match.group(0))
    return found


def extract_domains(urls: set[str]) -> set[str]:
    """Extract unique registered domains from a set of URLs."""
    found = set()
    for url in urls:
        ext = tldextract.extract(url)
        if ext.domain and ext.suffix:
            found.add(f"{ext.domain}.{ext.suffix}")
    return found


# ── Formatting helpers ────────────────────────────────────────────────────────

def _fmt_ip(ip: str, enrichment: dict) -> str:
    data = enrichment.get("ips", {}).get(ip, {})
    parts = [ip]
    if "vt_score"     in data: parts.append(f"VT: {data['vt_score']}")
    if "vt_error"     in data: parts.append(f"VT: error({data['vt_error']})")
    if "shodan_ports" in data: parts.append(f"Ports: {data['shodan_ports']}")
    if "shodan_org"   in data and data["shodan_org"]:
        parts.append(f"Org: {data['shodan_org']}")
    if "shodan_vulns" in data and data["shodan_vulns"]:
        parts.append(f"CVEs: {', '.join(data['shodan_vulns'])}")
    if "shodan_error" in data: parts.append(f"Shodan: error({data['shodan_error']})")
    return "  " + "  |  ".join(parts)


def _fmt_domain(domain: str, enrichment: dict) -> str:
    data = enrichment.get("domains", {}).get(domain, {})
    parts = [domain]
    if "vt_score"     in data: parts.append(f"VT: {data['vt_score']}")
    if "vt_created"   in data and data["vt_created"]:
        parts.append(f"Created: {data['vt_created']}")
    if "vt_registrar" in data and data["vt_registrar"]:
        parts.append(f"Registrar: {data['vt_registrar']}")
    if "vt_error"     in data: parts.append(f"VT: error({data['vt_error']})")
    return "  " + "  |  ".join(parts)


# ── Output ────────────────────────────────────────────────────────────────────

def print_text(
    page_url: str,
    ips: set[str],
    domains: set[str],
    urls: set[str],
    enrichment: dict,
) -> None:
    print(f"\nLapa: {page_url}\n")

    print("[IP]:")
    if ips:
        for ip in sorted(ips):
            print(_fmt_ip(ip, enrichment))
    else:
        print("  (none found)")

    print("\n[Domain]:")
    if domains:
        for d in sorted(domains):
            print(_fmt_domain(d, enrichment))
    else:
        print("  (none found)")

    print("\n[URL]:")
    if urls:
        for u in sorted(urls):
            print(f"  {u}")
    else:
        print("  (none found)")


def print_json(
    page_url: str,
    ips: set[str],
    domains: set[str],
    urls: set[str],
    enrichment: dict,
) -> None:
    """Serialize all results to a single JSON object on stdout."""
    output = {
        "page": page_url,
        "ips": {
            ip: enrichment.get("ips", {}).get(ip, {})
            for ip in sorted(ips)
        },
        "domains": {
            d: enrichment.get("domains", {}).get(d, {})
            for d in sorted(domains)
        },
        "urls": sorted(urls),
    }
    print(json.dumps(output, indent=2, default=str))


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    # json mode = quiet: all user messages go to stderr so stdout stays clean
    def info(msg: str) -> None:
        if not args.json:
            print(msg)

    # Fetch
    try:
        final_url, html = fetch_page(args.url)
    except Exception as e:
        print(f"[ERROR] Could not fetch {args.url}: {e}", file=sys.stderr)
        sys.exit(1)

    # Extract
    urls    = extract_urls(final_url, html)
    ips     = extract_ips(html)
    domains = extract_domains(urls)

    info(f"Extracted: {len(ips)} IP(s), {len(domains)} domain(s), {len(urls)} URL(s)")

    # Enrich (unless --no-enrich)
    enrichment = {}
    if not args.no_enrich:
        try:
            import gruts
            # quiet=True suppresses gruts stderr messages when --json is active
            enrichment = gruts.enrich_all(
                list(ips),
                list(domains),
                quiet=args.json,
            )
        except ImportError:
            warnings.warn("[get.py] gruts.py not found — skipping enrichment.")
        except Exception as e:
            warnings.warn(f"[get.py] Enrichment failed: {e}")

    # Output
    if args.json:
        print_json(final_url, ips, domains, urls, enrichment)
    else:
        print_text(final_url, ips, domains, urls, enrichment)


if __name__ == "__main__":
    main()
