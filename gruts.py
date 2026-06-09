"""
gruts.py — DFIR enrichment module for IPs and domains.
Integrations: VirusTotal, Shodan.

Config priority (highest → lowest):
  1. Env var:       GRUTS_VIRUSTOTAL=0/1, GRUTS_SHODAN=0/1
  2. In-script:     CONFIG dict below

API keys (env vars only, never hardcode):
  VT_API_KEY, SHODAN_API_KEY
"""

import os
import sys
import warnings

# ── In-script defaults (override via env vars) ────────────────────────────────
CONFIG = {
    "VIRUSTOTAL": True,
    "SHODAN":     True,
}

# ── Helpers ───────────────────────────────────────────────────────────────────

def _is_enabled(name: str) -> bool:
    """Check env var GRUTS_<NAME> first, fall back to CONFIG default."""
    env_val = os.environ.get(f"GRUTS_{name.upper()}")
    if env_val is not None:
        return env_val.strip().lower() not in ("0", "false", "no", "off")
    return CONFIG.get(name.upper(), False)


def _get_api_key(env_var: str, service_name: str) -> "str | None":
    """Return API key from env, or warn and return None if missing."""
    key = os.environ.get(env_var, "").strip()
    if not key:
        warnings.warn(
            f"[gruts] {service_name} enrichment skipped: "
            f"{env_var} env var not set.",
            stacklevel=2,
        )
        return None
    return key


def _info(msg: str, quiet: bool) -> None:
    """Print an informational message to stderr, unless quiet mode is on."""
    if not quiet:
        print(msg, file=sys.stderr, flush=True)


# ── VirusTotal Enricher ───────────────────────────────────────────────────────

class VirusTotalEnricher:
    """
    Uses the official vt-py SDK (pip install vt-py).
    API key: VT_API_KEY (mandatory — no unauthenticated endpoint exists).
    Free tier: 4 req/min, 500 req/day.
    """

    SERVICE = "VirusTotal"

    def __init__(self, api_key: str):
        import vt  # lazy import — clear error if vt-py not installed
        self._client = vt.Client(api_key)

    def close(self):
        self._client.close()

    def _score(self, stats: dict) -> str:
        """Format last_analysis_stats as 'malicious/total'."""
        malicious = stats.get("malicious", 0)
        total = sum(stats.values())
        return f"{malicious}/{total}"

    def enrich_ip(self, ip: str) -> dict:
        try:
            obj = self._client.get_object(f"/ip_addresses/{ip}")
            stats = obj.last_analysis_stats
            return {
                "vt_score":   self._score(stats),
                "vt_country": getattr(obj, "country", ""),
                "vt_asn":     getattr(obj, "asn", ""),
            }
        except Exception as e:
            return {"vt_error": str(e)}

    def enrich_domain(self, domain: str) -> dict:
        try:
            obj = self._client.get_object(f"/domains/{domain}")
            stats = obj.last_analysis_stats
            return {
                "vt_score":     self._score(stats),
                "vt_registrar": getattr(obj, "registrar", ""),
                "vt_created":   getattr(obj, "creation_date", ""),
            }
        except Exception as e:
            return {"vt_error": str(e)}


# ── Shodan Enricher ───────────────────────────────────────────────────────────

class ShodanEnricher:
    """
    Uses the official shodan SDK (pip install shodan).
    API key: SHODAN_API_KEY (mandatory for host lookups).
    Free tier: host lookups available, no search credits needed.
    """

    SERVICE = "Shodan"

    def __init__(self, api_key: str):
        import shodan  # lazy import
        self._api = shodan.Shodan(api_key)

    def enrich_ip(self, ip: str) -> dict:
        try:
            host = self._api.host(ip)
            vulns = list(host.get("vulns", {}).keys())
            return {
                "shodan_ports":     host.get("ports", []),
                "shodan_org":       host.get("org", ""),
                "shodan_country":   host.get("country_name", ""),
                "shodan_vulns":     vulns,
                "shodan_hostnames": host.get("hostnames", []),
            }
        except Exception as e:
            return {"shodan_error": str(e)}

    def enrich_domain(self, domain: str) -> dict:
        """Shodan is IP-focused; no domain enrichment endpoint."""
        return {}


# ── Orchestrator ──────────────────────────────────────────────────────────────

def enrich_all(ips: list, domains: list, quiet: bool = False) -> dict:
    """
    Run all enabled enrichers against the provided IPs and domains.

    Args:
      ips:     list of IPv4 address strings
      domains: list of domain name strings
      quiet:   if True, suppress all stderr progress messages (use for JSON output)

    Returns:
      {
        "ips":     { "1.2.3.4": {"vt_score": "0/72", "shodan_ports": [...], ...} },
        "domains": { "example.com": {"vt_score": "0/72", ...} },
      }
    """
    results = {
        "ips":     {ip: {} for ip in ips},
        "domains": {d:  {} for d  in domains},
    }

    # ── Build active enrichers ────────────────────────────────────────────────
    enrichers = []

    if _is_enabled("VIRUSTOTAL"):
        key = _get_api_key("VT_API_KEY", "VirusTotal")
        if key:
            enrichers.append(VirusTotalEnricher(key))

    if _is_enabled("SHODAN"):
        key = _get_api_key("SHODAN_API_KEY", "Shodan")
        if key:
            enrichers.append(ShodanEnricher(key))

    if not enrichers:
        warnings.warn("[gruts] No enrichers active. Check API keys and config.")
        return results

    # ── Announce what is about to happen (one line per service) ───────────────
    for enricher in enrichers:
        parts = []
        if ips:
            parts.append(f"{len(ips)} IP(s)")
        if domains:
            parts.append(f"{len(domains)} domain(s)")
        if parts:
            _info(f"[{enricher.SERVICE}] Enriching {' and '.join(parts)}...", quiet)

    # ── Enrich IPs ────────────────────────────────────────────────────────────
    for enricher in enrichers:
        for ip in ips:
            results["ips"][ip].update(enricher.enrich_ip(ip))

    # ── Enrich Domains ────────────────────────────────────────────────────────
    for enricher in enrichers:
        for domain in domains:
            results["domains"][domain].update(enricher.enrich_domain(domain))

    # ── Cleanup ───────────────────────────────────────────────────────────────
    for enricher in enrichers:
        if hasattr(enricher, "close"):
            enricher.close()

    return results
#