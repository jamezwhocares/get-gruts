# get.py + gruts.py — DFIR URL Analyzer

Fetches a webpage and extracts all **IPs**, **domains**, and **URLs** found in it.
Optionally enriches results with threat intelligence from **VirusTotal** and **Shodan**.
Built with ❤️ and a help of 🤖: use on your own risk.

---

# get.py + gruts.py — DFIR URL Analyzer

Fetches a webpage and extracts all **IPs**, **domains**, and **URLs** found in it.
Optionally enriches results with threat intelligence from **VirusTotal** and **Shodan**.

---

## Logic Flow

```mermaid
flowchart TD
    A([python get.py URL]) --> B[Parse CLI args\nurl / --no-enrich / --json]
    B --> C[fetch_page\nrequests.get]
    C --> D{HTTP OK?}
    D -- No --> E([Exit with error])
    D -- Yes --> F[extract_urls\nBeautifulSoup attrs]
    F --> G[extract_ips\nregex on raw HTML]
    G --> H[extract_domains\ntldextract on URLs]
    H --> I{--no-enrich?}

    I -- Yes --> OUT
    I -- No --> J[import gruts\nenrich_all]

    J --> K{VT enabled?\nVT_API_KEY set?}
    K -- No --> L[Skip VirusTotal\nwarn user]
    K -- Yes --> M[VirusTotalEnricher\nenrich IPs + domains]

    J --> N{Shodan enabled?\nSHODAN_API_KEY set?}
    N -- No --> O[Skip Shodan\nwarn user]
    N -- Yes --> P[ShodanEnricher\nenrich IPs only]

    M --> Q[Merge enrichment\nresults dict]
    L --> Q
    P --> Q
    O --> Q

    Q --> OUT{--json flag?}
    OUT -- Yes --> R[print_json\nto stdout]
    OUT -- No --> S[print_text\nto stdout]
```

---

## Requirements

- Python **3.10+**

---

## Installation

    # 1. Clone or copy files into a directory
    cd your-project-dir

    # 2. Create and activate a virtual environment
    python3 -m venv .venv && source .venv/bin/activate

    # 3. Install dependencies
    pip install requests beautifulsoup4 tldextract vt-py shodan

### API Keys (optional but recommended)

Enrichment is **on by default** but silently skipped if keys are missing.

    # Add to ~/.bashrc or ~/.zshrc for persistence
    export VT_API_KEY="your_virustotal_api_key"
    export SHODAN_API_KEY="your_shodan_api_key"

| Service     | Free tier                  | Get key                                      |
|-------------|----------------------------|----------------------------------------------|
| VirusTotal  | 4 req/min, 500 req/day     | https://www.virustotal.com/gui/join-us       |
| Shodan      | Host lookups included      | https://account.shodan.io                    |

---

## Usage

```bash
# Normal output
python get.py https://example.com

# JSON output (pipe-safe, no status messages on stdout)
python get.py https://example.com --json

# JSON output, save to file
python get.py https://example.com --json > results.json

# JSON, no enrichment
python get.py https://example.com --json --no-enrich
```

### Example output

    Lapa: https://example.com

    [IP]:
      93.184.216.34  |  VT: 0/87  |  Ports: [80, 443]  |  Org: Edgecast Inc.

    [Domain]:
      example.com  |  VT: 0/87  |  Created: 1995-08-14  |  Registrar: ICANN

    [URL]:
      https://example.com/about
      https://www.iana.org/domains/example

---

## Enrichment Control

Each integration can be toggled independently via environment variables.
`0 / false / no / off` disables; `1 / true / yes / on` enables.

| Env var            | Default | Controls                        |
|--------------------|---------|---------------------------------|
| `GRUTS_VIRUSTOTAL` | on      | VirusTotal IP + domain lookups  |
| `GRUTS_SHODAN`     | on      | Shodan IP lookups               |

    # Disable only Shodan
    GRUTS_SHODAN=0 python get.py https://example.com

    # Disable all enrichment via env (same effect as --no-enrich)
    GRUTS_VIRUSTOTAL=0 GRUTS_SHODAN=0 python get.py https://example.com

You can also edit the `CONFIG` dict at the top of `gruts.py` to change defaults permanently.

---

## File Structure

    project/
    ├── get.py       # Main script — fetch, extract, print
    ├── gruts.py     # Enrichment module — VirusTotal, Shodan
    └── README.md

---

## Troubleshooting

| Symptom                          | Fix                                                              |
|----------------------------------|------------------------------------------------------------------|
| `Python 3.10+ is required`       | Upgrade Python: https://www.python.org/downloads/               |
| `VT_API_KEY env var not set`     | Export the key or run with `--no-enrich`                        |
| `ModuleNotFoundError`            | Run `pip install requests beautifulsoup4 tldextract vt-py shodan`|
| Shodan returns no data for an IP | IP may not be indexed by Shodan — not an error                  |
| VirusTotal rate limit errors     | Free tier is 4 req/min; wait or upgrade your VT plan            |
