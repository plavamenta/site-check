# SiteCheck

[![SiteCheck CI](https://github.com/plavamenta/site-check/actions/workflows/ci.yml/badge.svg)](https://github.com/plavamenta/site-check/actions/workflows/ci.yml)

SiteCheck brings domain intelligence, infrastructure discovery, reputation data and server-side and client-side security observations together in one dashboard. **React + Vite** frontend, **Python + FastAPI** backend.

![SiteCheck: entering a domain, running checks and reading the findings](docs/images/demo.gif)

| Investigation Summary: findings with risk and fix | Domain Intelligence |
| --- | --- |
| ![Investigation Summary](docs/images/summary.png) | ![Domain Intelligence](docs/images/domain-intelligence.png) |
| **Infrastructure Discovery** | **Network Intelligence** |
| ![Infrastructure Discovery](docs/images/infrastructure-discovery.png) | ![Network Intelligence](docs/images/network-intelligence.png) |
| **Reputation** | **Server-Side Analysis** |
| ![Reputation](docs/images/reputation.png) | ![Server-Side Analysis](docs/images/server-side.png) |
| **Client-Side Analysis** | **Script Threat Hunting** |
| ![Client-Side Analysis](docs/images/client-side.png) | ![Script Threat Hunting](docs/images/threat-hunting.png) |
| **Report Builder** | **Sample report** |
| ![Report Builder](docs/images/report-builder.png) | ![Sample report](docs/images/sample-report.png) |

Screenshots marked **DEMO DATA** show invented results for `example.com`, produced with stand-in providers. They say nothing about that domain.

The **sample report** (`/sample`, linked from the home page) shows recorded data and works with the frontend alone: no backend and no API keys.

## What it does

| Module | Main observations |
| --- | --- |
| **Domain Intelligence** | Registration, TLS certificates, Certificate Transparency, DNS records and history, DNSSEC and mail records |
| **Infrastructure Discovery** | Subdomains, DNS verification, wildcard and dangling CNAME checks, reverse IP, cloud storage references |
| **Network Intelligence** | IP, hosting, privacy indicators, BGP prefix and ASN, infrastructure mapping |
| **Reputation** | VirusTotal, AbuseIPDB, URLhaus, urlscan.io, ThreatFox |
| **Server-Side Analysis** | Security headers, cookies, CSP, redirects, CORS, TLS capabilities |
| **Client-Side Analysis** | Scripts and SRI, third-party dependencies, forms, iframes, trackers |
| **Script Threat Hunting** | Static script inventory, AST and obfuscation features, YARA rules, IOC extraction |

Findings are observations to review, not proof that a site is safe or compromised. [Full feature description](docs/features.md).

## How it works

```mermaid
flowchart LR
    UI["React dashboard"] -->|"/api"| API["FastAPI backend"]
    API --> P["External intelligence providers"]
    API -->|"validated public IPs"| T["Analyzed website"]
    API --> W["Analysis workers<br/>(restricted environment)"]
    W -->|"validated public IPs"| T
```

The browser never talks to providers or to the analyzed site, and API keys stay in the backend. [Detailed architecture](docs/architecture.md).

## Quick start

Linux, Python 3.14, Node.js 22.12 or later.

```bash
git clone https://github.com/plavamenta/site-check.git
cd site-check

# Backend (terminal 1)
cd backend
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp -n .env.example .env      # API keys are optional
python -m uvicorn main:app --reload

# Frontend (terminal 2, from the repository root)
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173/. API keys, Subfinder and checks are described in [Setup and development](docs/setup.md).

## Documentation

- [Features in detail](docs/features.md)
- [Setup and development](docs/setup.md)
- [Architecture and API](docs/architecture.md)
- [Scope, limitations and roadmap](docs/limitations.md)
- [Frontend](frontend/README.md)
- [Security policy](SECURITY.md)

## Responsible use

Analyze only domains you own or are authorized to investigate. Some checks contact the target directly, and lookups may send it to external providers. The app has no rate limiting yet and is not meant for public deployment with a live backend.

## License

[MIT](LICENSE). Third-party YARA rules keep their own terms, listed in the [rule catalog](backend/services/threat_hunting/yara_rules/README.md).
