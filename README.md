# SiteCheck

[![SiteCheck CI](https://github.com/plavamenta/site-check/actions/workflows/ci.yml/badge.svg)](https://github.com/plavamenta/site-check/actions/workflows/ci.yml)

SiteCheck is a web security and infrastructure analysis tool that brings domain intelligence, DNS information, infrastructure discovery, reputation data, and server-side security observations together in a single dashboard.

It is built with **React and Vite** on the frontend and **Python and FastAPI** on the backend. SiteCheck is designed for security research, troubleshooting, and learning about publicly visible web infrastructure.

## Features

| Module | What it provides |
| --- | --- |
| **Domain Intelligence** | Domain registration information, IP addresses, hosting and ASN information, TLS certificates, DNS records, resolver comparison, DNS security, and IP privacy indicators. |
| **Infrastructure Discovery** | Passive subdomain discovery with Subfinder, DNS verification of discovered hostnames, reverse IP lookup, and cloud storage reference discovery. |
| **Cloud Storage Discovery** | Amazon S3 and Google Cloud Storage references identified from DNS CNAME records or public HTML using Crawlee and BeautifulSoup. |
| **Reputation** | Existing reports from VirusTotal, AbuseIPDB, URLhaus, and urlscan.io, subject to provider availability and API quotas. |
| **Server-Side Analysis** | HTTP/HTTPS redirect analysis, security headers, cookie security, and response accessibility observations. |
| **Client-Side Analysis** | Work in progress. |

Cloud storage references are not proof that a bucket exists, belongs to the target, or permits public access. Content discovery inspects public HTML; it does not enumerate guessed buckets, list objects, or download discovered bucket contents.

## Architecture

The React dashboard communicates with the FastAPI backend through a JSON API. During local development, Vite proxies requests under `/api` to the backend.

```text
Browser
  |
  v
React + Vite (localhost:5173)
  |  /api
  v
FastAPI + Uvicorn (127.0.0.1:8000)
  |
  +-- Domain and DNS services
  +-- Infrastructure discovery (Subfinder, Crawlee)
  +-- Reputation provider integrations
  +-- Server-side HTTP/TLS analysis
```

### Project structure

```text
site-check/
├── backend/
│   ├── main.py
│   ├── validators.py
│   ├── error_handlers.py
│   ├── routers/
│   ├── services/
│   │   ├── common/
│   │   ├── discovery/
│   │   ├── dns/
│   │   ├── domain/
│   │   ├── reputation/
│   │   └── server_side/
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── components/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── styles/
│   │   └── utils/
│   ├── package.json
│   └── vite.config.js
└── README.md
```

## Getting started

The commands below are intended for Linux (Ubuntu), the development environment used for this project.

### Prerequisites

- Git.
- Python 3.14 with virtual environment and pip support (the version used during development).
- Node.js 22.12 or later with npm. See the [Vite requirements](https://vite.dev/guide/).
- [Subfinder](https://github.com/projectdiscovery/subfinder) for subdomain discovery.
- Internet access for DNS lookups, HTTPS observations, and external API queries.
- API keys for the third-party services you want to use.

Crawlee and BeautifulSoup are installed through the backend requirements. Playwright and browser binaries are not needed for the current HTML discovery implementation.

### 1. Clone the repository

```bash
git clone https://github.com/plavamenta/site-check.git
cd site-check
```

### 2. Set up the backend

```bash
cd backend
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
```

If your Python 3.14 interpreter is named `python3`, use that command to create the virtual environment instead. Check the version with `python3 --version` first.

Create a local environment file from the committed template:

```bash
cp -n .env.example .env
chmod 600 .env
```

Edit `backend/.env` with your own credentials. Do not put secrets in frontend code, commit them to Git, or include them in screenshots or shared logs.

| Environment variable | Provider | Used by |
| --- | --- | --- |
| `IPINFO_TOKEN` | [IPinfo](https://ipinfo.io/) | IP location, ASN, and hosting information |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/) | Domain/URL reputation and reverse IP lookups |
| `PROXYCHECK_API_KEY` | [ProxyCheck](https://proxycheck.io/) | IP privacy and proxy/VPN indicators |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/) | IP abuse reputation |
| `URLHAUS_API_KEY` | [URLhaus](https://urlhaus.abuse.ch/) | Malware-related URL reputation |
| `URLSCAN_API_KEY` | [urlscan.io](https://urlscan.io/) | Search for existing public scan reports |

Leave unused keys empty. The app can still start, but features depending on a missing key or an unavailable external service may return an error or no data. Provider quotas and account permissions affect which results are available. Running a lookup may share the queried domain, IP, or URL with the relevant provider.

### 3. Install and configure Subfinder

Download the Linux binary for your architecture from the [official Subfinder releases](https://github.com/projectdiscovery/subfinder/releases), extract the archive, and install the extracted executable in a directory on your PATH. For example, from the directory containing the extracted `subfinder` binary:

```bash
mkdir -p "$HOME/.local/bin"
install -m 0755 subfinder "$HOME/.local/bin/subfinder"
export PATH="$HOME/.local/bin:$PATH"
subfinder -version
```

To make that PATH change permanent, add the `export PATH` line to your shell startup file (for Bash, `~/.bashrc`).

Alternatively, if you have a supported recent Go installation:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
export PATH="$HOME/go/bin:$PATH"
subfinder -version
```

SiteCheck looks for the executable on PATH, falling back to `~/.local/bin/subfinder`.

Run Subfinder to inspect the available sources and initialize its configuration:

```bash
subfinder -ls
```

SiteCheck passes this provider configuration path explicitly:

```text
~/.config/subfinder/provider-config.yaml
```

If the file was not created, make a minimal empty YAML configuration without overwriting an existing file:

```bash
mkdir -p "$HOME/.config/subfinder"
if [ ! -f "$HOME/.config/subfinder/provider-config.yaml" ]; then
  printf '{}\n' > "$HOME/.config/subfinder/provider-config.yaml"
fi
chmod 600 "$HOME/.config/subfinder/provider-config.yaml"
```

Edit that file to enable providers you have credentials for. For example, the following YAML illustrates the list format for two providers:

```yaml
virustotal:
  - "REPLACE_WITH_YOUR_VIRUSTOTAL_API_KEY"
securitytrails: []
```

Replace the placeholder with a valid key before use, or set the provider to an empty list if you do not have one. Preserve other existing provider entries. Providers without credentials may be skipped; you do not need keys for every source.

The Subfinder provider configuration is **separate** from `backend/.env`. If you want VirusTotal results from both SiteCheck's direct integration and Subfinder, configure the appropriate key in both places. Be aware of their shared provider quota if using the same account.

For more details, see the [official Subfinder installation and provider configuration guide](https://docs.projectdiscovery.io/opensource/subfinder/install).

### 4. Set up the frontend

From the repository root:

```bash
cd frontend
npm ci
```

### 5. Run SiteCheck

Start two terminals, each from the repository root.

**Terminal 1 — backend**

```bash
cd backend
source .venv/bin/activate
python -m uvicorn main:app --reload
```

**Terminal 2 — frontend**

```bash
cd frontend
npm run dev
```

Open **http://localhost:5173/** in your browser and enter a domain or URL.

The default backend address is `http://127.0.0.1:8000`. The interactive API schema is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

To check that the backend is responding:

```bash
curl -sS http://127.0.0.1:8000/api/status
```

If port 8000 or 5173 is already in use, stop the previous development server before launching another one. Keep the backend and frontend proxy ports consistent.

## Development

### Frontend checks

From `frontend/`:

```bash
npm run lint
npm run build
```

The production frontend build is written to `frontend/dist/`. A production deployment requires a suitable API routing configuration; the Vite development server is not intended for production hosting.

### Backend checks

From `backend/` with the virtual environment active:

```bash
python -m pip check
python -c "from main import app; print('Backend OK')"
```

Automated backend regression tests are planned. These checks are not a substitute for security tests.

## Scope and limitations

- Use SiteCheck responsibly for domains you own or are authorized to investigate, particularly for active HTTP checks. Respect provider terms, quotas, and site access policies.
- Missing data, timeouts, TLS validation failures, rate limits, and access restrictions are reported as limitations rather than proof that a target is secure.
- Domain discovery and reputation providers may return historical or incomplete data. Results can differ between providers and DNS resolvers.
- The server-side HTTP client is designed to restrict requests to permitted public network destinations. Content discovery uses the same destination checks, bounded response sizes, timeouts, and limited HTTPS redirects. These protections are not a security audit of SiteCheck itself.
- Cloud Storage Content Discovery currently reads the selected site's public HTML, respects robots policy, and follows only limited same-host HTTPS redirects. It does not execute JavaScript or perform bucket access tests.
- SiteCheck is a development and analysis tool, not a guarantee of website security.

## Roadmap

- Backend unit tests for network validation, redirect handling, and header analysis.
- More consistent error logging and shared network validation.
- Additional server-side and client-side analysis modules.
