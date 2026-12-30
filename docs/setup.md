# Setup and development

[← README](../README.md)

## Getting started

The commands below are intended for Linux (Ubuntu), the development environment used for this project.

### Prerequisites

- Git.
- Python 3.14 with virtual environment and pip support (the version used during development).
- Node.js 22.12 or later with npm. See the [Vite requirements](https://vite.dev/guide/).
- [Subfinder](https://github.com/projectdiscovery/subfinder) for subdomain discovery.
- Internet access for DNS lookups, HTTPS observations, and external API queries.
- API keys for the third-party services you want to use.

BeautifulSoup is installed through the backend requirements. Playwright and browser binaries are not needed for the current HTML discovery implementation.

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
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/) | Domain/URL/IP/hash reputation, reverse IP lookups and historical DNS resolutions |
| `PROXYCHECK_API_KEY` | [ProxyCheck](https://proxycheck.io/) | IP privacy and proxy/VPN indicators |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/) | IP abuse reputation |
| `URLHAUS_API_KEY` | [URLhaus](https://urlhaus.abuse.ch/) | Malware-related URL reputation |
| `URLSCAN_API_KEY` | [urlscan.io](https://urlscan.io/) | Search for existing public scan reports |
| `THREATFOX_API_KEY` | [ThreatFox](https://threatfox.abuse.ch/api/) | Exact-match IOC searches for the target hostname or selected public IP |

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

## Security settings

These protect SiteCheck itself and need no setup for local use.

- **Host names:** the API answers only to `localhost`, `127.0.0.1` and `[::1]`, which blocks DNS rebinding. To serve it under another name, set `SITECHECK_ALLOWED_HOSTS` in `backend/.env` (comma separated, without ports) and include `localhost` if you still need it.
- **Other sites:** API requests that a browser marks as `cross-site` are refused, so another web page cannot spend your provider quota.
- **Access log:** full request URLs, including query strings, are logged by default. Set `SITECHECK_LOG_REDACT=1` to log them as `?REDACTED`. This affects only the log, not results or reports.
- **Analysis workers:** subprocesses do not receive API keys in their environment. They still run as the same user and could read `backend/.env`, so this is not process isolation.
- **Destinations:** every socket to an analyzed site is opened by one function that accepts only public IP addresses that were already validated.
- **Redirects:** checks of an analyzed site follow up to 10 redirects. Only the HTTPS redirect trace follows them to another host, validating each one; other checks stay on the selected host. Provider API calls never follow redirects, because API keys would travel with them.
- **Limits:** a provider response is capped at 10 MB, at most 8 analyses run at once (others wait up to 60 seconds), and each Python analysis worker is limited to 1 GB of memory on Linux. These are not a substitute for egress firewall rules or container limits on a public host.
- **Headers:** the API, the production build (CSP meta tag) and `npm run preview` set security headers. A real host must also send `frame-ancestors 'none'` or `X-Frame-Options: DENY` for the frontend.

None of this is authentication. Do not expose the API publicly without it.

## Development

### Frontend checks

From `frontend/`:

```bash
npm test
npm run lint
npm run build
```

The production frontend build is written to `frontend/dist/`. A production deployment requires a suitable API routing configuration; the Vite development server is not intended for production hosting.

### Backend checks

From `backend/` with the virtual environment active:

```bash
python -m pip install -r requirements-dev.txt
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m pytest tests/ -q
python -c "from main import app; print('Backend OK')"
```

Ruff checks imports, common Python errors and exception chaining, and enforces consistent formatting with an 88-character preferred line length. To fix sortable imports and formatting locally, run `python -m ruff check --fix .` and `python -m ruff format .`.

Regression tests exercise network validation, error handling, redirect handling, header analysis, discovery, client-side analysis, and related logic. External network operations are mocked where appropriate.

The GitHub Actions CI workflow runs backend dependency checks, Ruff lint and formatting checks, and pytest, as well as frontend unit tests, lint and production build checks. A separate Security workflow runs `pip-audit`, `npm audit` and a gitleaks scan of the whole history on pushes, pull requests and once a week, and Dependabot proposes dependency updates. These checks complement, but do not replace, security review.
