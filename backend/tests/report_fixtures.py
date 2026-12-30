"""Generate real backend responses for every Report Builder section.

Routers, services, parsers and response envelopes all run unchanged. Only the
outside world is replaced: provider HTTP, DNS, sockets/TLS and the Subfinder
binary. Nothing here contacts the network.

    python tests/report_fixtures.py ../frontend/tests/fixtures/reportResponses.json
"""

import asyncio
import datetime as dt
import io
import json
import os
import runpy
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

DOMAIN = "sitecheck-fixture.com"
SUB = "api." + DOMAIN
IP = "93.184.216.34"
NOW = "2026-01-01T00:00:00+00:00"

for name in (
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "URLHAUS_API_KEY",
    "URLSCAN_API_KEY",
    "THREATFOX_API_KEY",
    "IPINFO_TOKEN",
    "PROXYCHECK_API_KEY",
):
    os.environ[name] = "fixture-key"

# ---------------------------------------------------------------- DNS
import dns.resolver  # noqa: E402
import dns.rrset  # noqa: E402

RECORDS = {
    "A": [IP],
    "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
    "MX": ["10 mail." + DOMAIN + "."],
    "NS": ["ns1." + DOMAIN + "."],
    "TXT": ['"v=spf1 -all"'],
    "SOA": ["ns1.%s. admin.%s. 1 7200 3600 1209600 300" % (DOMAIN, DOMAIN)],
    "CAA": ['0 issue "letsencrypt.org"'],
    "CNAME": ["target.example.net."],
    "DS": ["12345 13 2 " + "A" * 64],
}


class Answer:
    def __init__(self, name, kind, raise_on_no_answer=True):
        values = list(RECORDS.get(kind, []))
        if kind == "TXT" and name.startswith("_dmarc."):
            values = ['"v=DMARC1; p=reject"']
        if not values and raise_on_no_answer:
            raise dns.resolver.NoAnswer()
        self.canonical_name = dns.name.from_text(name.rstrip(".") + ".")
        self.rrset = (
            dns.rrset.from_text(self.canonical_name, 300, "IN", kind, *values)
            if values
            else None
        )
        self.ttl = 300
        self.chaining_result = type("Chain", (), {"cnames": []})()
        self.response = type(
            "Response", (), {"flags": 0, "answer": [self.rrset] if values else []}
        )()

    def __iter__(self):
        return iter(self.rrset)

    def __len__(self):
        return len(self.rrset)


def resolve(self, name, rdtype="A", *args, **kwargs):
    host = str(name).rstrip(".").lower()
    if host.startswith("sitecheck-wildcard") or "nx-" in host:
        raise dns.resolver.NXDOMAIN()
    strict = kwargs.get("raise_on_no_answer", True)
    if str(rdtype) == "CNAME" and host != SUB:
        if strict:
            raise dns.resolver.NoAnswer()
        answer = Answer(host, "NONE", False)
        return answer
    return Answer(host, str(rdtype), strict)


def getaddrinfo(host, port, *args, **kwargs):
    address = IP
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port or 443))]


# ---------------------------------------------------------------- TLS + target HTTP
def certificate():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, DOMAIN)])
    start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1234)
        .not_valid_before(start)
        .not_valid_after(start + dt.timedelta(days=3650))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(DOMAIN), x509.DNSName(SUB)]),
            False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


PAGE = (
    """<!doctype html><html><head><meta http-equiv="refresh" content="30;url=https://other.example.net/">
<script src="https://cdn.example.net/jquery-3.6.0.min.js" integrity="sha384-%s" crossorigin="anonymous"></script>
<script src="https://www.google-analytics.com/analytics.js"></script>
<script>eval(atob("YWxlcnQoMSk=")); fetch("http://127.0.0.1:8080/x"); new WebSocket("wss://ws.example.net/feed");
navigator.serviceWorker.register("/sw.js");</script></head>
<body onload="go()"><iframe src="https://frames.example.net/" sandbox="allow-scripts"></iframe>
<img src="http://insecure.example.net/a.png"><form action="https://forms.example.net/submit" method="post"><input type="password" name="p"></form></body></html>"""
    % ("A" * 64)
).encode()

FILES = {
    "/robots.txt": (
        b"User-agent: *\nDisallow: /admin\nSitemap: https://%s/sitemap.xml\n"
        % DOMAIN.encode(),
        "text/plain",
    ),
    "/.well-known/security.txt": (
        b"Contact: mailto:security@example.com\nExpires: 2030-01-01T00:00:00Z\n",
        "text/plain",
    ),
    "/sitemap.xml": (
        b'<?xml version="1.0"?><urlset><url><loc>https://%s/</loc></url></urlset>'
        % DOMAIN.encode(),
        "application/xml",
    ),
}


def http_response(request):
    line, *header_lines = request.decode("latin-1").split("\r\n")
    method, path = line.split()[:2]
    path = path.split("?")[0]
    body, kind = FILES.get(path, (PAGE, "text/html; charset=utf-8"))
    if any(line.lower() == "host: hstspreload.org" for line in header_lines):
        preload = {"name": DOMAIN, "status": "preloaded", "preloadedDomain": DOMAIN}
        body, kind = json.dumps(preload).encode(), "application/json"
    status = "200 OK"
    if path.endswith(".js"):
        body, kind = b"console.log('fixture')", "application/javascript"
    if method == "OPTIONS":
        status, body = "204 No Content", b""
    headers = [
        "HTTP/1.1 " + status,
        "Content-Type: " + kind,
        "Content-Length: %d" % len(body),
        "Server: nginx/1.25.3",
        "X-Powered-By: PHP/8.2",
        "Cache-Control: no-store",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "X-Content-Type-Options: nosniff",
        "Content-Security-Policy: default-src 'self' 'unsafe-inline'",
        "Cross-Origin-Opener-Policy: same-origin",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET, POST",
        "Access-Control-Allow-Headers: x-sitecheck-probe",
        'Alt-Svc: h3=":443"',
        "Set-Cookie: session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600",
        "Set-Cookie: tracking=1; Domain=" + DOMAIN,
        "Connection: close",
    ]
    return ("\r\n".join(headers) + "\r\n\r\n").encode("latin-1") + (
        b"" if method == "HEAD" else body
    )


class FakeSocket:
    der = None

    def __init__(self, *args, **kwargs):
        self.sent = bytearray()
        self.address = args[0] if args and isinstance(args[0], tuple) else (IP, 443)

    def sendall(self, data):
        self.sent.extend(data)

    send = sendall

    def makefile(self, *args, **kwargs):
        if self.address[1] == 43:
            return io.BytesIO(
                b"Registrar: Fixture Registrar\r\nCreation Date: 2020-01-01T00:00:00Z\r\n"
            )
        return io.BytesIO(http_response(bytes(self.sent)))

    def recv(self, size):
        return b""

    def getpeername(self):
        return (IP, self.address[1])

    def getpeercert(self, binary_form=False):
        FakeSocket.der = FakeSocket.der or certificate()
        return FakeSocket.der if binary_form else {}

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def selected_alpn_protocol(self):
        return "http/1.1"

    def settimeout(self, *args):
        pass

    setsockopt = shutdown = close = settimeout

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def create_connection(address, *args, **kwargs):
    return FakeSocket(address)


def wrap_socket(self, sock, *args, **kwargs):
    return sock


# ---------------------------------------------------------------- providers
class Response:
    def __init__(self, payload, status=200):
        self.payload, self.status_code = payload, status
        self.content = json.dumps(payload).encode()
        self.text = self.content.decode()
        self.headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(self.content)),
        }
        self.encoding, self.ok, self.url = (
            "utf-8",
            status < 400,
            "https://provider.invalid/",
        )

    def json(self):
        return self.payload

    def iter_content(self, chunk_size=65536):
        yield self.content

    def raise_for_status(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


STATS = {"harmless": 60, "malicious": 1, "suspicious": 1, "undetected": 8}
ENGINES = {
    "Engine": {"engine_name": "Engine", "category": "malicious", "result": "phishing"}
}


def provider(method, url, **kwargs):
    parsed = urlsplit(url)
    host, path = parsed.hostname, parsed.path
    params = kwargs.get("params") or {}
    if host == "www.virustotal.com":
        if path.endswith("/resolutions"):
            attributes = {
                "host_name": DOMAIN,
                "ip_address": IP,
                "date": 1760000000,
                "resolver": "VirusTotal",
            }
            return Response(
                {
                    "data": [{"attributes": attributes}],
                    "meta": {"count": 1},
                    "links": {},
                }
            )
        return Response(
            {
                "data": {
                    "attributes": {
                        "last_analysis_stats": STATS,
                        "last_analysis_results": ENGINES,
                        "reputation": -1,
                        "total_votes": {"harmless": 1, "malicious": 2},
                        "categories": {"Vendor": "news"},
                        "tags": ["fixture"],
                        "last_analysis_date": 1760000000,
                        "last_final_url": "https://%s/" % DOMAIN,
                    }
                }
            }
        )
    if host == "api.abuseipdb.com":
        return Response(
            {
                "data": {
                    "abuseConfidenceScore": 25,
                    "totalReports": 2,
                    "numDistinctUsers": 2,
                    "lastReportedAt": NOW,
                    "isp": "Fixture ISP",
                    "countryName": "Fixtureland",
                    "usageType": "Data Center",
                    "isTor": False,
                    "isWhitelisted": False,
                    "reports": [
                        {
                            "reportedAt": NOW,
                            "categories": [18],
                            "reporterCountryCode": "XX",
                        }
                    ],
                }
            }
        )
    if host == "urlhaus-api.abuse.ch":
        return Response(
            {
                "query_status": "ok",
                "firstseen": NOW,
                "url_count": 1,
                "blacklists": {"surbl": "not listed"},
                "urls": [
                    {
                        "id": "1",
                        "url": "http://%s/x" % DOMAIN,
                        "url_status": "offline",
                        "date_added": NOW,
                        "threat": "malware_download",
                        "tags": ["fixture"],
                    }
                ],
            }
        )
    if host == "urlscan.io":
        uuid = "12345678-1234-1234-1234-123456789012"
        return Response(
            {
                "total": 1,
                "results": [
                    {
                        "_id": uuid,
                        "task": {"uuid": uuid, "visibility": "public", "time": NOW},
                        "page": {
                            "domain": DOMAIN,
                            "title": "Fixture",
                            "ip": IP,
                            "country": "XX",
                            "server": "nginx",
                            "status": "200",
                        },
                        "verdicts": {
                            "overall": {"malicious": True, "categories": ["phishing"]}
                        },
                    }
                ],
            }
        )
    if host == "threatfox-api.abuse.ch":
        term = (kwargs.get("json") or {}).get("search_term", DOMAIN)
        kind = "ip:port" if term == IP else "domain"
        return Response(
            {
                "query_status": "ok",
                "data": [
                    {
                        "id": "1",
                        "ioc": term + ":443" if term == IP else term,
                        "ioc_type": kind,
                        "threat_type": "botnet_cc",
                        "malware": "win.fixture",
                        "malware_printable": "Fixture",
                        "confidence_level": 50,
                        "first_seen": "2026-01-01 00:00:00 UTC",
                        "last_seen": None,
                        "tags": ["fixture"],
                    }
                ],
            }
        )
    if host == "crt.sh":
        return Response(
            [
                {
                    "id": 1,
                    "common_name": DOMAIN,
                    "name_value": DOMAIN + "\n" + SUB,
                    "entry_timestamp": NOW,
                    "not_before": NOW,
                    "not_after": "2027-01-01T00:00:00",
                    "issuer_name": "CN=Fixture CA",
                    "serial_number": "01",
                }
            ]
        )
    if host == "cloudflare-dns.com" or host == "dns.google":
        kind = str(params.get("type", "A"))
        data = {
            "DS": "12345 13 2 " + "A" * 64,
            "CAA": '0 issue "letsencrypt.org"',
            "MX": "10 mail." + DOMAIN,
            "TXT": "v=DMARC1; p=reject"
            if str(params.get("name", "")).startswith("_dmarc.")
            else "v=spf1 -all",
            "DNSKEY": "257 3 13 AAAA",
        }.get(kind, IP)
        types = {"A": 1, "MX": 15, "TXT": 16, "DS": 43, "DNSKEY": 48, "CAA": 257}
        return Response(
            {
                "Status": 0,
                "AD": True,
                "Answer": [
                    {
                        "name": str(params.get("name")) + ".",
                        "type": types.get(kind, 1),
                        "TTL": 300,
                        "data": data,
                    }
                ],
            }
        )
    if host == "stat.ripe.net":
        return Response(
            {"status": "ok", "data": {"prefix": "93.184.216.0/24", "asns": ["15133"]}}
        )
    if host == "api.ipinfo.io":
        return Response(
            {
                "ip": path.rsplit("/", 1)[-1],
                "asn": "AS15133",
                "as_name": "Fixture",
                "as_domain": "example.net",
                "country": "Fixtureland",
                "country_code": "XX",
                "continent": "Nowhere",
            }
        )
    if host == "proxycheck.io":
        address = path.rstrip("/").rsplit("/", 1)[-1]
        return Response(
            {
                "status": "ok",
                address: {
                    "detections": {
                        "anonymous": False,
                        "vpn": False,
                        "proxy": False,
                        "tor": False,
                        "hosting": True,
                        "confidence": 100,
                        "risk": 0,
                        "first_seen": None,
                        "last_seen": None,
                    },
                    "operator": {"name": "Fixture Service"},
                },
            }
        )
    if host == "api.osv.dev":
        return Response(
            {
                "results": [
                    {"vulns": [{"id": "GHSA-fixture-0000-0000"}]}
                    for _ in kwargs["json"]["queries"]
                ]
            }
        )
    # RDAP bootstrap and registration.
    if "bootstrap" in url or path.endswith("dns.json"):
        return Response({"services": [[["com"], ["https://rdap.invalid/"]]]})
    return Response(
        {
            "status": ["active"],
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Fixture Registrar"]]],
                }
            ],
        }
    )


# ---------------------------------------------------------------- processes
from services.common import process_runner  # noqa: E402

real_run = process_runner.run_process


def run(command, *args, **kwargs):
    """Isolated analysis workers stay real subprocesses, with the same fakes."""
    if "-m" in command:
        index = command.index("-m")
        worker = [
            command[0],
            str(Path(__file__).resolve()),
            "--worker",
            *command[index + 1 :],
        ]
        return real_run(worker, *args, **kwargs)
    if "subfinder" in str(command[0]).lower():
        lines = [
            json.dumps({"host": name, "source": "fixture"})
            for name in (SUB, "www." + DOMAIN)
        ]
        return subprocess.CompletedProcess(command, 0, "\n".join(lines), "")
    return real_run(command, *args, **kwargs)


def install():
    from services.common import provider_http

    provider_http.request = provider
    dns.resolver.Resolver.resolve = resolve
    socket.getaddrinfo = getaddrinfo
    socket.create_connection = create_connection
    ssl.SSLContext.wrap_socket = wrap_socket
    process_runner.run_process = run


# ---------------------------------------------------------------- requests
def call(app, path, method="GET", body=None):
    parsed = urlsplit(path)
    data = json.dumps(body).encode() if body is not None else b""
    events = []
    sent = False
    finished = asyncio.Event()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": data, "more_body": False}
        await finished.wait()
        return {"type": "http.disconnect"}

    async def send(event):
        events.append(event)
        if event["type"] == "http.response.body" and not event.get("more_body", False):
            finished.set()

    asyncio.run(
        app(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "scheme": "http",
                "method": method,
                "path": parsed.path,
                "raw_path": parsed.path.encode(),
                "query_string": parsed.query.encode(),
                "root_path": "",
                "headers": [
                    (b"host", b"localhost"),
                    (b"content-type", b"application/json"),
                ],
                "client": ("127.0.0.1", 1),
                "server": ("localhost", 80),
            },
            receive,
            send,
        )
    )
    status = next(e for e in events if e["type"] == "http.response.start")["status"]
    payload = json.loads(
        b"".join(
            e.get("body", b"") for e in events if e["type"] == "http.response.body"
        )
    )
    assert status == 200, (path, status, payload)
    return payload


QUERY = "path=%2F&scheme=https"
ROUTES = {
    "general:domain": "/api/domain/{d}",
    "general:ct": "/api/domain/{d}/certificate-history",
    "general:dns-comparison": "/api/dns-comparison/{d}",
    "general:dns": "/api/dns-records/{d}",
    "general:history": "/api/domain/{d}/dns-history",
    "general:dns-security": "/api/dns-security/{d}",
    "discovery:addresses": "/api/discovery/{d}",
    "discovery:subfinder": "/api/subdomains/{d}?page=1&page_size=15&hide_dynamic=true",
    "discovery:wildcard": "/api/wildcard-dns/{d}",
    "discovery:cname": "/api/dangling-dns/{d}?hostname=" + SUB,
    "discovery:reverse": "/api/reverse-ip/" + IP,
    "discovery:storage-dns": "/api/cloud-storage/{d}",
    "discovery:storage-content": "/api/cloud-storage/{d}/content",
    "network:bgp": "/api/network/bgp/" + IP,
    "network:hosting": "/api/network/hosting/" + IP,
    "network:privacy": "/api/ip-privacy/" + IP,
    "reputation:virustotal-domain": "/api/reputation/virustotal/{d}",
    "reputation:virustotal-url": "/api/reputation/virustotal/{d}?url=https://{d}/",
    "reputation:abuse": "/api/reputation/abuseipdb/" + IP,
    "reputation:urlhaus": "/api/reputation/urlhaus/{d}",
    "reputation:urlscan": "/api/reputation/urlscan/{d}",
    "reputation:threatfox": "/api/reputation/threatfox/{d}",
    "reputation:threatfox-ip": "/api/reputation/threatfox/" + IP,
    "server-side:headers": "/api/server-side/headers/{d}?" + QUERY,
    "server-side:cors": "/api/server-side/cors/{d}?" + QUERY,
    "server-side:preflight": "/api/server-side/cors-preflight/{d}?" + QUERY,
    "server-side:preload": "/api/server-side/hsts-preload/{d}",
    "server-side:documents": "/api/server-side/public-documents/{d}",
    "server-side:tls": "/api/server-side/tls-capabilities/{d}",
    "client-side:html": "/api/client-side/{d}?" + QUERY,
    "client-side:resource-intelligence": "/api/client-side/resources/{d}?"
    + QUERY
    + "&lookup_advisories=true",
    "threat-hunting:scripts": "/api/threat-hunting/scripts/{d}?"
    + QUERY
    + "&include_third_party=false",
}


def generate():
    install()
    from main import app

    result = {key: call(app, path.format(d=DOMAIN)) for key, path in ROUTES.items()}
    result["discovery:verification"] = call(
        app, "/api/subdomains/%s/verify" % DOMAIN, "POST", {"hostnames": [SUB]}
    )
    return result


if __name__ == "__main__" and sys.argv[1] == "--worker":
    install()
    sys.argv = sys.argv[2:]
    runpy.run_module(sys.argv[0], run_name="__main__")
elif __name__ == "__main__":
    output = generate()
    Path(sys.argv[1]).parent.mkdir(parents=True, exist_ok=True)
    Path(sys.argv[1]).write_text(json.dumps(output, indent=1, sort_keys=True) + "\n")
    for key, value in sorted(output.items()):
        print(
            key,
            value["status"],
            (value["error"] or {}).get("message", ""),
            "|",
            "; ".join(value["warnings"])[:150],
            file=sys.stderr,
        )
