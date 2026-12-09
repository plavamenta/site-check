import http.client
import socket
import ssl
import ipaddress
import re

from urllib.parse import urlsplit, parse_qsl


# ==================== CONFIGURATION ====================

ALLOWED_PORTS = {
    "http": {80, 8080},
    "https": {443, 8443}
}

DEFAULT_PORTS = {
    "http": 80,
    "https": 443
}

# Only explicitly permitted, low-risk query parameters.

ALLOWED_QUERY_PARAMETERS = {
    "lang",
    "language",
    "locale",
    "hl",
    "page",
    "sort",
    "order",
    "view"
}


# ==================== DESTINATION ERROR ====================

class DestinationBlocked(ValueError):

    def __init__(self, reason, address=None):

        super().__init__(reason)

        self.reason = reason
        self.address = address


# ==================== IP ADDRESS CLASSIFICATION ====================

def classify_ip(address):

    ip = ipaddress.ip_address(address)

    if isinstance(ip, ipaddress.IPv6Address):

        if ip.ipv4_mapped:
            return classify_ip(str(ip.ipv4_mapped))

        if ip.sixtofour or ip.teredo:
            return "Transition address"

        if ip not in ipaddress.ip_network("2000::/3"):
            return "Non-public IPv6 address"

    if ip.is_loopback:
        return "Loopback"

    if ip.is_link_local:
        return "Link-local"

    if ip.is_multicast:
        return "Multicast"

    if ip.is_unspecified:
        return "Unspecified"

    if ip.is_private:
        return "Private / non-public"

    if ip.is_reserved:
        return "Reserved"

    if not ip.is_global:
        return "Non-public"

    return "Public"


# ==================== PUBLIC IP RESOLUTION ====================

def resolve_public_addresses(domain, port=443):

    records = socket.getaddrinfo(
        domain,
        port,
        type=socket.SOCK_STREAM
    )

    addresses = []

    for record in records:

        ip = ipaddress.ip_address(record[4][0])

        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped:
                ip = ip.ipv4_mapped

        category = classify_ip(str(ip))

        if category != "Public":

            raise DestinationBlocked(
                f"Blocked destination: {category}",
                str(ip)
            )

        if str(ip) not in addresses:
            addresses.append(str(ip))

    if not addresses:
        raise DestinationBlocked(
            "No public IP addresses found"
        )

    return addresses


# ==================== QUERY PARAMETER VALIDATION ====================

def validate_query(parsed):

    if not parsed.query:
        return

    if parsed.scheme != "https":

        raise DestinationBlocked(
            "Query parameters over HTTP are not followed"
        )

    try:

        parameters = parse_qsl(
            parsed.query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=20
        )

    except ValueError:

        raise DestinationBlocked(
            "Invalid query parameters"
        )

    for key, value in parameters:

        if key.lower() not in ALLOWED_QUERY_PARAMETERS:

            raise DestinationBlocked(
                "Unapproved query parameter detected"
            )

        if not re.fullmatch(
            r"[a-zA-Z0-9_-]{0,32}",
            value
        ):

            raise DestinationBlocked(
                "Potentially sensitive query value"
            )


# ==================== DESTINATION VALIDATION ====================

def validate_destination(url):

    if (
        len(url) > 4096
        or "\\" in url
        or any(ord(char) < 32 or ord(char) == 127 for char in url)
    ):

        raise DestinationBlocked(
            "Invalid destination URL"
        )

    parsed = urlsplit(url)

    if parsed.scheme not in ALLOWED_PORTS:

        raise DestinationBlocked(
            "Unsupported protocol"
        )

    if not parsed.hostname:

        raise DestinationBlocked(
            "Missing hostname"
        )

    if (
        parsed.username is not None
        or parsed.password is not None
    ):

        raise DestinationBlocked(
            "Credentials in URL"
        )

    # Detect literal private IP addresses.

    try:
        literal_ip = ipaddress.ip_address(
            parsed.hostname
        )

    except ValueError:
        literal_ip = None

    if literal_ip is not None:

        category = classify_ip(str(literal_ip))

        if category != "Public":

            raise DestinationBlocked(
                f"Blocked destination: {category}",
                str(literal_ip)
            )

    port = (
        parsed.port
        if parsed.port is not None
        else DEFAULT_PORTS[parsed.scheme]
    )

    if port not in ALLOWED_PORTS[parsed.scheme]:

        raise DestinationBlocked(
            f"Unsupported web port: {port}"
        )

    validate_query(parsed)

    return parsed, port


# ==================== PINNED HTTP CONNECTION ====================

class PublicHTTPConnection(http.client.HTTPConnection):

    def __init__(self, domain, address, port=80):

        super().__init__(
            domain,
            port=port,
            timeout=5
        )

        self.address = address

    def connect(self):

        self.sock = socket.create_connection(
            (self.address, self.port),
            timeout=self.timeout
        )


# ==================== PINNED HTTPS CONNECTION ====================

class PublicHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, domain, address, port=443):

        super().__init__(
            domain,
            port=port,
            timeout=5,
            context=ssl.create_default_context()
        )

        self.address = address

    def connect(self):

        connection = socket.create_connection(
            (self.address, self.port),
            timeout=self.timeout
        )

        try:

            self.sock = self._context.wrap_socket(
                connection,
                server_hostname=self.host
            )

        except Exception:

            connection.close()
            raise


# ==================== HTTP RESPONSE COLLECTION ====================

def fetch_http_response(url):

    parsed, port = validate_destination(url)

    domain = parsed.hostname
    scheme = parsed.scheme

    addresses = resolve_public_addresses(
        domain,
        port
    )

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    for address in addresses[:3]:

        if scheme == "https":

            connection = PublicHTTPSConnection(
                domain,
                address,
                port
            )

        else:

            connection = PublicHTTPConnection(
                domain,
                address,
                port
            )

        try:

            connection.request(
                "GET",
                path,
                headers={
                    "User-Agent": "SiteCheck/1.0",
                    "Accept": "text/html",
                    "Connection": "close"
                }
            )

            response = connection.getresponse()

            headers = {}

            for name, value in response.getheaders():

                headers.setdefault(
                    name.lower(), []
                ).append(value)

            return {
                "url": url,
                "protocol": scheme.upper(),
                "port": port,
                "http_status": response.status,
                "connected_ip": address,
                "headers": headers
            }

        except (
            OSError,
            http.client.HTTPException,
            UnicodeError
        ):

            continue

        finally:

            connection.close()

    raise OSError(
        "Unable to retrieve HTTP response"
    )