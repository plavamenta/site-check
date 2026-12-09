import http.client
import socket
import ssl
import ipaddress


# ==================== PUBLIC IP RESOLUTION ====================

def resolve_public_addresses(domain):

    records = socket.getaddrinfo(
        domain,
        443,
        type=socket.SOCK_STREAM
    )

    addresses = []

    for record in records:

        ip = ipaddress.ip_address(record[4][0])

        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_link_local
        ):
            raise ValueError(
                "Non-public destination detected"
            )

        if str(ip) not in addresses:
            addresses.append(str(ip))

    if not addresses:
        raise ValueError("No public IP addresses found")

    return addresses


# ==================== PINNED HTTPS CONNECTION ====================

class PublicHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, domain, address):

        super().__init__(
            domain,
            port=443,
            timeout=5,
            context=ssl.create_default_context()
        )

        self.address = address

    def connect(self):

        connection = socket.create_connection(
            (self.address, 443),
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