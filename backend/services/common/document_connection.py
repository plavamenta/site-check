"""Bounded connection retries for document retrieval using pinned public IPs."""

import ssl

from services.common.network import DestinationBlocked, is_public_ip
from services.common.deadline import remaining


MAX_CONNECTION_ATTEMPTS = 3


def connect_document(connection_class, hostname, addresses, port):
    """Connect using validated DNS answers; retry connection failures only."""
    unique = list(dict.fromkeys(addresses))

    if not unique:
        raise DestinationBlocked("No public IP addresses found")
    # Check the entire answer set before opening any connection.
    for address in unique:
        if not is_public_ip(address):
            raise DestinationBlocked("Blocked non-public destination", address)

    ipv4 = [address for address in unique if ":" not in address]
    ipv6 = [address for address in unique if ":" in address]
    # Prefer IPv4 but reserve one attempt for IPv6 when both are available.
    candidates = ipv4[:2] + ipv6[:1] + ipv4[2:] + ipv6[1:]

    last_error = None
    for address in candidates[:MAX_CONNECTION_ATTEMPTS]:
        remaining()
        connection = connection_class(hostname, address, port)
        try:
            connection.connect()
        except ssl.SSLError:
            # Do not turn a TLS verification failure into a connectivity retry.
            connection.close()
            raise
        except OSError as error:
            connection.close()
            last_error = error
        except BaseException:
            connection.close()
            raise
        else:
            return connection

    raise last_error
