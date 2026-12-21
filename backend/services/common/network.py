import ipaddress


def is_public_ip(address):
    try:
        ip = ipaddress.ip_address(address)

        if not ip.is_global or ip.is_multicast:
            return False

        if ip.is_reserved or ip.is_loopback:
            return False

        if ip.version == 6:
            if ip.ipv4_mapped or ip.sixtofour or ip.teredo:
                return False

            if ip not in ipaddress.ip_network("2000::/3"):
                return False

        return True

    except ValueError:
        return False