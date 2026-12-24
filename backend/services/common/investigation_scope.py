"""Offline DNS namespace boundaries used by infrastructure investigations."""
import tldextract

from services.common.domains import DOMAIN_PATTERN


_extract = tldextract.TLDExtract(
    suffix_list_urls=(), include_psl_private_domains=True
)


def describe_scope(hostname):
    hostname = hostname.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.fullmatch(hostname):
        raise ValueError("Invalid hostname")

    registered = _extract(hostname).top_domain_under_public_suffix
    if not registered:
        raise ValueError("Hostname must belong to a registrable domain")

    return {
        "target_hostname": hostname,
        "registered_domain": registered,
        "default_scope": hostname,
        "allowed_scopes": list(dict.fromkeys([hostname, registered])),
    }


def is_in_scope(hostname, scope, *, include_apex=True):
    return (
        (include_apex and hostname == scope)
        or hostname.endswith("." + scope)
    )
