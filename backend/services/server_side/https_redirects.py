import http.client
import ssl
from urllib.parse import urlsplit

from schemas.api import APIStatus as S
from services.common.deadline import (
    SERVER_ANALYSIS_SECONDS,
    DeadlineExceeded,
    within_deadline,
)
from services.common.http_client import fetch_http_response
from services.common.network import DestinationBlocked
from services.common.outcomes import Failure, ServiceReport
from services.common.redirects import (
    MAX_REDIRECTS,
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.web_target import (
    DEFAULT_PORTS,
    build_page_target,
    display_url,
    normalize_url,
    resolve_location,
)

# ==================== REDIRECT CHAIN ====================


@within_deadline(SERVER_ANALYSIS_SECONDS)
def trace_redirects(start_url, responses):

    current_url = start_url

    chain = []
    trail = RedirectTrail(start_url, MAX_REDIRECTS)
    findings = []

    last_response = None
    last_https_response = None

    downgrade = False
    hostname_change = False
    www_hostname_change = False
    other_hostname_change = False
    https_upgrade = False
    redirect_loop = False

    blocked = False
    blocked_ip = None
    blocked_destination = None

    error = None
    failure = None
    completed = False

    # Initial canonicalization remains inside the guarded fetch loop.
    for index in trail:
        try:
            current_url = normalize_url(current_url)

            if index == 0:
                trail = RedirectTrail(current_url, MAX_REDIRECTS)

            if current_url not in responses:
                responses[current_url] = fetch_http_response(current_url)

            response = responses[current_url]

        except DestinationBlocked as err:
            failure = Failure(S.BLOCKED, "DESTINATION_BLOCKED")
            blocked = True
            blocked_ip = err.address

            blocked_destination = display_url(current_url)

            error = err.reason

            findings.append(
                {
                    "type": "Blocked destination",
                    "severity": "danger",
                    "destination": blocked_destination,
                    "ip": blocked_ip,
                    "message": err.reason,
                }
            )

            break

        except DeadlineExceeded:
            failure = Failure(S.UNAVAILABLE, "TIMEOUT")
            error = "Redirect analysis time budget reached"
            break

        except ssl.SSLError:
            failure = Failure(S.UNAVAILABLE, "TLS_FAILED")
            error = "Unable to connect to destination"
            break

        except OSError:
            failure = Failure(S.UNAVAILABLE, "CONNECTION_FAILED")
            error = "Unable to connect to destination"
            break

        except (ValueError, http.client.HTTPException, UnicodeError):
            failure = Failure(S.UNAVAILABLE, "RESPONSE_UNAVAILABLE")
            error = "Unable to connect to destination"
            break

        last_response = response

        if response["protocol"] == "HTTPS":
            last_https_response = response

        status = response["http_status"]

        hop = {
            "url": display_url(current_url),
            "status": status,
            "protocol": response["protocol"],
            "port": response["port"],
            "connected_ip": response["connected_ip"],
            "redirect_to": None,
        }

        chain.append(hop)

        # Final non-redirect response.

        if status not in REDIRECT_CODES:
            completed = True
            break

        locations = response["headers"].get("location", [])

        if len(locations) != 1 or not locations[0]:
            error = "Missing or ambiguous Location header"
            break

        try:
            next_url = resolve_location(current_url, locations[0])

            current = urlsplit(current_url)
            target = urlsplit(next_url)

            hop["redirect_to"] = display_url(next_url)

            # HTTPS upgrades are distinct from hostname changes.
            if current.scheme == "http" and target.scheme == "https":
                https_upgrade = True

                findings.append(
                    {
                        "type": "HTTPS upgrade",
                        "severity": "info",
                        "destination": display_url(next_url),
                    }
                )

            if target.hostname and target.hostname != current.hostname:
                hostname_change = True

                is_www_change = (
                    target.hostname == f"www.{current.hostname}"
                    or current.hostname == f"www.{target.hostname}"
                )

                if is_www_change:
                    www_hostname_change = True
                else:
                    other_hostname_change = True

                findings.append(
                    {
                        "type": (
                            "WWW hostname change"
                            if is_www_change
                            else "Hostname change"
                        ),
                        "severity": "info" if is_www_change else "warning",
                        "destination": display_url(next_url),
                    }
                )

            # HTTPS downgrades.

            if current.scheme == "https" and target.scheme == "http":
                downgrade = True

                findings.append(
                    {
                        "type": "HTTPS downgrade",
                        "severity": "warning",
                        "destination": display_url(next_url),
                    }
                )

            # Alternative or unsupported ports.

            if target.port is not None:
                if target.port != DEFAULT_PORTS.get(target.scheme):
                    findings.append(
                        {
                            "type": "Non-standard port",
                            "severity": "info",
                            "port": target.port,
                            "destination": display_url(next_url),
                        }
                    )

            # Query parameters.

            if target.query:
                findings.append(
                    {
                        "type": "Query parameters",
                        "severity": "info",
                        "destination": display_url(next_url),
                    }
                )

            next_url = normalize_url(next_url)

        except DestinationBlocked as err:
            blocked = True
            blocked_ip = err.address
            blocked_destination = display_url(next_url)
            error = err.reason

            findings.append(
                {
                    "type": "Blocked destination",
                    "severity": "danger",
                    "destination": blocked_destination,
                    "ip": blocked_ip,
                    "message": err.reason,
                }
            )

            break

        except (ValueError, TypeError):
            error = "Invalid redirect destination"
            break

        try:
            current_url = trail.advance(next_url)
        except RedirectLimit:
            error = "Maximum redirect limit reached"
            findings.append(
                {
                    "type": "Redirect limit",
                    "severity": "warning",
                    "destination": display_url(next_url),
                }
            )
            break
        except RedirectLoop:
            redirect_loop = True
            error = "Redirect loop detected"
            findings.append(
                {
                    "type": "Redirect loop",
                    "severity": "warning",
                    "destination": display_url(next_url),
                }
            )
            break

    return ServiceReport(
        {
            "chain": chain,
            # Count transitions for which a subsequent response was received.
            # The last response can still advertise a further, unfollowed redirect.
            "redirect_count": max(0, len(chain) - 1),
            "redirects_observed": sum(hop["status"] in REDIRECT_CODES for hop in chain),
            "max_redirects": MAX_REDIRECTS,
            "final_url": (chain[-1]["url"] if completed else None),
            "last_url": (chain[-1]["url"] if chain else None),
            "final_status": (chain[-1]["status"] if completed else None),
            "completed": completed,
            "downgrade": downgrade,
            "hostname_change": hostname_change,
            "www_hostname_change": www_hostname_change,
            "other_hostname_change": other_hostname_change,
            "https_upgrade": https_upgrade,
            "redirect_loop": redirect_loop,
            "blocked": blocked,
            "blocked_ip": blocked_ip,
            "blocked_destination": blocked_destination,
            "findings": findings,
            "error": error,
            # Internal data only.
            "_response": last_response,
            "_https_response": last_https_response,
        },
        failure=failure,
    )


# ==================== HTTPS AND REDIRECT ANALYSIS ====================


@within_deadline(SERVER_ANALYSIS_SECONDS)
def get_https_redirects(domain, path="/", scheme="https"):
    """Compare both entry points, returning evidence from the selected chain only."""
    build_page_target(domain, path, scheme)

    responses = {}

    http_report = trace_redirects(f"http://{domain}{path}", responses)

    https_report = trace_redirects(f"https://{domain}{path}", responses)

    http_response = http_report.pop("_response")
    http_report.pop("_https_response")

    https_response = https_report.pop("_response")
    https_report.pop("_https_response")

    http_chain = http_report["chain"]
    https_chain = https_report["chain"]

    http_to_https = None

    if http_chain:
        http_to_https = any(hop["protocol"] == "HTTPS" for hop in http_chain)

        if not http_to_https and not http_report["completed"]:
            http_to_https = None

    report = {
        "http_available": bool(http_chain),
        "https_available": bool(https_chain),
        "http_to_https": http_to_https,
        "https_downgrade": (http_report["downgrade"] or https_report["downgrade"]),
        "hostname_change": (
            http_report["hostname_change"] or https_report["hostname_change"]
        ),
        "www_hostname_change": (
            http_report["www_hostname_change"] or https_report["www_hostname_change"]
        ),
        "other_hostname_change": (
            http_report["other_hostname_change"]
            or https_report["other_hostname_change"]
        ),
        "https_upgrade": (
            http_report["https_upgrade"] or https_report["https_upgrade"]
        ),
        "redirect_loop": (
            http_report["redirect_loop"] or https_report["redirect_loop"]
        ),
        "blocked_destination": (http_report["blocked"] or https_report["blocked"]),
        "redirect_count": (
            http_report["redirect_count"]
            if http_chain
            else https_report["redirect_count"]
        ),
        "http": http_report,
        "https": https_report,
    }

    return report, http_response if scheme == "http" else https_response
