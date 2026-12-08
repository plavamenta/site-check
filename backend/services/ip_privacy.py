import os
import requests

from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone

load_dotenv(
    Path(__file__).resolve().parents[1] / ".env"
)


def get_ip_privacy(ip: str):

    token = os.getenv("PROXYCHECK_API_KEY")

    params = {}

    if token:
        params["key"] = token

    try:

        response = requests.get(
            f"https://proxycheck.io/v3/{ip}",
            params=params,
            timeout=15
        )

        if response.status_code == 429:
            return {
                "ip": ip,
                "error": "ProxyCheck rate limit reached"
            }

        if response.status_code in (401, 403):
            return {
                "ip": ip,
                "error": "ProxyCheck API access denied"
            }

        response.raise_for_status()

        data = response.json()

        if data.get("status") not in ("ok", "warning"):
            return {
                "ip": ip,
                "error": "ProxyCheck lookup failed"
            }

        info = data.get(ip)

        if not isinstance(info, dict):
            return {
                "ip": ip,
                "error": "No IP information returned"
            }

        detections = info.get("detections") or {}
        operator = info.get("operator") or {}

        if not isinstance(detections, dict):
            detections = {}

        if not isinstance(operator, dict):
            operator = {}

        return {
            "ip": ip,

            "is_anonymous": detections.get("anonymous"),
            "vpn": detections.get("vpn"),
            "proxy": detections.get("proxy"),
            "tor": detections.get("tor"),
            "hosting": detections.get("hosting"),

            "residential_proxy": detections.get(
                "residential_proxy"
            ),

            "service": operator.get("name"),

            "confidence": detections.get("confidence"),
            "first_seen": detections.get("first_seen"),
            "last_seen": detections.get("last_seen"),

            "risk": detections.get("risk"),

            "source": "ProxyCheck.io",

            "checked_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "error": None
        }

    except requests.Timeout:

        return {
            "ip": ip,
            "error": "ProxyCheck request timed out"
        }

    except requests.RequestException:

        return {
            "ip": ip,
            "error": "IP privacy lookup failed"
        }

    except ValueError:

        return {
            "ip": ip,
            "error": "Invalid response from ProxyCheck"
        }