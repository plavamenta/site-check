"""Static reference hints only; no resource retrieval or runtime identification."""

import re

LIBRARIES = {
    "jquery": "jQuery",
    "jquery-ui": "jQuery UI",
    "bootstrap": "Bootstrap",
    "react": "React",
    "react-dom": "React DOM",
    "vue": "Vue",
    "angular": "AngularJS",
    "angular.js": "AngularJS",
    "lodash": "Lodash",
    "moment": "Moment.js",
    "axios": "Axios",
    "chart.js": "Chart.js",
    "chart": "Chart.js",
    "d3": "D3",
    "underscore": "Underscore",
}
VERSION = r"\d+\.\d+(?:\.\d+)?(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?"
NAMES = "|".join(re.escape(name) for name in sorted(LIBRARIES, key=len, reverse=True))
FILENAME = re.compile(
    rf"^({NAMES})(?:[.-]({VERSION}))?(?:\.(?:production|development|global|runtime|esm|umd|bundle|min))*\.js$",
    re.IGNORECASE,
)
TRACKERS = {
    "Google Analytics": ("google-analytics.com", "analytics.google.com"),
    "Google Tag Manager": ("googletagmanager.com",),
    "Meta Pixel": ("connect.facebook.net", "facebook.com"),
    "Microsoft Clarity": ("clarity.ms",),
    "Hotjar": ("hotjar.com", "hotjar.io"),
    "Plausible": ("plausible.io",),
    "Segment": ("cdn.segment.com", "api.segment.io"),
    "TikTok analytics": ("analytics.tiktok.com",),
    "Microsoft Advertising": ("bat.bing.com",),
}


def library_hint(parsed):
    path = parsed.path.lower()
    parts = path.strip("/").split("/")
    host = parsed.hostname.lower().rstrip(".")
    name, version = None, None
    # Known CDN path conventions, not arbitrary query parameters or guesses.
    if (
        host == "cdnjs.cloudflare.com"
        and parts[:2] == ["ajax", "libs"]
        and len(parts) >= 5
    ):
        if parts[2] in LIBRARIES and re.fullmatch(VERSION, parts[3]):
            name, version = parts[2], parts[3]
    elif host in {"cdn.jsdelivr.net", "unpkg.com"}:
        pkg = (
            parts[1]
            if host == "cdn.jsdelivr.net" and parts[:1] == ["npm"] and len(parts) > 1
            else (parts[0] if host == "unpkg.com" else "")
        )
        package = re.fullmatch(rf"({NAMES})@({VERSION})", pkg)
        if package:
            name, version = package.groups()
    if not name and parts:
        match = FILENAME.fullmatch(parts[-1])
        if match:
            name, version = match.groups()
    return (LIBRARIES[name], version) if name else None


def tracking_services(parsed):
    host = parsed.hostname.lower().rstrip(".")
    for service, domains in TRACKERS.items():
        if any(host == domain or host.endswith("." + domain) for domain in domains):
            # A generic Facebook image/link alone is not a Pixel indicator.
            if (
                service == "Meta Pixel"
                and host != "connect.facebook.net"
                and parsed.path.rstrip("/") != "/tr"
            ):
                continue
            yield service


SANDBOX_TOKENS = frozenset(
    {
        "allow-downloads",
        "allow-forms",
        "allow-modals",
        "allow-orientation-lock",
        "allow-pointer-lock",
        "allow-popups",
        "allow-popups-to-escape-sandbox",
        "allow-presentation",
        "allow-same-origin",
        "allow-scripts",
        "allow-storage-access-by-user-activation",
        "allow-top-navigation",
        "allow-top-navigation-by-user-activation",
        "allow-top-navigation-to-custom-protocols",
    }
)
REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)


def iframe_attributes(tag):
    raw = tag.get("sandbox")
    tokens = raw if isinstance(raw, list) else str(raw or "").split()
    policy = str(tag.get("referrerpolicy") or "").strip().lower()
    return {
        "sandbox_declared": tag.has_attr("sandbox"),
        "sandbox_tokens": sorted(set(tokens) & SANDBOX_TOKENS),
        "permissions_declared": tag.has_attr("allow"),
        "referrer_policy": policy if policy in REFERRER_POLICIES else None,
        "loading": "lazy" if str(tag.get("loading")).lower() == "lazy" else "default",
    }
