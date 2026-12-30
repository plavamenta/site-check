"""Static client-side analysis of a public HTML response.

This module parses provided bytes only. It never fetches scripts, follows
links, executes JavaScript, or submits forms.
"""

import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from services.client_side.dependency_inventory import (
    iframe_attributes,
    library_hint,
    tracking_services,
)
from services.threat_hunting.ioc_extraction import parse_url

MAX_ITEMS = 100
MAX_URL_LENGTH = 4096
MAX_DISPLAY_PATH = 256
WEBSOCKET_LITERAL = re.compile(r"""wss?://[^\s'\"<>]+""", re.IGNORECASE)

RESOURCE_ATTRIBUTES = {
    "script": ("src",),
    "img": ("src", "srcset"),
    "iframe": ("src",),
    "video": ("src", "poster"),
    "audio": ("src",),
    "source": ("src", "srcset"),
    "track": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "link": ("href",),
    "input": ("src",),
}

RESOURCE_LINK_RELS = {
    "stylesheet",
    "icon",
    "preload",
    "modulepreload",
}


# Recognize common event-handler attributes, not every attribute beginning "on".
# Store attribute names only, never the inline JavaScript or attribute values.
EVENT_ATTRIBUTES = frozenset(
    {
        "onabort",
        "onanimationend",
        "onanimationstart",
        "onbeforeunload",
        "onblur",
        "onchange",
        "onclick",
        "oncontextmenu",
        "oncopy",
        "oncut",
        "ondblclick",
        "ondrag",
        "ondragend",
        "ondragover",
        "ondragstart",
        "ondrop",
        "onerror",
        "onfocus",
        "onfocusin",
        "onfocusout",
        "oninput",
        "onkeydown",
        "onkeypress",
        "onkeyup",
        "onload",
        "onmousedown",
        "onmouseenter",
        "onmouseleave",
        "onmousemove",
        "onmouseout",
        "onmouseover",
        "onmouseup",
        "onpaste",
        "onpointerdown",
        "onpointerenter",
        "onpointerleave",
        "onpointermove",
        "onpointerup",
        "onreset",
        "onresize",
        "onscroll",
        "onselect",
        "onsubmit",
        "ontouchend",
        "ontouchmove",
        "ontouchstart",
        "ontransitionend",
        "onunload",
        "onwheel",
    }
)


def parse_http_url(value, base_url):
    """Resolve ordinary HTTP(S) references without making a request."""
    if not isinstance(value, str):
        return None

    value = value.strip()
    if (
        not value
        or len(value) > MAX_URL_LENGTH
        or "\\" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        return None

    try:
        parsed = urlsplit(urljoin(base_url, value))
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or any(char.isspace() for char in parsed.hostname)
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None

        # Accessing port validates its syntax and range.
        parsed.port
        return parsed
    except ValueError:
        return None


def origin_key(parsed):
    """Compare origins using the effective port."""
    return (
        parsed.scheme,
        parsed.hostname.lower(),
        parsed.port
        if parsed.port is not None
        else (443 if parsed.scheme == "https" else 80),
    )


def display_reference(parsed):
    """Display a reference without userinfo, query, or fragment."""
    scheme, host, port = origin_key(parsed)
    if ":" in host:
        host = f"[{host}]"
    if port != (443 if scheme == "https" else 80):
        host = f"{host}:{port}"

    path = parsed.path or "/"
    if len(path) > MAX_DISPLAY_PATH:
        path = path[:MAX_DISPLAY_PATH] + "…"

    return urlunsplit((scheme, host, path, "", ""))


def srcset_candidates(value):
    """Handle ordinary URL/descriptor pairs conservatively.

    Data URLs and unusual srcset syntax are not interpreted as requests.
    """
    if not isinstance(value, str) or "data:" in value.lower():
        return []

    return [part.strip().split()[0] for part in value.split(",") if part.strip()]


def is_resource_link(tag):
    rel = tag.get("rel") or []
    if isinstance(rel, str):
        rel = rel.split()
    return bool(RESOURCE_LINK_RELS.intersection(str(value).lower() for value in rel))


def parse_meta_refresh(value, page, base_url):
    """Recognize ordinary meta refresh declarations without following them.

    This is a conservative static interpretation, not a browser parser.
    """
    result = {
        "delay_seconds": None,
        "status": "unrecognized",
        "url": None,
        "hostname": None,
        "scope": None,
        "protocol": None,
    }

    if not isinstance(value, str) or len(value) > MAX_URL_LENGTH:
        return result

    match = re.fullmatch(
        r"\s*([0-9]{1,9}(?:\.[0-9]{1,3})?)\s*(?:[;,]\s*(.*))?",
        value,
        re.DOTALL,
    )

    if not match:
        return result

    delay, destination = match.groups()
    result["delay_seconds"] = float(delay) if "." in delay else int(delay)

    if destination is None or not destination.strip():
        result.update(
            {
                "status": "reload",
                "url": display_reference(page),
                "hostname": origin_key(page)[1],
                "scope": "same_origin",
                "protocol": page.scheme.upper(),
            }
        )
        return result

    destination = re.sub(r"^url\s*=\s*", "", destination.strip(), flags=re.I)
    if destination and destination[0] in ("'", '"'):
        if len(destination) < 2 or destination[-1] != destination[0]:
            return result
        destination = destination[1:-1].strip()

    target = parse_http_url(destination, base_url)
    if target is None:
        result["status"] = "unsupported_reference"
        return result

    result.update(
        {
            "status": "redirect",
            "url": display_reference(target),
            "hostname": origin_key(target)[1],
            "scope": "same_origin"
            if origin_key(target) == origin_key(page)
            else "cross_origin",
            "protocol": target.scheme.upper(),
        }
    )
    return result


def analyze_elements(elements, page_url):
    """Analyze a sequence of parsed HTML tags (BeautifulSoup Tag objects)."""
    page = parse_http_url(page_url, page_url)
    if page is None:
        raise ValueError("Invalid page URL")

    elements = list(elements)
    page_origin = origin_key(page)
    page_host = page_origin[1]
    effective_base = page_url

    # Use the first base element carrying href. Invalid or unsupported base
    # URLs are ignored, and are never fetched.
    for tag in elements:
        if tag.name == "base" and tag.has_attr("href"):
            base = parse_http_url(tag.get("href"), page_url)
            if base is not None:
                effective_base = base.geturl()
            break

    scripts = []
    forms = []
    mixed_content = []
    event_handlers = []
    meta_refresh = []
    external_hosts = {}
    dependencies = {}
    libraries = {}
    tracking = {}
    iframes = []
    websockets = {}
    summary = {
        "script_tags": 0,
        "inline_scripts": 0,
        "inline_js_tags": 0,
        "event_handlers": 0,
        "meta_refresh": 0,
        "cross_origin_meta_refresh": 0,
        "external_script_references": 0,
        "cross_origin_scripts": 0,
        "scripts_without_sri": 0,
        "forms": 0,
        "http_forms": 0,
        "mixed_content_references": 0,
        "external_hosts": 0,
        "cross_origin_forms": 0,
        "cross_origin_resource_references": 0,
        "iframe_tags": 0,
        "cross_origin_iframes": 0,
    }
    truncated = False

    def append_bounded(items, item):
        nonlocal truncated
        if len(items) < MAX_ITEMS:
            items.append(item)
        else:
            truncated = True

    def observe_host(parsed, kind):
        nonlocal truncated
        host = origin_key(parsed)[1]
        if host == page_host:
            return

        if host not in external_hosts:
            if len(external_hosts) >= MAX_ITEMS:
                truncated = True
                return

            external_hosts[host] = {
                "hostname": host,
                "references": 0,
                "types": set(),
            }

        item = external_hosts[host]
        item["references"] += 1
        item["types"].add(kind)

    def add_reference(mapping, key, entry):
        nonlocal truncated
        if key in mapping:
            mapping[key]["references"] += 1
        elif len(mapping) < MAX_ITEMS:
            mapping[key] = {**entry, "references": 1}
        else:
            truncated = True

    def observe_resource(parsed, tag, attribute):
        tag_name = tag.name
        observe_host(parsed, tag_name)
        url = display_reference(parsed)
        host = origin_key(parsed)[1]
        scope = "cross_origin" if origin_key(parsed) != page_origin else "same_origin"
        rel = tag.get("rel") or []
        stylesheet = tag_name == "link" and "stylesheet" in rel
        integrity = (
            ("declared" if str(tag.get("integrity") or "").strip() else "not_declared")
            if (tag_name == "script" or stylesheet)
            else "not_applicable"
        )
        if scope == "cross_origin":
            summary["cross_origin_resource_references"] += 1
            add_reference(
                dependencies,
                (url, tag_name, attribute, integrity),
                {
                    "url": url,
                    "hostname": host,
                    "tag": tag_name,
                    "attribute": attribute,
                    "integrity": integrity,
                },
            )
        if tag_name == "script":
            hint = library_hint(parsed)
            if hint:
                name, version = hint
                add_reference(
                    libraries,
                    (name, version, url),
                    {
                        "name": name,
                        "version_hint": version,
                        "url": url,
                        "scope": scope,
                        "confidence": "url_hint",
                    },
                )
        for service in tracking_services(parsed):
            add_reference(
                tracking,
                (service, url, tag_name),
                {
                    "service": service,
                    "hostname": host,
                    "url": url,
                    "tag": tag_name,
                },
            )
        if page.scheme == "https" and parsed.scheme == "http":
            summary["mixed_content_references"] += 1
            append_bounded(
                mixed_content,
                {
                    "tag": tag_name,
                    "attribute": attribute,
                    "url": display_reference(parsed),
                    "hostname": origin_key(parsed)[1],
                },
            )

    for tag in elements:
        name = tag.name

        for attribute in sorted(tag.attrs):
            if attribute.lower() in EVENT_ATTRIBUTES:
                summary["event_handlers"] += 1
                append_bounded(
                    event_handlers,
                    {
                        "tag": name,
                        "attribute": attribute.lower(),
                    },
                )

        if (
            name == "meta"
            and str(tag.get("http-equiv") or "").strip().lower() == "refresh"
        ):
            entry = parse_meta_refresh(tag.get("content"), page, effective_base)
            summary["meta_refresh"] += 1
            if entry["status"] == "redirect" and entry["scope"] == "cross_origin":
                summary["cross_origin_meta_refresh"] += 1
            append_bounded(meta_refresh, entry)

        if name == "script":
            summary["script_tags"] += 1
            script_type = str(tag.get("type") or "").strip().lower()
            kind = (
                "module"
                if script_type == "module"
                else "classic"
                if script_type
                in (
                    "",
                    "text/javascript",
                    "application/javascript",
                    "text/ecmascript",
                    "application/ecmascript",
                )
                else "other"
            )

            if not tag.has_attr("src"):
                summary["inline_scripts"] += 1
                if kind in ("classic", "module"):
                    summary["inline_js_tags"] += 1
                    # Only literal references in inline classic/module script text.
                    # Reuse the threat-hunting URL redaction and classification.
                    for match in WEBSOCKET_LITERAL.finditer(
                        str(getattr(tag, "string", None) or "")
                    ):
                        for item, _ in parse_url(match.group()):
                            if item["type"] == "websocket":
                                add_reference(websockets, item["value"], item)
                append_bounded(
                    scripts,
                    {
                        "kind": "inline",
                        "script_type": kind,
                        "url": None,
                        "hostname": None,
                        "scope": None,
                        "integrity": "not_applicable",
                    },
                )
            else:
                source = parse_http_url(tag.get("src"), effective_base)

                if source is None:
                    append_bounded(
                        scripts,
                        {
                            "kind": "unsupported_reference",
                            "script_type": kind,
                            "url": None,
                            "hostname": None,
                            "scope": None,
                            "integrity": "not_applicable",
                        },
                    )
                else:
                    summary["external_script_references"] += 1
                    cross_origin = origin_key(source) != page_origin
                    if cross_origin:
                        summary["cross_origin_scripts"] += 1

                    declared = bool(str(tag.get("integrity") or "").strip())
                    if not declared:
                        summary["scripts_without_sri"] += 1

                    append_bounded(
                        scripts,
                        {
                            "kind": "external",
                            "script_type": kind,
                            "url": display_reference(source),
                            "hostname": origin_key(source)[1],
                            "scope": "cross_origin" if cross_origin else "same_origin",
                            "integrity": "declared" if declared else "not_declared",
                        },
                    )

        if name == "form":
            summary["forms"] += 1
            method = str(tag.get("method") or "get").strip().lower()
            if method not in ("get", "post", "dialog"):
                method = "get"

            raw_action = tag.get("action")
            action = (
                None
                if method == "dialog"
                else (
                    page
                    if not isinstance(raw_action, str) or not raw_action.strip()
                    else parse_http_url(raw_action, effective_base)
                )
            )

            if action is None:
                status = "dialog" if method == "dialog" else "unsupported_reference"
            elif action.scheme == "http":
                status = "http"
                summary["http_forms"] += 1
            else:
                status = "https"

            if action is not None:
                observe_host(action, "form")
                if origin_key(action) != page_origin:
                    summary["cross_origin_forms"] += 1

            append_bounded(
                forms,
                {
                    "method": method.upper(),
                    "action": display_reference(action) if action else None,
                    "hostname": origin_key(action)[1] if action else None,
                    "status": status,
                    "cross_origin": (
                        origin_key(action) != page_origin if action else None
                    ),
                },
            )

        if name == "iframe":
            summary["iframe_tags"] += 1
            source = parse_http_url(tag.get("src"), effective_base)
            # srcdoc takes precedence over src; neither is loaded by this analysis.
            has_srcdoc = tag.has_attr("srcdoc")
            cross_origin = (
                not has_srcdoc
                and source is not None
                and origin_key(source) != page_origin
            )
            if cross_origin:
                summary["cross_origin_iframes"] += 1
            append_bounded(
                iframes,
                {
                    "kind": "srcdoc"
                    if has_srcdoc
                    else "url"
                    if source
                    else (
                        "unsupported_reference" if tag.has_attr("src") else "missing"
                    ),
                    "url": display_reference(source)
                    if source and not has_srcdoc
                    else None,
                    "scope": "cross_origin"
                    if cross_origin
                    else "same_origin"
                    if source and not has_srcdoc
                    else None,
                    **iframe_attributes(tag),
                },
            )

        # Analyze resource references (anchors are not subresources).
        if name not in RESOURCE_ATTRIBUTES:
            continue
        if name == "link" and not is_resource_link(tag):
            continue
        if name == "input" and str(tag.get("type") or "").lower() != "image":
            continue

        for attribute in RESOURCE_ATTRIBUTES[name]:
            value = tag.get(attribute)
            candidates = srcset_candidates(value) if attribute == "srcset" else [value]
            for candidate in candidates:
                parsed = parse_http_url(candidate, effective_base)
                if parsed is not None:
                    observe_resource(parsed, tag, attribute)

    hosts = [
        {**item, "types": sorted(item["types"])}
        for item in sorted(
            external_hosts.values(),
            key=lambda item: (-item["references"], item["hostname"]),
        )
    ]
    summary["external_hosts"] = len(hosts)
    summary["dependencies"] = len(dependencies)
    summary["library_hints"] = len(libraries)
    summary["tracking_services"] = len({item["service"] for item in tracking.values()})
    summary["websocket_references"] = len(websockets)

    return {
        "page_url": display_reference(page),
        "summary": summary,
        "scripts": scripts,
        "external_hosts": hosts,
        "mixed_content": mixed_content,
        "forms": forms,
        "event_handlers": event_handlers,
        "meta_refresh": meta_refresh,
        "dependencies": list(dependencies.values()),
        "libraries": list(libraries.values()),
        "iframes": iframes,
        "tracking": list(tracking.values()),
        "websockets": list(websockets.values()),
        "truncated": truncated,
    }


def analyze_html(body, page_url):
    """Parse only the provided HTML, using the existing HTML dependency."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(body, "html.parser")
    return analyze_elements(soup.find_all(True), page_url)
