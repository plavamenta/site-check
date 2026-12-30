"""Conservative checks of enforced CSP response policies, not a browser emulator."""

import re

TRUST_SOURCE = re.compile(
    r"'(?:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/_-]+={0,2}'", re.IGNORECASE
)
BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


def finding(code, title, detail, recommendation, severity="warning"):
    return {
        "code": code,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
        "severity": severity,
    }


def normalize_source(source):
    lower = source.lower()
    return (
        lower
        if (
            lower.startswith("'")
            and not lower.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        )
        or re.fullmatch(r"[a-z][a-z0-9+.-]*:", lower)
        else source
    )


def parse_policies(values):
    """CSP is a comma-separated list of enforced policies; first directive wins."""
    policies, duplicates = [], False
    for value in values:
        for serialized in value.split(","):
            directives = {}
            for token in serialized.split(";"):
                parts = token.split()
                if not parts or not re.fullmatch(r"[a-zA-Z0-9-]+", parts[0]):
                    continue
                name = parts[0].lower()
                if name in directives:
                    duplicates = True
                    continue
                directives[name] = tuple(normalize_source(part) for part in parts[1:])
            if directives:
                policies.append(directives)
    return policies, duplicates


def effective_sources(policy, *fallback):
    for directive in fallback:
        if directive in policy:
            return policy[directive]
    return None


def has_trust_source(sources):
    return any(TRUST_SOURCE.fullmatch(source) for source in sources or ())


def unrestricted_inline(sources, *, script):
    if sources is None:
        return True
    return (
        "'unsafe-inline'" in sources
        and not has_trust_source(sources)
        and not (script and "'strict-dynamic'" in sources)
    )


def broad_sources(sources, *, script=False):
    if sources is None:
        return True
    if script and "'strict-dynamic'" in sources:
        # Modern CSP3 ignores host/scheme allowlists under strict-dynamic.
        # A missing trust anchor is reviewed separately.
        return False
    return bool(BROAD_SOURCES.intersection(sources))


def blocks_all(sources):
    # An empty source list is also deny-all. None means no applicable directive.
    return sources is not None and (not sources or set(sources) == {"'none'"})


def frame_ancestors_restricted(policies):
    return any(
        blocks_all(policy.get("frame-ancestors"))
        or policy.get("frame-ancestors") == ("'self'",)
        for policy in policies
    )


def assess_csp(policies, duplicates):
    issues = []
    if not policies:
        return [
            finding(
                "csp_empty",
                "No recognizable enforced CSP directives",
                "The CSP field did not contain a parseable directive.",
                "Configure an enforced Content-Security-Policy header.",
            )
        ]

    def check(condition, code, title, detail, recommendation, severity="warning"):
        if condition:
            issues.append(finding(code, title, detail, recommendation, severity))

    defaults = [p.get("default-src") for p in policies]
    scripts = [effective_sources(p, "script-src", "default-src") for p in policies]
    elements = [
        effective_sources(p, "script-src-elem", "script-src", "default-src")
        for p in policies
    ]
    attributes = [
        effective_sources(p, "script-src-attr", "script-src", "default-src")
        for p in policies
    ]
    objects = [effective_sources(p, "object-src", "default-src") for p in policies]

    check(
        all(s is None for s in defaults),
        "csp_missing_default",
        "CSP has no default-src fallback",
        "Unspecified fetch directives have no default source restriction.",
        "Define a restrictive default-src and add explicit exceptions.",
        "info",
    )
    check(
        all(s is None for s in elements),
        "csp_unrestricted_scripts",
        "CSP does not restrict script elements",
        "No script-src-elem, script-src or default-src applies to scripts.",
        "Restrict script sources, preferably using nonces or hashes.",
    )
    check(
        all(s is None for s in attributes) and not all(s is None for s in elements),
        "csp_unrestricted_script_attributes",
        "CSP does not restrict inline script attributes",
        "No script-src-attr, script-src or default-src controls inline event handlers.",
        "Restrict script attributes via script-src-attr or a script-src/default-src fallback.",
    )
    # One restrictive enforced policy can block behavior allowed by another.
    # Do not report a permissive token as effective if another policy blocks it.
    inline_kinds = [
        label
        for label, lists in (
            ("script elements", elements),
            ("script attributes", attributes),
        )
        if all(unrestricted_inline(s, script=True) for s in lists)
        and any(s is not None and "'unsafe-inline'" in s for s in lists)
    ]
    check(
        bool(inline_kinds),
        "csp_unsafe_inline",
        "CSP permits unsafe-inline scripts",
        "Unrestricted inline behavior is allowed for " + ", ".join(inline_kinds) + ".",
        "Remove unsafe-inline for scripts; use nonces or hashes instead.",
    )
    check(
        all(s is None or "'unsafe-eval'" in s for s in scripts)
        and any(s is not None and "'unsafe-eval'" in s for s in scripts),
        "csp_unsafe_eval",
        "CSP permits unsafe-eval",
        "The applicable script-src/default-src policies permit evaluation of strings as JavaScript.",
        "Remove unsafe-eval and avoid string-based JavaScript evaluation.",
    )
    check(
        all(broad_sources(s, script=True) for s in elements)
        and any(s is not None and broad_sources(s, script=True) for s in elements),
        "csp_broad_scripts",
        "CSP uses broad script source lists",
        "Applicable script source lists use a wildcard or broad scheme; review their combined allowlist.",
        "Replace broad script sources with narrowly scoped sources or a nonce/hash-based policy.",
    )
    check(
        any(
            s is not None and "'strict-dynamic'" in s and not has_trust_source(s)
            for s in elements
        ),
        "csp_strict_dynamic_without_anchor",
        "CSP strict-dynamic has no nonce or hash",
        "At least one script source list includes strict-dynamic without a syntax-matching trust anchor.",
        "Review how trusted scripts are authorized.",
        "info",
    )
    check(
        all(broad_sources(s) for s in defaults)
        and any(s is not None and broad_sources(s) for s in defaults),
        "csp_broad_default",
        "CSP default-src uses broad sources",
        "Unspecified fetch directives may inherit a wildcard or broad scheme source.",
        "Restrict default-src and declare necessary exceptions.",
        "info",
    )
    check(
        not any(blocks_all(s) for s in objects),
        "csp_object_src",
        "CSP does not deny object/embed resources",
        "The effective object-src/default-src is absent or permits sources.",
        "Set object-src 'none' unless the application requires embedded objects.",
        "info",
    )

    styles = [
        [effective_sources(p, specific, "style-src", "default-src") for p in policies]
        for specific in ("style-src-elem", "style-src-attr")
    ]
    check(
        any(
            all(unrestricted_inline(s, script=False) for s in lists)
            and any(s is not None and "'unsafe-inline'" in s for s in lists)
            for lists in styles
        ),
        "csp_unsafe_inline_style",
        "CSP permits unsafe-inline styles",
        "The applicable style policy allows unrestricted inline CSS.",
        "Prefer nonces, hashes or external styles where appropriate.",
        "info",
    )

    # Explicit wildcards in other fetch directives are review observations, not
    # evidence of script execution. Do not penalize wildcards in report endpoints.
    resource_fallbacks = {
        "connect-src": ("default-src",),
        "img-src": ("default-src",),
        "font-src": ("default-src",),
        "media-src": ("default-src",),
        "frame-src": ("child-src", "default-src"),
        "child-src": ("default-src",),
        "worker-src": ("child-src", "script-src", "default-src"),
        "manifest-src": ("default-src",),
    }
    wildcard_directives = [
        directive
        for directive, fallback in resource_fallbacks.items()
        if any("*" in policy.get(directive, ()) for policy in policies)
        and all(
            s is None or "*" in s
            for s in (effective_sources(p, directive, *fallback) for p in policies)
        )
    ]
    check(
        bool(wildcard_directives),
        "csp_other_wildcard",
        "CSP uses unrestricted resource wildcards",
        "Explicit wildcard observed in " + ", ".join(wildcard_directives) + ".",
        "Review which resource origins are needed.",
        "info",
    )
    for directive, purpose in (
        ("base-uri", "document base URLs"),
        ("form-action", "form submission destinations"),
        ("frame-ancestors", "embedding origins"),
    ):
        sources = [p.get(directive) for p in policies]
        check(
            all(broad_sources(s) for s in sources)
            and any(s is not None and broad_sources(s) for s in sources),
            "csp_broad_" + directive.replace("-", "_"),
            f"CSP uses broad {directive} sources",
            f"The sampled policies use broad sources for {purpose}.",
            f"Restrict {directive} to the origins needed by the application.",
        )
    check(
        duplicates,
        "csp_duplicate_directive",
        "CSP contains duplicate directives",
        "Only the first occurrence of a directive in each policy is used.",
        "Remove duplicate directives and verify the intended effective policy.",
        "info",
    )
    return issues


# The matrix describes each policy individually, not their combined intersection.
DIRECTIVES = {
    "default-src": ((), "Fallback for fetch directives."),
    "script-src": (
        ("default-src",),
        "JavaScript sources; element and attribute overrides may apply.",
    ),
    "script-src-elem": (("script-src", "default-src"), "Script elements."),
    "script-src-attr": (("script-src", "default-src"), "Inline event handlers."),
    "object-src": (("default-src",), "Object and embed resources."),
    "frame-ancestors": ((), "Origins allowed to embed this document."),
    "base-uri": ((), "Allowed document base URLs."),
    "form-action": ((), "Allowed form submission destinations."),
    "connect-src": (
        ("default-src",),
        "Script connections, including fetch and WebSockets.",
    ),
    "frame-src": (("child-src", "default-src"), "Nested browsing contexts."),
    "img-src": (("default-src",), "Image resources."),
    "style-src-elem": (("style-src", "default-src"), "Stylesheet elements."),
    "media-src": (("default-src",), "Audio and video resources."),
    "font-src": (("default-src",), "Font resources."),
}


def directive_details(policy, name, fallback, purpose):
    selected = next((key for key in (name, *fallback) if key in policy), None)
    sources = policy.get(selected)
    notes = [purpose]
    if sources is None:
        state = "not_restricted"
        notes.append("No applicable source directive in this policy.")
    elif blocks_all(sources):
        state = "deny_all"
        notes.append("Empty list or 'none' denies matching sources.")
    else:
        state = "source_list"
        script = name.startswith("script-src")
        if broad_sources(sources, script=script):
            state = "review"
            notes.append("Broad scheme or wildcard source.")
        if script and "'unsafe-inline'" in sources:
            if unrestricted_inline(sources, script=True):
                state = "review"
                notes.append("Unrestricted inline scripts allowed by this list.")
            else:
                notes.append(
                    "Modern CSP may ignore unsafe-inline when nonce/hash or strict-dynamic applies."
                )
        if name == "script-src" and "'unsafe-eval'" in sources:
            state = "review"
            notes.append("String-based JavaScript evaluation allowed.")
        if script and "'strict-dynamic'" in sources:
            if not has_trust_source(sources):
                state = "review"
                notes.append("strict-dynamic without a syntax-matching nonce/hash.")
            else:
                notes.append(
                    "strict-dynamic delegates trust from nonce/hash-authorized scripts."
                )
        if has_trust_source(sources):
            notes.append("Nonce/hash syntax observed; quality and usage not verified.")
        if name == "object-src":
            state = "review"
            notes.append("Prefer denying object/embed resources when not needed.")
    return {
        "directive": name,
        "effective_directive": selected,
        "state": state,
        "sources": [
            "'[nonce/hash redacted]'" if TRUST_SOURCE.fullmatch(s) else s[:300]
            for s in (sources or ())[:50]
        ],
        "sources_truncated": len(sources or ()) > 50,
        "detail": " ".join(notes),
    }


def describe_csp(enforced_values, report_only_values):
    groups = []
    for mode, values in (
        ("enforce", enforced_values),
        ("report_only", report_only_values),
    ):
        policies, duplicates = parse_policies(values)
        groups.append(
            {
                "mode": mode,
                "header_present": bool(values),
                "policy_count": len(policies),
                "duplicate_directives": duplicates,
                "policies": [
                    {
                        "directives": [
                            directive_details(p, n, f, d)
                            for n, (f, d) in DIRECTIVES.items()
                        ]
                    }
                    for p in policies[:20]
                ],
                "truncated": len(policies) > 20,
            }
        )
    return groups
