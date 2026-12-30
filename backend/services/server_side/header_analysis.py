from services.server_side.csp_analysis import (
    assess_csp,
    blocks_all,
    describe_csp,
    finding,
    frame_ancestors_restricted,
    parse_policies,
)
from services.server_side.response_insights import hsts_observations, values_for

SECURITY_HEADERS = {
    "Content-Security-Policy": "Restricts permitted content sources.",
    "Strict-Transport-Security": "Enforces HTTPS connections.",
    "X-Frame-Options": "Restricts iframe embedding.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing.",
    "Referrer-Policy": "Controls referrer information.",
    "Permissions-Policy": "Controls access to browser features.",
}

# SiteCheck's conservative recommended minimum, not a syntax requirement.
RECOMMENDED_HSTS_MAX_AGE = 31536000

REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}
PREFERRED_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def assess_hsts(headers, https):
    report = hsts_observations(headers, https)
    if not https:
        return "HSTS received over HTTP is not enforced.", [
            finding(
                "hsts_insecure_response",
                "HSTS received over HTTP",
                "Browsers only accept HSTS on secure responses.",
                "Send the HSTS header on HTTPS responses.",
            )
        ]
    if report["status"] == "invalid":
        return "Malformed or multiple HSTS fields.", [
            finding(
                "hsts_invalid",
                "HSTS requires review",
                "The header does not pass the HSTS syntax check or has multiple fields.",
                "Use one well-formed max-age directive.",
            )
        ]
    age = report["max_age"]
    if age is None:
        return "HSTS could not be validated.", [
            finding(
                "hsts_invalid",
                "HSTS requires review",
                "No valid max-age was found.",
                "Set a valid HSTS max-age on HTTPS responses.",
            )
        ]
    detail = f"max-age={age} seconds."
    if age == 0:
        return detail, [
            finding(
                "hsts_disabled",
                "HSTS disabled",
                "max-age=0 removes the cached HSTS policy.",
                "Enable HSTS if the host is intended to be HTTPS-only.",
            )
        ]
    if age < RECOMMENDED_HSTS_MAX_AGE:
        return detail, [
            finding(
                "hsts_short_max_age",
                "HSTS max-age is shorter than recommended",
                detail
                + " SiteCheck recommends at least one year for established HTTPS hosts.",
                "Increase max-age gradually after verifying HTTPS readiness.",
            )
        ]
    return (
        detail
        + " Meets SiteCheck's one-year baseline; preload is assessed separately.",
        [],
    )


def assess_referrer(values):
    # Browsers select the last recognized token in a comma-separated fallback list.
    tokens = [token.strip().lower() for value in values for token in value.split(",")]
    recognized = [token for token in tokens if token in REFERRER_POLICIES]
    if not recognized:
        return "No recognized Referrer-Policy token.", [
            finding(
                "referrer_invalid",
                "Referrer-Policy not recognized",
                "None of the response's policy tokens are recognized.",
                "Use a supported referrer policy.",
            )
        ]
    effective = recognized[-1]
    assessment = f"Effective policy: {effective}."
    if len(recognized) > 1:
        assessment += " Earlier recognized values are fallbacks."
    if any(token and token not in REFERRER_POLICIES for token in tokens):
        assessment += " Unrecognized tokens are ignored."
    if effective not in PREFERRED_REFERRER_POLICIES:
        return assessment, [
            finding(
                "referrer_permissive",
                "Referrer-Policy is less restrictive",
                assessment,
                "Consider strict-origin-when-cross-origin or a stricter policy.",
                "info",
            )
        ]
    return assessment, []


def analyze_headers(headers, *, https=True):
    results = []
    policies, duplicates = parse_policies(
        values_for(headers, "content-security-policy")
    )
    frame_ancestors = frame_ancestors_restricted(policies)
    enforced_framing = [
        p["frame-ancestors"] for p in policies if "frame-ancestors" in p
    ]
    deny_all_framing = any(blocks_all(s) for s in enforced_framing)

    for name, description in SECURITY_HEADERS.items():
        values = values_for(headers, name.lower())
        value = ", ".join(values) if any(values) else None
        status = "Present" if value else "Missing"
        assessment = None
        issues = []

        if name == "Content-Security-Policy":
            if value:
                issues = assess_csp(policies, duplicates)
                assessment = (
                    "Selected policy checks require review."
                    if issues
                    else "Selected CSP checks passed; not a complete policy or XSS audit."
                )
                if len(policies) > 1:
                    assessment += " Multiple enforced policies are considered together."
            elif any(values_for(headers, "content-security-policy-report-only")):
                assessment = "Only report-only CSP was observed; it does not enforce restrictions."
                issues = [
                    finding(
                        "csp_report_only",
                        "No enforced CSP (report-only observed)",
                        assessment,
                        "Deploy an enforced policy after testing.",
                    )
                ]

        elif name == "Strict-Transport-Security":
            if value:
                assessment, issues = assess_hsts(headers, https)
            elif not https:
                status = "Not applicable"
                assessment = "HSTS is only accepted on HTTPS responses; inspect the HTTPS entry separately."

        elif name == "X-Frame-Options":
            if not value and frame_ancestors:
                status = "Covered by CSP"
            elif value and value.upper().strip() not in ("DENY", "SAMEORIGIN"):
                status = "Review required"
            if enforced_framing:
                assessment = "Enforced frame-ancestors takes precedence over X-Frame-Options in modern browsers."
                if frame_ancestors:
                    assessment += (
                        " CSP denies framing or restricts it to the same origin."
                    )
                else:
                    assessment += " Review the CSP embedding allowlist; equivalence to DENY/SAMEORIGIN is not established."
                if value and value.upper().strip() in ("DENY", "SAMEORIGIN"):
                    if not frame_ancestors or (
                        value.upper().strip() == "DENY" and not deny_all_framing
                    ):
                        issues.append(
                            finding(
                                "xfo_csp_precedence",
                                "CSP may allow framing despite X-Frame-Options",
                                assessment,
                                "Align enforced frame-ancestors with intended framing restrictions.",
                            )
                        )

        elif name == "X-Content-Type-Options":
            if value and value.lower().strip() != "nosniff":
                status = "Review required"

        elif name == "Referrer-Policy" and value:
            assessment, issues = assess_referrer(values)

        elif name == "Permissions-Policy" and value:
            status = "Review required"

        if value and issues:
            status = "Review required"

        row = {
            "name": name,
            "value": value,
            "status": status,
            "description": description,
            "assessment": assessment,
            "findings": issues,
        }
        if name == "Content-Security-Policy":
            row["policies"] = describe_csp(
                values, values_for(headers, "content-security-policy-report-only")
            )
        results.append(row)

    return results


def summarize_headers(security_headers):
    summary = {
        key: sum(item["status"] == status for item in security_headers)
        for key, status in (
            ("present", "Present"),
            ("missing", "Missing"),
            ("review", "Review required"),
            ("covered", "Covered by CSP"),
        )
    }
    not_applicable = sum(
        item["status"] == "Not applicable" for item in security_headers
    )
    if not_applicable:
        summary["not_applicable"] = not_applicable
    return summary
