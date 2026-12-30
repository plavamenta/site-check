# Backend API maintenance (Phase 2)

The public API envelope and existing analysis endpoints are preserved. Outcome
classification lives with each analysis family (`services/*/outcomes.py`),
not in a string-based dispatcher. Provider adapters attach explicit internal
failure status and code with `mark_failure`; `respond` classifies and `wrap`
only serializes, removing the internal failure metadata. Do not infer a status
from diagnostic message text. Negative findings and genuine empty results are
not transport failures.

Provider JSON shape validation occurs before interpreting evidence. Malformed
responses should produce an explicit error or unavailable outcome, never
fabricated zeroes or a successful negative verdict. Existing partial results
and provider-specific evidence formats are preserved. Unexpected programming
errors are reported as generic HTTP 500, not mistaken for invalid user input.

API responses use a strict envelope (timezone-aware timestamp, boolean/null
cache flag, and terminal error invariant); selected reputation and network
payloads have explicit response models. Complex existing analysis payloads
remain extensible so this refactor does not silently remove evidence fields.

Every HTTP response receives a server-generated `X-Request-ID`. The application
logs JSON request-completion events with method, route template, status, duration
and request ID. Unexpected errors log the same ID, exception type and stack
locations, without exception arguments or raw target/query content. Uvicorn's
separate access log and its existing redaction configuration are unchanged.

The later phases still own pinned HTTP transport/redirects, deadlines and
cancellation, cache policy, frontend state consolidation and rate limiting.
