# Security policy

SiteCheck is a personal project. Fixes are made on `main`; there are no maintained releases.

## Reporting a vulnerability

Please report it privately through [GitHub's private vulnerability reporting](https://github.com/plavamenta/site-check/security/advisories/new), not in a public issue. Include the affected commit, the steps to reproduce and what an attacker could gain. Do not include real API keys or third-party data.

Reports are handled on a best-effort basis.

## In scope

Weaknesses in SiteCheck itself, for example:

- reaching internal or non-public addresses through any analysis (SSRF);
- API keys leaving the backend, or appearing in responses, logs or exports;
- content from an analyzed site executing in the browser or in an exported report;
- another web page being able to use a locally running SiteCheck.

Findings that SiteCheck reports about other websites belong to the owners of those websites, not here.

## Known limitations

SiteCheck is meant to run locally. It has no authentication or rate limiting, its analysis workers are separate processes but not a sandbox, and it should not be exposed to the public internet as it is. The protections it does have are described under [Security settings](docs/setup.md#security-settings).
