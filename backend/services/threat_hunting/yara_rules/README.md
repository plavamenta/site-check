# Site/Check browser JavaScript ruleset v2.0

The canonical, standalone export is **`javascript_web_hunting.yar`**.
The backend loads this file from the current trusted local rule directory; the earlier
five-rule file is replaced, not loaded alongside it. The bundle includes 21 original
hunting rules (including tightened replacements of the five initial rules) and one
attributed community artifact signature.

## Coverage

| Category | Rules | What to investigate |
| --- | ---: | --- |
| Obfuscation | 1 | Immediate decoded dynamic-code execution references |
| Credential harvesting | 2 | Submit interception with password-field access and remote request references; messaging/webhook receivers with sensitive fields |
| Skimming | 1 | Card and verification-code references together with submission/value access and absolute network destination |
| Formjacking | 1 | Absolute form-action rewriting and resubmission |
| Session exposure | 2 | Direct client-readable cookie encoding and named authentication-token access with outbound references |
| Input collection and clipboard | 2 | Keyboard event buffering or clipboard reading with outbound references |
| Wallet and supply chain | 2 | Wallet request override with transaction references; exact published npm artifact marker |
| Browser hooking and message handling | 3 | Explicit network API overrides, WebSocket data evaluation, window-message data evaluation |
| Loader and redirect | 5 | Decoded script source, hidden remote iframe, decoded redirect, remote text/dynamic execution, decoded HTML insertion |
| Download delivery | 2 | Blob/object URL/download patterns and Windows command references in download context |
| Anti-analysis | 1 | Automation/debugger markers combined with dynamic script loading |

Review priority is an analyst triage recommendation, not an exploit severity,
probability, or verdict. All custom rules are heuristics. The signature is an exact
artifact marker, not a general malware-family classifier. YARA matches raw byte
patterns, including comments and documentation. Relative or absolute URLs are not
resolved by these rules. An absolute URL alone does not establish third-party
ownership, data transfer or cross-origin execution. The collection layer retains
script scope and provenance; use the existing AST, IOC, and reputation panels to
investigate matches.

Selected co-occurrence rules inspect up to the first 32 matched anchor positions
with a +/- 4 KiB window. This mitigates unrelated matches in bundles and bounds
rule loops. It can also miss separated evidence or later anchors. Other rules are
intentionally simple byte-pattern conditions. Obfuscated, dynamically constructed,
split, encoded or rewritten syntax may not match. No execution, deobfuscation,
taint tracking or confirmed compromise is implied.

## Source and attribution

The rule `MAL_JS_NPM_SupplyChain_Attack_Sep25` is adapted from Florian Roth's
[Signature-Base rule](https://github.com/Neo23x0/signature-base/blob/master/yara/mal_npm_supply_chain_sep25.yar)
(upstream identifier `f083233e-348a-5b7d-a128-181c543a279c`), licensed under the
[Detection Rule License (DRL) 1.1](https://github.com/Neo23x0/signature-base/blob/master/LICENSE).
The published marker is unchanged. Its size/type conditions are adapted to the
Site/Check 512 KiB JavaScript collection limit; the title, description,
classification and other Site/Check metadata are added for triage. Original
authorship and links remain in the rule, API match/catalog records, UI and exports.
The rule detects a marker associated with the [browser-oriented September 2025
npm supply-chain incident](https://www.paloaltonetworks.com/blog/cloud-security/npm-supply-chain-attack/).
It may miss rewritten or repackaged variants.

No other third-party rule collections are bundled. In particular, do not treat
older exploit-kit or endpoint-oriented rules as automatically applicable to
JavaScript loaded by a browser. External rules require individual license,
scope, compiler and false-positive review before inclusion.

## Validation

- The ruleset compiles with YARA-X, with no compiler warnings or errors.
- Regression fixtures exercise every rule using inert text, benign near-misses,
  UTF-16 byte evidence, maximum-size repetition, and distant bundle evidence.
- A development smoke check of 131 unique JavaScript files from installed frontend
  dependencies completed with no matches. This is not a representative benign
  corpus or a measured false-positive rate.
- No labeled malware corpus was used for this initial ruleset. Accuracy, recall,
  precision and family coverage remain unmeasured.

Evaluate the current bundle offline using the existing tooling from `backend/`:

```bash
python -m tools.evaluate_yara /path/to/labeled-dataset /path/to/manifest.csv > yara-evaluation.json
```

Use independently labeled and deduplicated benign and malicious samples (see the
project README for the manifest format). Keep samples private and never execute
them. Rule matching must be interpreted with coverage and context.
