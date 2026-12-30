// What each finding means: the risk, when it is not a problem, and how to fix it.
// Keyed by title so live findings and report findings get the same answer.
const e = (risk, fine, fix) => ({ risk, fine, fix })

const cookies = {
  'Secure flag is missing': e(
    'The browser also sends this cookie over plain HTTP, where anyone on the network path can read it.',
    'The cookie holds nothing sensitive (a language or theme preference), or the whole site is HTTPS-only with HSTS covering the cookie’s domain.',
    'Add the Secure attribute to the Set-Cookie header and serve the site over HTTPS.'),
  'Cookie is accessible to JavaScript': e(
    'Any script on the page, including injected or third-party code, can read the cookie. For a session cookie that means account takeover after an XSS.',
    'Scripts are meant to read it: a CSRF token in the double-submit pattern, consent choices, analytics or UI preferences.',
    'Add HttpOnly to session and authentication cookies. Keep it off only for cookies your own scripts must read.'),
  'SameSite policy is not explicitly set': e(
    'Whether the cookie is sent with cross-site requests depends on each browser’s default, which can leave room for cross-site request forgery.',
    'The cookie does not authenticate anyone, or state-changing requests are protected by CSRF tokens.',
    'Set SameSite=Lax (or Strict). Use SameSite=None; Secure only when cross-site use is required.'),
  'Invalid SameSite attribute': e(
    'Browsers ignore a value they do not recognize, so the intended cross-site restriction may not apply.',
    'Only if the browser default happens to be what was intended and the cookie is not sensitive.',
    'Use exactly Strict, Lax or None (None together with Secure).'),
  'SameSite=None requires Secure': e(
    'Current browsers reject this cookie, so cross-site logins, embeds or payments that depend on it can stop working.',
    'The cookie is unused. It is then safe to remove it.',
    'Add Secure and send the cookie over HTTPS, or change SameSite to Lax.'),
  'Cookie declares a Domain attribute': e(
    'Every subdomain receives the cookie, so one weak or taken-over subdomain can read or abuse it.',
    'Sharing across subdomains is intended (single sign-on) and all of those subdomains are equally trusted.',
    'Remove Domain to keep the cookie on the host that set it, or name the narrowest domain that works.'),
  'Partitioned cookie requires Secure': e(
    'Browsers reject a Partitioned cookie without Secure, so the embedded feature that needs it can break.',
    'The cookie is unused.',
    'Add Secure, or remove Partitioned if the cookie is not used in a cross-site embed.'),
  'Secure cookie issued over HTTP': e(
    'Browsers refuse Secure cookies from an HTTP response, and a network attacker can change that response.',
    'The HTTP response is only a redirect and nothing depends on this cookie there.',
    'Set the cookie from the HTTPS response, after redirecting HTTP to HTTPS.'),
  'Cookie Domain does not match response hostname': e(
    'The browser drops the cookie, so the feature that relies on it silently fails.',
    'The cookie is left over and nothing reads it.',
    'Remove Domain, or set it to a parent of the responding hostname.'),
  'Invalid cookie Path': e(
    'The browser falls back to a default path, so the cookie may be sent to more or fewer pages than intended.',
    'The default path already matches what the application needs.',
    'Use an absolute path starting with "/", usually Path=/.'),
  'Invalid Expires attribute': e(
    'The browser ignores the date, so the cookie may end with the browser session instead of when intended.',
    'A session cookie is what you want, or a valid Max-Age is also set.',
    'Send a valid HTTP date, or use Max-Age.'),
  'Invalid Max-Age attribute': e(
    'The browser ignores the value, so the cookie lifetime may be longer or shorter than intended.',
    'A valid Expires date already gives the intended lifetime.',
    'Set Max-Age to a whole number of seconds.'),
  'Duplicate security-relevant cookie attributes': e(
    'Only one of the repeated values takes effect, which may not be the stricter one.',
    'All repeated values are identical.',
    'Send each attribute once.'),
  'Some cookies could not be parsed': e(
    'These cookies were not assessed, so a problem in them would not be listed here.',
    'They are malformed test or legacy cookies that the application does not use.',
    'Inspect the Set-Cookie headers in the browser developer tools and correct their syntax.')
}

const headers = {
  'Missing Content Security Policy': e(
    'If the site has an injection flaw (XSS), the browser has no second line of defence that stops the injected script.',
    'The response is not a rendered page (an API, file download or redirect). On its own this is not a vulnerability.',
    'Start with Content-Security-Policy-Report-Only, fix what it reports, then enforce a policy such as default-src \'self\'.'),
  'No enforced CSP (report-only observed)': e(
    'A report-only policy records violations but blocks nothing.',
    'You are in the middle of rolling CSP out and are collecting reports.',
    'Once the reports are clean, send the same rules in Content-Security-Policy.'),
  'Missing Strict Transport Security': e(
    'A visitor’s first request can go over HTTP, where an attacker on the network can keep them off HTTPS.',
    'The domain is already on the browser HSTS preload list, or the host is only used over HTTP internally.',
    'Send Strict-Transport-Security: max-age=31536000 on HTTPS responses once every subresource works over HTTPS.'),
  'Missing X-Frame-Options': e(
    'Another site can load the page in an invisible frame and trick users into clicking (clickjacking).',
    'CSP frame-ancestors already restricts framing, or the page is meant to be embedded and has no actions to hijack.',
    'Add CSP frame-ancestors \'self\' (or X-Frame-Options: SAMEORIGIN).'),
  'Missing X-Content-Type-Options': e(
    'A browser may guess the content type and run an uploaded or mislabelled file as script.',
    'The site serves no user-supplied content and every response has a correct Content-Type.',
    'Add X-Content-Type-Options: nosniff.'),
  'Missing Referrer-Policy': e(
    'Page addresses may be shared with other sites more than you intend.',
    'Modern browsers already default to strict-origin-when-cross-origin, and URLs carry no secrets.',
    'Set Referrer-Policy: strict-origin-when-cross-origin.'),
  'Missing Permissions-Policy': e(
    'Scripts and embedded frames are not restricted from asking for camera, microphone, location and similar features.',
    'The page embeds no third-party content. Browsers still ask the user before granting these.',
    'Disable unused features, for example camera=(), microphone=(), geolocation=().'),
  'HSTS received over HTTP': e(
    'Browsers ignore HSTS on HTTP responses, so it protects nothing there.',
    'The same header is also sent on the HTTPS response.',
    'Send HSTS on HTTPS and redirect HTTP to HTTPS.'),
  'HSTS requires review': e(
    'A malformed or repeated HSTS header can be ignored, leaving no HTTPS enforcement.',
    'Another layer (the preload list) already enforces HTTPS for this host.',
    'Send exactly one header with a valid max-age, for example max-age=31536000.'),
  'HSTS disabled': e(
    'max-age=0 tells browsers to forget that the site requires HTTPS.',
    'You are deliberately removing HSTS before serving this host over HTTP.',
    'Set max-age=31536000 if the host should be HTTPS-only.'),
  'HSTS max-age is shorter than recommended': e(
    'The browser forgets the HTTPS requirement sooner, so returning visitors are exposed again.',
    'You are raising max-age step by step during rollout.',
    'Increase max-age to at least 31536000 (one year).'),
  'Referrer-Policy not recognized': e(
    'The browser ignores the header and uses its default.',
    'The browser default is what you want anyway.',
    'Use a supported value such as strict-origin-when-cross-origin.'),
  'Referrer-Policy is less restrictive': e(
    'Full page addresses, including paths, can reach other sites.',
    'Partners need the full referrer and your URLs contain nothing private.',
    'Use strict-origin-when-cross-origin or stricter.'),
  'CSP may allow framing despite X-Frame-Options': e(
    'Modern browsers follow CSP frame-ancestors over X-Frame-Options, so framing may be allowed more widely than X-Frame-Options suggests.',
    'The origins listed in frame-ancestors are meant to embed the page.',
    'Make frame-ancestors express the restriction you intend.'),

  'No recognizable enforced CSP directives': e(
    'The header is present but enforces nothing.',
    'It is a placeholder on a response that is not a rendered page.',
    'Send a policy with valid directives, starting with default-src.'),
  'CSP has no default-src fallback': e(
    'Resource types without their own directive are not restricted at all.',
    'Every fetch directive you care about is listed explicitly.',
    'Add default-src \'self\' (or \'none\') and add exceptions per directive.'),
  'CSP does not restrict script elements': e(
    'An injected <script> tag can load code from anywhere.',
    'The page accepts no user input and the policy is only used for other goals, such as framing.',
    'Add script-src with nonces or hashes, or a short list of hosts.'),
  'CSP does not restrict inline script attributes': e(
    'Injected event handlers such as onerror="…" can still run.',
    'The application cannot yet work without inline handlers and escapes all user content.',
    'Add script-src-attr \'none\' and move handlers into script files.'),
  'CSP permits unsafe-inline scripts': e(
    'Injected inline script runs, which removes most of the protection CSP gives against XSS.',
    'A nonce or hash is also present, so modern browsers ignore unsafe-inline (it is only a fallback).',
    'Replace unsafe-inline with per-response nonces or hashes.'),
  'CSP permits unsafe-eval': e(
    'Code built from strings can execute, which helps turn an injection into script execution.',
    'A framework or template library requires it and no user data reaches eval.',
    'Remove unsafe-eval and replace eval, new Function and string timers.'),
  'CSP uses broad script source lists': e(
    'Scripts from any host (or any HTTPS host) are allowed, so an attacker can load their own.',
    'strict-dynamic with a nonce is used and the broad entries are fallbacks for old browsers.',
    'List the exact script hosts, or switch to a nonce/hash-based policy.'),
  'CSP strict-dynamic has no nonce or hash': e(
    'Without a nonce or hash, no parser-inserted script is trusted, so the page may break or fall back to weaker rules.',
    'Scripts are authorized by another enforced policy on the same response.',
    'Add a nonce or hash for the trusted entry scripts.'),
  'CSP default-src uses broad sources': e(
    'Anything without its own directive can load from anywhere.',
    'All sensitive directives (script-src, object-src, frame-ancestors) are set separately.',
    'Make default-src narrow and allow exceptions per directive.'),
  'CSP does not deny object/embed resources': e(
    'Plugin content could be injected; current browsers block most plugins, so the risk is low.',
    'The application really embeds PDFs or objects.',
    'Add object-src \'none\'.'),
  'CSP permits unsafe-inline styles': e(
    'Injected CSS can restyle the page or leak data through selectors. This is much weaker than script injection.',
    'UI libraries set inline styles and no user content reaches style attributes.',
    'Move styles to files, or use nonces or hashes.'),
  'CSP uses unrestricted resource wildcards': e(
    'Data can be sent to or loaded from any host, which makes exfiltration after an injection easier.',
    'The site has to show images or media from arbitrary addresses.',
    'Replace * with the origins that are actually used.'),
  'CSP uses broad base-uri sources': e(
    'An injected <base> tag can redirect relative script and link addresses to another host.',
    'The application needs a changeable base address and escapes all user content.',
    'Set base-uri \'self\' or \'none\'.'),
  'CSP uses broad form-action sources': e(
    'An injected form can send what a user types to another host.',
    'Forms legitimately post to many external services.',
    'Set form-action to \'self\' plus the services you post to.'),
  'CSP uses broad frame-ancestors sources': e(
    'Any site can frame the page, which allows clickjacking.',
    'The page is a public widget meant to be embedded anywhere.',
    'Set frame-ancestors \'self\' or list the allowed origins.'),
  'CSP contains duplicate directives': e(
    'Only the first copy counts, so a stricter later copy is silently ignored.',
    'The copies are identical.',
    'Merge the copies into one directive.')
}

const redirects = {
  'HTTPS → HTTP redirect observed': e(
    'The visitor is moved from an encrypted to an unencrypted page, where traffic can be read or changed.',
    'Practically never for a public site.',
    'Change the redirect target to https://.'),
  'HTTPS-to-HTTP redirect observed': e(
    'A cross-origin request is sent on to an unencrypted address.',
    'Practically never for a public site.',
    'Change the redirect target to https://.'),
  'HTTP entry did not upgrade to HTTPS': e(
    'People who type the address without https:// stay on an unencrypted connection.',
    'The domain is HSTS-preloaded, so browsers never make the HTTP request.',
    'Return a 301 from every HTTP URL to the same HTTPS URL.'),
  'Redirect loop detected': e(
    'The page never loads for visitors who hit this path.',
    'The loop only happens for clients without cookies, such as this check.',
    'Fix the redirect rules so the chain ends at a page that answers 200.'),
  'Redirect destination blocked by Site/Check.': e(
    'The rest of the chain was not examined, so it is unknown where visitors end up.',
    'The destination is private or internal on purpose.',
    'Open the chain in a browser and confirm the destination is expected.'),
  'Other hostname redirect observed': e(
    'Visitors leave this hostname; an outdated or hijacked target would receive them.',
    'It is a normal move, such as apex to www or to a single sign-on host.',
    'Confirm that you control the destination hostname.')
}

const cors = {
  'Both sampled origins reflected with credentials enabled': e(
    'Any website could read responses in the name of a logged-in visitor, if the endpoint returns private data.',
    'The response is identical for everyone and contains nothing tied to a user.',
    'Compare Origin with a fixed allowlist and send credentials only for those origins.'),
  'Credentialed allowance for a sampled origin': e(
    'The tested outside origin may read responses with the visitor’s cookies.',
    'That origin is one you trust and deliberately listed.',
    'Keep a fixed allowlist of trusted origins for credentialed requests.'),
  'Both sampled origins reflected': e(
    'Any website can read this response without cookies.',
    'The resource is public: open data, fonts or a public API.',
    'If it should not be public, allow only known origins.'),
  'A sampled origin was allowed': e(
    'An outside origin can read this response.',
    'That origin is meant to have access.',
    'Check the allowlist and remove origins that do not need access.'),
  'Wildcard origin observed': e(
    'Any website can read this response without cookies.',
    'Public files and public APIs commonly do this on purpose.',
    'For non-public resources replace * with specific origins.'),
  'Wildcard combined with credentials': e(
    'Browsers reject this combination, so legitimate cross-origin calls fail. It suggests a misconfigured policy.',
    'No cross-origin client uses credentials.',
    'Remove the credentials header, or name the allowed origin instead of *.'),
  'Invalid or ambiguous allow-origin header': e(
    'Browsers refuse the response for cross-origin scripts, so integrations break.',
    'No other origin is supposed to read this resource.',
    'Send one header with a single origin, or remove it.'),
  'Null origin allowance advertised': e(
    'Sandboxed frames and local files use the origin "null", which an attacker can produce.',
    'The resource is public anyway.',
    'Remove "null" from the allowed origins.'),
  'Vary: Origin not observed consistently': e(
    'A shared cache can hand one origin’s CORS answer to another, causing failures or unintended access.',
    'The response is not cached by any shared cache or CDN.',
    'Add Vary: Origin when the allow-origin value depends on the request.'),
  'Test origins reached different final URLs': e(
    'The two samples cannot be compared, so reflection and caching behaviour are unknown.',
    'The server redirects by origin or region on purpose.',
    'Test the final URL directly.')
}

const other = {
  'security.txt needs maintenance': e(
    'A researcher who finds a flaw may not be able to reach you, or may rely on outdated details.',
    'Another current and published reporting channel exists.',
    'Update the Contact and Expires fields as described in RFC 9116.'),
  'SPF configuration': e(
    'Receiving servers may ignore SPF, which makes it easier to send mail that appears to come from your domain.',
    'The domain sends no mail and DMARC with p=reject already covers it.',
    'Publish exactly one SPF record with valid syntax; use "v=spf1 -all" if the domain sends no mail.'),
  'DMARC configuration': e(
    'Without a valid policy, spoofed mail using your domain is not rejected.',
    'The domain is new or unused and you are still preparing the policy.',
    'Publish one _dmarc TXT record, start with p=none, then move to quarantine or reject.'),
  'VPN indicator': e('The provider lists this address as a VPN exit, so it may not be the real hosting location.',
    'The address belongs to your own VPN or a known security service.', 'Nothing to fix unless the address should be a plain server.'),
  'PROXY indicator': e('The provider lists this address as a proxy, so traffic may be relayed and the origin hidden.',
    'The site sits behind a CDN or reverse proxy on purpose.', 'Confirm that the address is the infrastructure you expect.'),
  'TOR indicator': e('The provider associates the address with the Tor network, which some clients block.',
    'You intentionally run a Tor relay or service.', 'Confirm the assignment with the hosting provider.'),
  'RESIDENTIAL PROXY indicator': e('Residential proxy ranges are unusual for a public website and can indicate abuse of a home connection.',
    'The provider classification is outdated or wrong.', 'Verify who operates the address.'),
  'Cross-origin form actions': e(
    'What users type is sent to another origin.',
    'It is an intended service: a payment, newsletter or sign-in provider.',
    'Confirm each destination and add CSP form-action to restrict them.'),
  'HTTP forms': e(
    'Submitted data travels unencrypted and can be read or changed on the way.',
    'The form carries nothing personal, although HTTPS is still preferable.',
    'Change the form action to https://.'),
  'Mixed content references': e(
    'An HTTPS page asks for HTTP resources; browsers block or upgrade them, and unblocked ones can be tampered with.',
    'The reference is a plain link for navigation, not a loaded resource.',
    'Load every resource over https://.'),
  'Local network references observed': e(
    'Scripts mention internal hosts, which can reveal internal names or attempt to reach devices on a visitor’s network.',
    'They are development leftovers or examples that never run.',
    'Remove internal addresses from production scripts.'),
  'JavaScript API patterns observed': e(
    'Some APIs found (such as eval or storage access) are often involved in attacks, so they are worth a look.',
    'These are common in ordinary libraries; a pattern is not evidence of malicious behaviour.',
    'Review the listed scripts and confirm that each use is expected.'),
  'Obfuscation-related characteristics observed': e(
    'Hidden logic is harder to review and is sometimes used to disguise malicious code.',
    'Minified or bundled production code often looks like this.',
    'Compare the script with its source; investigate only code you cannot explain.'),
  'YARA rules matched': e(
    'A script matches a pattern associated with suspicious behaviour.',
    'Rules are heuristic and can match legitimate libraries.',
    'Open the matched script, check where it comes from and verify its hash.'),
  'Consolidated script evidence': e(
    'Several static observations point at the same scripts.',
    'The scripts are known libraries you included on purpose.',
    'Review those scripts and their origin.'),
  'Static script evidence': e(
    'Scripts contain patterns worth reviewing.',
    'The scripts are known libraries you included on purpose.',
    'Open Script Threat Hunting and check where each script comes from.')
}

const providerFindings = [
  [/flagged engines$|^Provider detections reported$/, e(
    'Some security vendors classify this target as malicious or suspicious, so browsers or mail filters may block it.',
    'One or two engines out of many, especially on a well-known domain, is often a false positive.',
    'Read the engine verdicts, check the site for injected content, then ask the vendor for a review.')],
  [/abuse reports$/, e(
    'Others reported abuse from this address, which can affect its reputation.',
    'The address is shared hosting or a CDN, where reports usually concern other customers, or the reports are old.',
    'Read the report dates and categories; if the server is yours, check it for compromise and request delisting.')],
  [/listed URLs$|^Listed malware-related URLs$/, e(
    'URLs on this host were listed for distributing malware.',
    'All entries are offline and old, or they belong to user content that has been removed.',
    'Remove the files, find how they got there and report the clean-up to URLhaus.')],
  [/flagged scans$|^Flagged public scans$/, e(
    'A public scan marked a page on this target as malicious.',
    'The scan is old or concerns content submitted by users that is already gone.',
    'Open the scan, confirm what was flagged and whether it still exists.')],
  [/matching IOC records$|^Matching IOC records$/, e(
    'The indicator appears in a threat intelligence feed.',
    'The record is old, has low confidence, or the address is shared infrastructure.',
    'Check the record’s date, malware family and confidence before acting.')]
]

const catalogue = { ...cookies, ...headers, ...redirects, ...cors, ...other }

const patterns = [
  [/^Invalid __(Host|Secure)- cookie configuration$/, e(
    'Browsers reject a cookie whose name promises a prefix but does not meet its rules.',
    'The cookie is unused.',
    '__Secure- needs Secure; __Host- also needs Path=/ and no Domain.')],
  [/^Software version disclosed in /, e(
    'An attacker can match the version against known vulnerabilities more quickly.',
    'The software is patched and the version tells nothing useful. Disclosure alone is not a vulnerability.',
    'Turn off version banners (for example server_tokens off) and keep the software updated.')],
  [/^TLS 1\.[01] accepted$/, e(
    'Old protocol versions have known weaknesses and fail compliance checks.',
    'A few legacy devices that cannot be upgraded must still connect, and that is a documented decision.',
    'Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3.')],
  [/^Content-Security-Policy requires review$/, e(
    'A policy exists, but how much it protects was not established.',
    'You have reviewed the policy and it has no unsafe-inline or wildcard script sources.',
    'Check the directive details in Server-Side Analysis.')],
  [/^Permissions-Policy requires review$/, e(
    'A policy exists, but it may still allow features the page does not need.',
    'The allowed features are ones the application uses.',
    'Disable every feature the page does not use.')],
  [/^X-Frame-Options requires review$/, e(
    'The value is not DENY or SAMEORIGIN, so browsers may ignore it and allow framing.',
    'CSP frame-ancestors already restricts framing.',
    'Use X-Frame-Options: DENY or SAMEORIGIN, or CSP frame-ancestors.')],
  [/^X-Content-Type-Options requires review$/, e(
    'Any value other than nosniff is ignored.',
    'No user-supplied files are served and content types are correct.',
    'Send exactly X-Content-Type-Options: nosniff.')],
  ...providerFindings
]

export function explainFinding(finding) {
  const title = String(finding?.title || '')
  const known = catalogue[title] || patterns.find(([pattern]) => pattern.test(title))?.[1]
  if (known) return known
  return {
    risk: finding?.potentialImpact || 'The effect of this observation was not assessed automatically.',
    fine: 'When the behaviour is intended and you have verified it.',
    fix: finding?.recommendation || 'Review the evidence and confirm that the behaviour is intended.'
  }
}

export const hasExplanation = title => Boolean(catalogue[title] || patterns.some(([pattern]) => pattern.test(title)))
