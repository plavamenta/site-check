// Site/Check browser JavaScript hunting ruleset v2.0
// Scan JavaScript bytes only. These are review signals, not malware verdicts.
// No imports, external variables, live network requests, or executable samples.
// Custom rules by Site/Check. The final rule declares its upstream attribution.
// Literal absolute URLs do NOT establish a cross-origin destination.
// Byte-pattern matching cannot establish data flow, execution or intent.
// Selected co-occurrence rules use a +/-4096-byte window around up to 32
// anchor occurrences. This reduces unrelated bundle matches, but may miss
// distant matches or patterns beyond the inspected anchor positions.

rule JS_Dynamic_Code_Decoding : javascript obfuscation heuristic {
    meta:
        title = "Immediate decoded dynamic code"
        description = "Dynamic code evaluation directly references a decoder. Review the surrounding source; packed legitimate scripts can also match."
        category = "obfuscation"
        classification = "heuristic"
        priority = "medium"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $exec_eval = /\beval\s*\(\s*(atob|decodeURIComponent|unescape|String\.fromCharCode|String\.fromCodePoint)\s*\(/ ascii wide
        $exec_function = /\bFunction\s*\(\s*(atob|decodeURIComponent|unescape|String\.fromCharCode|String\.fromCodePoint)\s*\(/ ascii wide
    condition:
        any of them
}

rule JS_Form_Input_Network : javascript credential_harvesting heuristic {
    meta:
        title = "Password form interception with network submission"
        description = "A password selector, submit listener, cancellation, value access and absolute network destination coexist. Review whether this is the intended authentication flow."
        category = "credential_harvesting"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $password1 = /input\s*\[\s*type\s*=\s*["']?password["']?\s*\]/ ascii wide nocase
        $password2 = /input\s*\[\s*name\s*=\s*["']?password["']?\s*\]/ ascii wide nocase
        $submit = /addEventListener\s*\(\s*["']submit["']/ ascii wide
        $cancel = "preventDefault(" ascii wide
        $read = /\.value\b/ ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_xhr = /\.open\s*\(\s*["']POST["']\s*,\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
    condition:
        $submit and for any i in (1..32) : (
            i <= #submit and
            any of ($password*) in (@submit[i] - 4096..@submit[i] + 4096) and
            $cancel in (@submit[i] - 4096..@submit[i] + 4096) and
            $read in (@submit[i] - 4096..@submit[i] + 4096) and
            any of ($send_*) in (@submit[i] - 4096..@submit[i] + 4096)
        )
}

rule JS_Payment_Fields_Network : javascript skimming heuristic {
    meta:
        title = "Payment field collection with network submission"
        description = "Card and verification-code selectors or names occur with form submission, value access and an absolute network destination. Compare with expected payment integration."
        category = "skimming"
        classification = "heuristic"
        priority = "high"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $card1 = "cardnumber" ascii wide nocase fullword
        $card2 = "card_number" ascii wide nocase fullword
        $card3 = "card-number" ascii wide nocase fullword
        $card4 = "cc-number" ascii wide nocase fullword
        $verify1 = "cvv" ascii wide fullword nocase
        $verify2 = "cvc" ascii wide fullword nocase
        $verify3 = "cc-csc" ascii wide fullword nocase
        $submit = /addEventListener\s*\(\s*["']submit["']/ ascii wide
        $read = /\.value\b/ ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_xhr = /\.open\s*\(\s*["']POST["']\s*,\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
    condition:
        $submit and for any i in (1..32) : (
            i <= #submit and
            any of ($card*) in (@submit[i] - 4096..@submit[i] + 4096) and
            any of ($verify*) in (@submit[i] - 4096..@submit[i] + 4096) and
            $read in (@submit[i] - 4096..@submit[i] + 4096) and
            any of ($send_*) in (@submit[i] - 4096..@submit[i] + 4096)
        )
}

rule JS_Dynamic_Script_Decoding : javascript loader heuristic {
    meta:
        title = "Decoded dynamic script source"
        description = "A script element is created, its source assigned from a decoder and a DOM attachment API is referenced. Verify resource provenance."
        category = "loader"
        classification = "heuristic"
        priority = "high"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $create = /createElement\s*\(\s*["']script["']/ ascii wide
        $source = /\.src\s*=\s*(atob|decodeURIComponent|String\.fromCharCode)\s*\(/ ascii wide
        $attach1 = "appendChild(" ascii wide
        $attach2 = "insertBefore(" ascii wide
    condition:
        $source and for any i in (1..32) : (
            i <= #source and
            $create in (@source[i] - 4096..@source[i] + 4096) and
            any of ($attach*) in (@source[i] - 4096..@source[i] + 4096)
        )
}

rule JS_Windows_Command_References : javascript download_delivery heuristic {
    meta:
        title = "Windows command references in browser download context"
        description = "Command and encoded-command markers coincide with a browser-generated download. This may be documentation or an authorized download utility; execution is not established."
        category = "download_delivery"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $shell1 = "powershell" ascii wide fullword nocase
        $shell2 = "pwsh" ascii wide fullword nocase
        $encoded = "encodedcommand" ascii wide fullword nocase
        $blob = /new\s+Blob\s*\(/ ascii wide
        $url = "createObjectURL(" ascii wide
        $download = /\.download\s*=/ ascii wide
    condition:
        any of ($shell*) and $encoded and $blob and $url and $download
}

rule JS_Cookie_Collection_Network : javascript session_exposure heuristic {
    meta:
        title = "Cookie access with encoded outbound data"
        description = "Client-readable cookie access, encoding and an absolute network destination coexist. HttpOnly cookies are not readable through this API."
        category = "session_exposure"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $cookie = /\bdocument\s*\.\s*cookie\b/ ascii wide
        $encode_cookie = /(encodeURIComponent|btoa)\s*\(\s*document\s*\.\s*cookie/ ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
        $send_xhr = /\.open\s*\(\s*["']POST["']\s*,\s*["'`]https?:\/\// ascii wide
    condition:
        $encode_cookie and for any i in (1..32) : (
            i <= #encode_cookie and
            $cookie in (@encode_cookie[i] - 4096..@encode_cookie[i] + 4096) and
            any of ($send_*) in (@encode_cookie[i] - 4096..@encode_cookie[i] + 4096)
        )
}

rule JS_Storage_Token_Network : javascript session_exposure heuristic {
    meta:
        title = "Named authentication token storage and outbound data"
        description = "Access to a named authentication token in browser storage coincides with serialization and an absolute request destination. Legitimate authentication code can match."
        category = "session_exposure"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $token = /(localStorage|sessionStorage)\s*\.\s*getItem\s*\(\s*["'](access_token|refresh_token|authToken|accessToken|refreshToken|id_token|jwt)["']/ ascii wide
        $serialize = "JSON.stringify(" ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
        $send_xhr = /\.open\s*\(\s*["']POST["']\s*,\s*["'`]https?:\/\// ascii wide
    condition:
        $token and for any i in (1..32) : (
            i <= #token and
            $serialize in (@token[i] - 4096..@token[i] + 4096) and
            any of ($send_*) in (@token[i] - 4096..@token[i] + 4096)
        )
}

rule JS_Keyboard_Event_Collection_Network : javascript input_collection heuristic {
    meta:
        title = "Keyboard event collection with outbound transfer references"
        description = "A keyboard event listener, event-key property access, buffering and absolute remote transport references coexist. Accessibility and diagnostic tools can match."
        category = "input_collection"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $listener = /addEventListener\s*\(\s*["'](keydown|keypress|keyup)["']/ ascii wide
        $key1 = /\.keyCode\b/ ascii wide
        $key2 = /\.key\b/ ascii wide
        $buffer = ".push(" ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
        $send_ws = /new\s+WebSocket\s*\(\s*["'`]wss?:\/\// ascii wide
    condition:
        $listener and for any i in (1..32) : (
            i <= #listener and
            any of ($key*) in (@listener[i] - 4096..@listener[i] + 4096) and
            $buffer in (@listener[i] - 4096..@listener[i] + 4096) and
            any of ($send_*) in (@listener[i] - 4096..@listener[i] + 4096)
        )
}

rule JS_Form_Action_Rewrite : javascript formjacking heuristic {
    meta:
        title = "Form action rewrite during submission"
        description = "A submit listener, submit cancellation and absolute form-action rewrite coexist. Verify the destination against the expected form workflow."
        category = "formjacking"
        classification = "heuristic"
        priority = "high"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $submit = /addEventListener\s*\(\s*["']submit["']/ ascii wide
        $cancel = "preventDefault(" ascii wide
        $rewrite1 = /\.action\s*=\s*["'`]https?:\/\// ascii wide
        $rewrite2 = /setAttribute\s*\(\s*["']action["']\s*,\s*["'`]https?:\/\// ascii wide
        $resubmit = /\.(submit|requestSubmit)\s*\(/ ascii wide
    condition:
        $submit and for any i in (1..32) : (
            i <= #submit and
            $cancel in (@submit[i] - 4096..@submit[i] + 4096) and
            any of ($rewrite*) in (@submit[i] - 4096..@submit[i] + 4096) and
            $resubmit in (@submit[i] - 4096..@submit[i] + 4096)
        )
}

rule JS_Clipboard_Read_Network : javascript clipboard heuristic {
    meta:
        title = "Clipboard reading with outbound serialization"
        description = "Clipboard text reading, serialization and an absolute network destination coexist. Review expected clipboard-sharing or paste functionality."
        category = "clipboard"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $read = /navigator\s*\.\s*clipboard\s*\.\s*readText\s*\(/ ascii wide
        $serialize = "JSON.stringify(" ascii wide
        $send_fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $send_beacon = /sendBeacon\s*\(\s*["'`]https?:\/\// ascii wide
        $send_xhr = /\.open\s*\(\s*["']POST["']\s*,\s*["'`]https?:\/\// ascii wide
    condition:
        $read and for any i in (1..32) : (
            i <= #read and
            $serialize in (@read[i] - 4096..@read[i] + 4096) and
            any of ($send_*) in (@read[i] - 4096..@read[i] + 4096)
        )
}

rule JS_Wallet_Provider_Request_Override : javascript supply_chain wallet heuristic {
    meta:
        title = "Wallet provider request override with transaction references"
        description = "Assignment to an Ethereum provider request API coincides with transaction methods and address replacement. Review wallet SDKs and any unexpected modification."
        category = "wallet"
        classification = "heuristic"
        priority = "high"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $override1 = /ethereum\s*\.\s*request\s*=\s*(async\s+|function\s*|\()/ ascii wide
        $override2 = /ethereum\s*\[\s*["']request["']\s*\]\s*=/ ascii wide
        $tx1 = "eth_sendTransaction" ascii wide fullword
        $tx2 = "eth_signTransaction" ascii wide fullword
        $rewrite = ".replace(" ascii wide
        $network1 = "XMLHttpRequest" ascii wide fullword
        $network2 = "window.fetch" ascii wide fullword
    condition:
        any of ($override*) and any of ($tx*) and $rewrite and any of ($network*)
}

rule JS_Network_API_Hooks_Sensitive_Data : javascript browser_hooking heuristic {
    meta:
        title = "Browser network API overrides with sensitive field names"
        description = "Explicit fetch and XMLHttpRequest prototype assignments coexist with sensitive-form field markers. Monitoring, instrumentation and security software may match."
        category = "browser_hooking"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $fetch = /\b(window|globalThis)\s*\.\s*fetch\s*=/ ascii wide
        $xhr = /XMLHttpRequest\s*\.\s*prototype\s*\.\s*(open|send)\s*=/ ascii wide
        $secret1 = "cardnumber" ascii wide nocase fullword
        $secret2 = "password" ascii wide fullword nocase
        $secret3 = "access_token" ascii wide fullword nocase
    condition:
        $xhr and for any i in (1..32) : (
            i <= #xhr and
            $fetch in (@xhr[i] - 4096..@xhr[i] + 4096) and
            any of ($secret*) in (@xhr[i] - 4096..@xhr[i] + 4096)
        )
}

rule JS_Hidden_Remote_Iframe : javascript loader heuristic {
    meta:
        title = "Hidden dynamically referenced iframe"
        description = "Iframe creation, absolute source assignment, hiding and DOM attachment coexist. Tracking, authentication and embedding services can match."
        category = "loader"
        classification = "heuristic"
        priority = "low"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $create = /createElement\s*\(\s*["']iframe["']/ ascii wide
        $src = /\.src\s*=\s*["'`]https?:\/\// ascii wide
        $hide1 = /\.style\s*\.\s*display\s*=\s*["']none["']/ ascii wide
        $hide2 = /\.style\s*\.\s*visibility\s*=\s*["']hidden["']/ ascii wide
        $attach1 = "appendChild(" ascii wide
        $attach2 = "insertBefore(" ascii wide
    condition:
        $create and for any i in (1..32) : (
            i <= #create and
            $src in (@create[i] - 4096..@create[i] + 4096) and
            any of ($hide*) in (@create[i] - 4096..@create[i] + 4096) and
            any of ($attach*) in (@create[i] - 4096..@create[i] + 4096)
        )
}

rule JS_Decoded_Location_Redirect : javascript redirect heuristic {
    meta:
        title = "Direct redirect through decoded target"
        description = "A location redirection sink directly references encoded target decoding. Inspect the intended destination; no redirect was followed."
        category = "redirect"
        classification = "heuristic"
        priority = "medium"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $replace = /\blocation\s*\.\s*(replace|assign)\s*\(\s*(atob|String\.fromCharCode)\s*\(/ ascii wide
        $href = /\blocation\s*\.\s*href\s*=\s*(atob|String\.fromCharCode)\s*\(/ ascii wide
    condition:
        any of them
}

rule JS_Decoded_Blob_Download : javascript download_delivery heuristic {
    meta:
        title = "Decoded content and generated download"
        description = "Decoding, Blob creation, object URL generation, a download attribute and a programmatic click coexist. Inspect file provenance; ordinary export functions can match."
        category = "download_delivery"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $decode = /\batob\s*\(/ ascii wide
        $blob = /new\s+Blob\s*\(/ ascii wide
        $url = "createObjectURL(" ascii wide
        $download = /\.download\s*=/ ascii wide
        $click = ".click(" ascii wide
    condition:
        all of them
}

rule JS_Remote_Text_Dynamic_Code : javascript loader heuristic {
    meta:
        title = "Remote text retrieval and dynamic evaluation"
        description = "An absolute fetch reference, response text extraction and direct dynamic evaluation coexist. Textual evidence does not show the response actually reaches evaluation."
        category = "loader"
        classification = "heuristic"
        priority = "high"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $fetch = /\bfetch\s*\(\s*["'`]https?:\/\// ascii wide
        $text = /\.text\s*\(\s*\)/ ascii wide
        $eval1 = /\beval\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\)/ ascii wide
        $eval2 = /\bFunction\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\)\s*\(/ ascii wide
    condition:
        $fetch and for any i in (1..32) : (
            i <= #fetch and
            $text in (@fetch[i] - 4096..@fetch[i] + 4096) and
            any of ($eval*) in (@fetch[i] - 4096..@fetch[i] + 4096)
        )
}

rule JS_WebSocket_Message_Dynamic_Code : javascript browser_hooking heuristic {
    meta:
        title = "WebSocket message data and dynamic code evaluation"
        description = "A WebSocket constructor and message handler coincide with direct evaluation of a data property. Review message origin and control; runtime association is not proven."
        category = "browser_hooking"
        classification = "heuristic"
        priority = "high"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $socket = /new\s+WebSocket\s*\(/ ascii wide
        $handler1 = /\.onmessage\s*=/ ascii wide
        $handler2 = /addEventListener\s*\(\s*["']message["']/ ascii wide
        $exec1 = /\beval\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\.data\s*\)/ ascii wide
        $exec2 = /\bFunction\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\.data\s*\)/ ascii wide
    condition:
        $socket and for any i in (1..32) : (
            i <= #socket and
            any of ($handler*) in (@socket[i] - 4096..@socket[i] + 4096) and
            any of ($exec*) in (@socket[i] - 4096..@socket[i] + 4096)
        )
}

rule JS_PostMessage_Dynamic_Code : javascript message_handling heuristic {
    meta:
        title = "Window message handling and dynamic code evaluation"
        description = "A window message listener and dynamic evaluation of message-shaped data coexist. Review origin validation and data flow; no execution is observed."
        category = "message_handling"
        classification = "heuristic"
        priority = "high"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $listener = /window\s*\.\s*addEventListener\s*\(\s*["']message["']/ ascii wide
        $exec1 = /\beval\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\.data\s*\)/ ascii wide
        $exec2 = /\bFunction\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$]*\.data\s*\)/ ascii wide
    condition:
        $listener and for any i in (1..32) : (
            i <= #listener and
            any of ($exec*) in (@listener[i] - 4096..@listener[i] + 4096)
        )
}

rule JS_Decoded_HTML_Insertion : javascript loader heuristic {
    meta:
        title = "Decoded HTML insertion with sensitive input references"
        description = "A decoded direct HTML insertion and password-input or payment-field markers coexist. Review injected content and origin; this is not proof of phishing."
        category = "loader"
        classification = "heuristic"
        priority = "medium"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $insert1 = /\.innerHTML\s*=\s*(atob|String\.fromCharCode)\s*\(/ ascii wide
        $insert2 = /insertAdjacentHTML\s*\(\s*["'](beforebegin|afterbegin|beforeend|afterend)["']\s*,\s*(atob|String\.fromCharCode)\s*\(/ ascii wide nocase
        $field1 = /input\s*\[\s*type\s*=\s*["']?password["']?\s*\]/ ascii wide nocase
        $field2 = "cc-number" ascii wide fullword nocase
        $field3 = "cardnumber" ascii wide fullword nocase
    condition:
        any of ($insert*) and any of ($field*)
}

rule JS_Sensitive_Input_ThirdParty_Collection : javascript credential_harvesting skimming heuristic {
    meta:
        title = "Sensitive fields and messaging/webhook receiver references"
        description = "Sensitive form-field access and a messaging or webhook endpoint marker coexist with a request API. Review the legitimacy of the recipient and any actual data submission."
        category = "credential_harvesting"
        classification = "heuristic"
        priority = "high"
        confidence = "medium"
        author = "Site/Check"
        version = "2.0"
    strings:
        $field1 = /input\s*\[\s*type\s*=\s*["']?password["']?\s*\]/ ascii wide nocase
        $field2 = "cardnumber" ascii wide fullword nocase
        $field3 = "cc-number" ascii wide fullword nocase
        $value = /\.value\b/ ascii wide
        $receiver1 = "https://api.telegram.org/bot" ascii wide nocase
        $receiver2 = "https://discord.com/api/webhooks/" ascii wide nocase
        $receiver3 = "https://discordapp.com/api/webhooks/" ascii wide nocase
        $request1 = /\bfetch\s*\(/ ascii wide
        $request2 = "XMLHttpRequest" ascii wide fullword
        $request3 = "sendBeacon(" ascii wide
    condition:
        any of ($field*) and $value and any of ($receiver*) and any of ($request*)
}

rule JS_Automation_Check_Conditional_Loader : javascript anti_analysis heuristic {
    meta:
        title = "Automation checks with dynamic script loading"
        description = "A browser automation indicator and anti-analysis marker occur with dynamically sourced script creation. Testing and fraud-prevention libraries can match."
        category = "anti_analysis"
        classification = "heuristic"
        priority = "low"
        confidence = "low"
        author = "Site/Check"
        version = "2.0"
    strings:
        $automation = "navigator.webdriver" ascii wide fullword
        $debugger = /\bdebugger\s*;/ ascii wide
        $create = /createElement\s*\(\s*["']script["']/ ascii wide
        $src = /\.src\s*=\s*["'`]https?:\/\// ascii wide
        $attach = "appendChild(" ascii wide
    condition:
        all of them
}

// Adapted from signature-base MAL_JS_NPM_SupplyChain_Attack_Sep25.
// Author: Florian Roth. DRL 1.1; license URL below.
// Upstream source and author attribution retained. Size/type exclusions were
// adapted to the already bounded JavaScript-only collection; marker unchanged.
// This is an exact artifact marker, not a general supply-chain detector.
rule MAL_JS_NPM_SupplyChain_Attack_Sep25 : javascript supply_chain signature {
    meta:
        title = "September 2025 npm crypto-stealer artifact marker"
        description = "Exact published JavaScript marker associated with September 2025 compromised npm packages. Check package provenance and hash; marker matches alone do not confirm compromise."
        author = "Florian Roth"
        category = "supply_chain"
        classification = "signature"
        priority = "high"
        confidence = "medium"
        reference = "https://github.com/Neo23x0/signature-base/blob/master/yara/mal_npm_supply_chain_sep25.yar"
        license = "DRL 1.1"
        license_url = "https://github.com/Neo23x0/signature-base/blob/master/LICENSE"
        upstream_id = "f083233e-348a-5b7d-a128-181c543a279c"
        version = "2.0"
    strings:
        $artifact = "const _0x112fa8=_0x180f;(function(_0x13c8b9" ascii
    condition:
        filesize <= 512KB and $artifact
}
