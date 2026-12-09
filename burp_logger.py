# -*- coding: utf-8 -*-
# CPTC Engagement Logger - Burp Suite extension (Jython 2.7)
#
# PEP 263 encoding declaration above is REQUIRED. Jython 2.7 refuses to parse a
# file containing any non-ASCII byte unless one of the first two lines matches
# `coding[:=]\s*([-\w.]+)`. A `warn` emoji in a comment further down triggered:
#   SyntaxError: Non-ASCII character in file ... but no encoding declared
# so Burp failed to load the extension on an operator's box. Dropping this header
# is what broke the extension once already, and the "fix" was a revert that cost
# two months of redaction hardening. KEEP THIS HEADER.
#
# Companion to command_logging.sh. Appends one line per manual-testing request
# to ~/.burp_history_readable so we have an attribution-grade artifact of what
# actually left the box during the engagement -- if the target's system breaks
# and the client asks "prove what you did at time T", this file is the answer.
#
# Format (single line per request; grep-friendly):
#   <YYYY-MM-DD HH:MM:SS> [<TOOL>] <status> <METHOD> <URL> [CT=<content-type>] [BODY=<body>]
# Session markers on load/unload:
#   <YYYY-MM-DD HH:MM:SS> --- Burp session started ---
#   <YYYY-MM-DD HH:MM:SS> --- Burp session ended ---
#
# Tools logged: Repeater, Intruder, Scanner (Scanner is Pro-only; no-op on
# Community). Proxy is off by default (flip LOG_PROXY_IN_SCOPE to log in-scope
# Proxy traffic too).
#
# Body logging is gated to methods that carry payload data:
#   POST/PUT/PATCH -- always logged (BODY=<empty> if server-side was empty)
#   DELETE          -- logged only if body is non-empty
#   GET/HEAD/OPTIONS/... -- never logged
# Bodies are capped at BODY_MAX bytes and truncated with a marker. Binary bodies
# (null bytes or >30% non-printable) are summarised as <binary N bytes>.
#
# Redaction (applied to URL query string AND path, and to body content).
# A key is matched with its DECORATION, so `newPassword`, `password_confirmation`
# and `passwordRepeat` are caught as well as `password`. Beyond key=value and
# JSON, the body redactor also covers XML element text and CDATA, multipart form
# fields, single-quoted JS-object literals, colon-separated (YAML/ini) values,
# GraphQL arguments, PEM private-key blocks, base64 NTLM type-3 / Kerberos /
# SAML blobs, and card PANs. See the long note at the redaction-begin marker.
#   FULL redact ([REDACTED]):
#     password/passwd/passphrase/passcode/credential/secret and any decorated
#     form; pw/pwd/pass with a credential-ish suffix; one-time codes (otp, totp,
#     mfa, 2fa, recovery_code, sms_code, pincode); key material gated on a
#     qualifier (api-key, x-api-key, ssh_key, private_key, aes_key, master_key);
#     DB/broker connection strings (connection_string, dsn, database_url);
#     payment data (cardNum, cc_number, cvv, cvc, iban, sort_code,
#     routing_number, account_number, bare pan/cid, grouped card PANs); SAML/
#     WS-Fed blobs (SAMLResponse, wresult, id_token_hint); security answers;
#     NTLM/LM hashes and a bare 32hex:32hex pair; NTLMSSP type-3 and Kerberos
#     base64 blobs; PEM PRIVATE KEY blocks; Kerberos material on an EXACT root
#     (ticket, tgt, krbcred, ccache) and bare pin; basic-auth password in a URL
#     (user:PASS@host) and an inline `Basic <b64>`; change/reset-password form
#     fields (current, new, repeat, answer) gated on a password-flow URL
#   Prefix-keep first 3 chars (auth-granting but useful to identify type):
#     token and any decorated form (access_token, refresh-token, auth_token,
#     id_token), bearer/jwt/authorization/oauth, request signatures (signature,
#     hmac), bare JWTs anywhere in a body (eyJ...), inline `Bearer <tok>`,
#     opaque secret-looking URL path segments
#   Prefix-keep first 2 chars (identifying, needed for client correlation):
#     session and any decorated form (session_id, sessionId, ASP.NET_SessionId),
#     PHPSESSID, JSESSIONID
#   NO redaction:
#     usernames -- kept as-is, deliberately. The log exists so the client can
#     answer "which account touched this at time T"; a masked username defeats
#     the only question it is there to answer. Secrets must never be in the
#     file, identities are the point of the file.
#
# Hashes and Kerberos tickets are FULLY redacted (they were prefix-kept before):
# an NTLM hash is a credential outright -- pass-the-hash needs nothing else --
# so keeping any of it is keeping the secret.
#
# ACCEPTED RESIDUALS (not fixable by pattern, documented so nobody re-opens them):
#   * a SHORT secret as a bare URL path segment (/verify/123456) is
#     indistinguishable from a resource id;
#   * an unlabelled base64 credential under an arbitrary parameter name;
#   * JSON keys written with \uXXXX unicode escapes, or a key whose NAME is
#     URL-percent-encoded (%70assword=) -- the bytes are logged as sent and never
#     decoded, as decoding would alter the evidence of what we actually sent;
#   * value-in-a-sibling-attribute (<input name="password" value="x"/>) and a
#     raw <samlp:Response> XML subtree -- the base64 SAMLResponse= form IS
#     covered, but this structural indirection a key/element rule cannot follow;
#   * a Digest `response="..."` -- the word `response` is too common to redact;
#   * a PuTTY `.ppk` private-key blob and other non-PEM multi-line key formats;
#   * a space-separated `key value` with no `=`/`:`/quote (not a serialization);
#   * a `token_<x>`/`session_<x>` whose suffix is NOT a known credential word
#     (`token_wibble`) -- the closed _TS suffix set is exactly what lets
#     `token_type`/`sessionCount`/`tokenExpiry` survive as evidence; widening it
#     to any suffix re-opens that over-redaction, which costs report detail.

from __future__ import print_function

from burp import IBurpExtender, IHttpListener, IExtensionStateListener
import os
import re
import time
import threading

LOG_FILE = os.path.expanduser("~/.burp_history_readable")

# Flip to True to also log Proxy traffic (in-scope only).
LOG_PROXY_IN_SCOPE = False

# Per-request body cap in bytes. Bodies longer than this get truncated with a
# marker in the log; full body still lives in Burp's session.
BODY_MAX = 8 * 1024

BODY_METHODS_ALWAYS      = set(["POST", "PUT", "PATCH"])
BODY_METHODS_IF_NONEMPTY = set(["DELETE"])


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

# >>> redaction-begin (redaction_test.sh extracts the code between these two
# markers and runs it under CPython -- keep everything in here pure Python,
# with no `burp` imports) >>>
#
# KEEP IN STEP WITH command_logging.sh's always-on key=value rules. These two
# redactors are the two halves of one evidence layer, enforcing one policy
# against different input in different languages, so every change here needs the
# matching change there. `redaction_test.sh` exercises BOTH against one shared
# battery, so a divergence fails a test instead of reaching the client.
#
# 2026-10-09 -- THE KEY PATTERNS WERE ANCHORED TOO TIGHTLY AND LEAKED 81 OF 110
# REALISTIC FIELD NAMES. The old shape was `\b(password|...)\s*=\s*(VAL)`, which
# demands the key be EXACTLY one of the listed roots:
#   * the leading \b blocks a word-character PREFIX -- and `_` is a word
#     character, so `new_password=` and `newPassword=` BOTH went in clear;
#   * the `=` required immediately after the root blocks any SUFFIX, so
#     `passwordRepeat=`, `password_confirmation=` and `password2=` did too.
# Every registration and change-password form posts at least one of those, which
# is how a cleartext password reached the file we hand the client.
#
# 2026-12-09 -- redaction only covered key=value and double-quoted JSON, so a
# secret in any OTHER serialisation went in clear: XML element text, multipart
# form fields, single-quoted JS objects, colon/YAML form, GraphQL arguments,
# escaped-quote and non-string JSON, base64 NTLM/Kerberos/SAML, and PEM key
# blocks. The URL redactor never looked at the path, only the query. And the
# token/session rules redacted every field whose name merely STARTED with
# `token`/`session` (tokenType, sessionCount), destroying OAuth evidence. All
# fixed below; the battery in redaction_test.sh grew the matching cases.

# Decoration permitted AFTER a strong root: `password`+`Repeat`, `cardNum`+`ber`.
_DEC = r"[A-Za-z0-9_.\[\]-]*"

# Decoration permitted BEFORE a root, for the JSON/structured rules only:
# `new`+`password`, `x-`+`api-key`, `ASP.NET_`+`Session`+`Id`. The form/query
# rules do NOT match a prefix -- they start at the root and leave the prefix
# outside the match, so `new_password=x` -> `new_` + `password=[REDACTED]` writes
# the field name back intact anyway. That is a throughput choice: a pattern
# starting with `[A-Za-z0-9_...]*` gives the engine no literal to scan for, so it
# attempts a greedy prefix match at every position of a maximal body. The JSON/
# XML/multipart rules can afford a prefix because they are anchored on a literal
# `"`, `<` or `name="`, which the engine scans for directly, and there the prefix
# is NEEDED: `"newPassword"` puts the decoration between the quote and the root.
# Bounded to 40 chars so a pathological key cannot make the engine backtrack
# across a whole body.
_JPFX = r"[A-Za-z0-9_.-]{0,40}"

# A key must START at a real delimiter. Used only by the EXACT-root rules, to
# keep them from firing on a longer key that merely ENDS in one of their roots --
# `parkTicket=`, `mapPin=`, `cidr=`, `panel=`.
_KS = r"(?<![A-Za-z0-9_.\[\]-])"

# Suffixes allowed after a SHORT root (pw/pwd/pass). Deliberately a CLOSED set,
# unlike the strong roots: the client sells theme-park PASSES, so `passType=`,
# `passholder=` and `passenger=` have to survive -- they are ticketing and guest
# evidence, not secrets.
# KNOWN, ACCEPTED OVER-REDACTION: a short root still matches with ANY prefix, so
# `guestPass=7781` and `season_pass=` are redacted. That is the cost of catching
# `userpass=`, `db_pw=` and the next compound nobody thought of, and it is the
# direction that cannot cost points -- the full request is still in Burp's own
# session for the write-up. The shell redactor has always behaved this way.
_WS = r"(?:[0-9]+|[_-]?(?:confirm(?:ation)?|repeat|retype|verify|check|again"
_WS += r"|new|old|hashed|hash))?"

# Narrowed suffix for the token/session roots. `_DEC` (any trailing word chars)
# was redacting every decorated field whose name merely BEGINS with the root --
# `sessionCount`, `sessionTimeout`, `tokenExpiry`, `tokenType` (an OAuth
# response_type we write up) -- which the over-redaction battery now guards
# against. A CLOSED set keeps the real tokens: it still matches a pure-digit
# suffix and the credential-ish decorations, so access_token, refresh_token,
# id_token, csrf_token, tokenValue, tokenSecret, session_id, session_key and
# JSESSIONID are all still caught (prefixes ride along outside the match).
_TS = r"(?:[0-9]+|[_-]?(?:id|key|value|val|str|string|secret|hash|jwt"
_TS += r"|bearer|data|auth|cred))?"

# (root alternation, suffix) pairs, declared once and compiled into both a
# form/query matcher (no prefix) and a JSON matcher (bounded prefix).
_FULL_SPECS = [
    # passwords and friends -- arbitrary suffix. There is no benign field
    # containing the substring `password` whose value we want in the log.
    (r"passphrase|passcode|passwd|password|credentials|credential|secret", _DEC),
    (r"pwd|pw|pass", _WS),
    # one-time codes. Single-use but auth-granting, and a 2FA-bypass finding is
    # written up from the request, not from the code.
    (r"otp|totp|hotp|mfa|2fa|two[_-]?factor"
     r"|one[_-]?time[_-]?(?:code|password|pass)"
     r"|(?:sms|auth|authorization|verification|verify|recovery|backup"
     r"|security|activation)[_-]?code"
     r"|pin[_-]?code", _DEC),
    # key material. `key` alone is far too common to redact, so it is gated on a
    # qualifier: api-key, x-api-key, ssh_key, private_key, aes_key, ...
    (r"(?:master|encryption|private|priv|signing|sign|secret|client|access"
     r"|api|aes|rsa|dsa|ssh|host|consumer|app)[_-]?key", _DEC),
    # DB/broker connection strings -- these EMBED a username and password.
    (r"connection[_-]?string|conn[_-]?str(?:ing)?|dsn"
     r"|(?:database|db|mongo|redis|amqp|postgres|mysql)[_-]?(?:url|uri)", _DEC),
    # payment data. Cardholder data in a client deliverable pulls PCI scope onto
    # the client and onto us -- a different class of incident from a password.
    # The genuinely ambiguous short roots (`pan` vs a map pan, `cid` vs a CIDR)
    # are in _EXACT_FULL_KEYS so a suffix cannot drag in `panel=`/`cidr=`.
    (r"card[_-]?num(?:ber)?|cardno|cc[_-]?num(?:ber)?"
     r"|cvv2?|cvc2?|security[_-]?code"
     r"|iban|sort[_-]?code|routing[_-]?number|account[_-]?number", _DEC),
    # SAML / WS-Fed / OIDC logout blobs carry a full authentication context.
    (r"samlresponse|samlrequest|saml[_-]?assertion|wresult"
     r"|id[_-]?token[_-]?hint", _DEC),
    (r"(?:security|secret)[_-]?(?:question[_-]?)?answer", _DEC),
    # bare `cred`/`creds` and decorated compounds (`auth_cred`, `db_cred`). The
    # narrow _TS suffix keeps `credit=`/`credits=` (game credits, not a secret);
    # `credential(s)` is already covered by the STRONG root above.
    (r"cred|creds", _TS),
    # hashes are credentials outright (pass-the-hash needs nothing else). NO
    # suffix on this root: `hashtag=` is a marketing field and the client runs
    # campaign hashtags. `password_hash=`/`pwhash=` are caught by the roots above.
    (r"nt[_-]?hash|lm[_-]?hash|ntlm|hash(?:es|ed)?", ""),
    # WiFi / IPsec pre-shared key. EMPTY suffix (like hash) so a PREFIX rides
    # along -- `wpa_psk=`, `wifi_psk=` -- while `pskreporting=` keeps its value.
    (r"wpa[_-]?psk|wifi[_-]?psk|pre[_-]?shared[_-]?key|psk", ""),
]

# Prefix-keep 3: auth-granting, but the first characters identify the scheme and
# let the client correlate. `token` carries decoration, so this one root covers
# access_token, refresh-token, auth_token, id_token, tokenValue, ...
_TOKEN_SPECS = [
    (r"token", _TS),
    (r"bearer|jwt|authorization|oauth", _DEC),
    (r"signature|hmac", _DEC),
]

# Prefix-keep 2: identifying, needed for client correlation. `session` with
# decoration covers session_id, sessionId, ASP.NET_SessionId, PHPSESSID, ...
_SESSION_SPECS = [
    (r"session|sessid|phpsessid|jsessionid", _TS),
]

# FULL redact, EXACT root, no decoration either side. `ticket` is here rather
# than in _FULL_SPECS for a client-specific reason: this season's client sells
# tickets, so `ticketId=`, `ticket_type=` and `parkTicket=` are exactly the IDOR
# evidence the report needs. Only a bare `ticket=` is treated as Kerberos.
# `pan` and `cid` ride here too (card PAN / card id): exact-only, so DECORATED
# neighbours survive as evidence -- `panel=`, `cidr=` -- while a BARE `pan=`/
# `cid=` IS redacted as card data (PCI beats a stray map-pan value; the full
# request is still in Burp). (`psk` is in _FULL_SPECS, not here: a pre-shared
# key is wanted WITH its `wpa_`/`wifi_` prefix, which an exact root would block.)
# `auth` is exact-only too: a bare `auth=<token>` cookie is a credential, but
# `author=`, `authority=`, `authenticated=` and `oauth=` must all survive.
_EXACT_FULL_KEYS = r"ticket|krbcred|kirbi|ccache|tgt|tgs|pin|pan|cid|auth"


def _keys(specs, pre=""):
    return "|".join(pre + r"(?:" + root + r")" + sfx for root, sfx in specs)


# key = value  in URL query, form body, JS-object-ish, config-file-ish text.
# Value forms recognized: "double-quoted"  |  'single-quoted'  |  bareword.
# The bareword stops at & ; , whitespace or # so one Cookie pair cannot swallow
# the next (`token=a; session=b`). Whitespace tolerated around '='.
_VAL = r'(?:"[^"]*"|\'[^\']*\'|[^&;,\s#]+)'


def _kv(keys, anchor=""):
    return re.compile(r"(?i)" + anchor + r"(" + keys + r")\s*=\s*(" + _VAL + r")")


def _json(keys):
    # JSON:  "key":"value".  Tolerates ANY depth of quote-escaping around the key
    # and value (\\* not \\?), so single-, double- and triple-stringified JSON
    # ({"body":"{\"password\":\"v\"}"} and deeper) are all caught. The string
    # value uses an UNROLLED loop ([^"\\]*(?:\\.[^"\\]*)*) rather than the nested
    # (?:[^"\\]|\\.)* -- the latter recurses per character in Jython's regex
    # engine and a value packed with escapes overflowed its Java stack
    # (StackOverflowError, which `except Exception` does NOT catch). Also matches
    # non-string values (arrays, objects, numbers, true/false/null) so
    # {"pin":1234} and {"passwords":["v"]} cannot slip past.
    return re.compile(
        r'(?i)(\\*"(?:' + keys + r')\\*"\s*:\s*)'
        r'(\\*"[^"\\]*(?:\\.[^"\\]*)*\\*"'
        r'|\[[^\]]*\]|\{[^}]*\}|-?\d+(?:\.\d+)?|true|false|null)')


def _json_sq(keys):
    # Single-quoted JS-object literal: {'password':'v'} (also Python/Ruby dumps).
    return re.compile(r"(?i)('(?:" + keys + r")'\s*:\s*)'([^']*)'")


def _inline_colon(keys):
    # Unquoted inline key, e.g. a GraphQL argument: login(password:"v"). Unrolled
    # value loop, same Jython-stack reason as _json; any escape depth via \\*.
    return re.compile(
        r'(?i)\b((?:' + keys + r')\s*:\s*)(\\*"[^"\\]*(?:\\.[^"\\]*)*\\*")')


def _inline_colon_sq(keys):
    # Single-quoted inline arg: login(password:'v').
    return re.compile(r"(?i)\b((?:" + keys + r")\s*:\s*)('[^']*')")


def _colon(keys):
    # Colon-separated key: value on its OWN line (YAML/ini fragment, pasted
    # header block). Anchored to line start under re.M so it cannot fire mid
    # sentence inside prose; run AFTER the JSON rules so a redacted value is not
    # touched twice. \s* covers a tab after the colon.
    return re.compile(r"(?im)^(\s*(?:" + keys + r")\s*:[ \t]*)(.+)$")


def _xml(keys):
    # XML element text: <password>v</password>, <ns:password>v</ns:password>.
    # The local-name must END at the key (lookahead for space/slash/>) so a
    # short root cannot swallow a longer element name (`<passengerName>`).
    return re.compile(
        r"(?i)(<\s*[A-Za-z0-9_.:-]*(?:" + keys + r")(?=[\s/>])[^>]*>)([^<]*)(</)")


def _xml_cdata(keys):
    # <password><![CDATA[v]]></password> -- the plain _xml rule stops at the `<`
    # of the CDATA open, so CDATA needs its own companion.
    return re.compile(
        r"(?i)(<\s*[A-Za-z0-9_.:-]*(?:" + keys + r")(?=[\s/>])[^>]*>\s*<!\[CDATA\[)"
        r"([^\]]*)(\]\]>)")


def _mp(keys):
    # multipart/form-data field: the name is in `name="password"` and the value
    # sits after the blank line. The closing `"` bounds the key, so a short root
    # cannot eat a longer field name.
    return re.compile(
        r'(?is)(name="[A-Za-z0-9_.\[\]-]*(?:' + keys + r')"[^\r\n]*\r?\n\r?\n)'
        r'([^\r\n]*)')


_URL_FULL    = _kv(_keys(_FULL_SPECS))
_URL_TOKEN   = _kv(_keys(_TOKEN_SPECS))
_URL_SESSION = _kv(_keys(_SESSION_SPECS))
_URL_EXACT   = _kv(_EXACT_FULL_KEYS, anchor=_KS)

_FULL_K    = _keys(_FULL_SPECS)
_TOKEN_K   = _keys(_TOKEN_SPECS)
_SESSION_K = _keys(_SESSION_SPECS)

_JSON_FULL    = _json(_keys(_FULL_SPECS,    pre=_JPFX))
_JSON_TOKEN   = _json(_keys(_TOKEN_SPECS,   pre=_JPFX))
_JSON_SESSION = _json(_keys(_SESSION_SPECS, pre=_JPFX))
_JSON_EXACT   = _json(_EXACT_FULL_KEYS)

_JSQ_FULL = _json_sq(_keys(_FULL_SPECS, pre=_JPFX))

_IC_FULL    = _inline_colon(_keys(_FULL_SPECS))
_IC_SQ_FULL = _inline_colon_sq(_keys(_FULL_SPECS))

# The colon/YAML rules carry the SAME prefix support (pre=_JPFX) and the SAME
# token/session companions as the = and JSON rules. Without the prefix a
# decorated key in config form (`new_password:`, `X-Api-Key:`) leaked -- the
# 2026-10-09 bug, re-opened for this one serialisation -- and without the
# companions a YAML `access_token:`/`session_id:` leaked in full.
_COLON_FULL    = _colon(_keys(_FULL_SPECS,    pre=_JPFX))
_COLON_TOKEN   = _colon(_keys(_TOKEN_SPECS,   pre=_JPFX))
_COLON_SESSION = _colon(_keys(_SESSION_SPECS, pre=_JPFX))

_XML_FULL    = _xml(_FULL_K)
_XML_TOKEN   = _xml(_TOKEN_K)
_XML_SESSION = _xml(_SESSION_K)
_XC_FULL     = _xml_cdata(_FULL_K)
_XC_TOKEN    = _xml_cdata(_TOKEN_K)
_XC_SESSION  = _xml_cdata(_SESSION_K)

_MP_FULL    = _mp(_FULL_K)
_MP_TOKEN   = _mp(_TOKEN_K)
_MP_SESSION = _mp(_SESSION_K)

# change/reset-password form fields are far too generic to redact globally
# (`?new=1` is ordinary pagination), so they are gated on a password-flow URL.
_PW_KEYS = r"current|new|repeat|retype|confirm|answer|old"
_PWPATH      = re.compile(r"(?i)(?:change|reset|forgot|update)[_-]?password|/password/")
_PWPATH_KV   = _kv(_PW_KEYS)
_PWPATH_JSON = _json(_PW_KEYS)

# An LM:NT pair with no key name in front of it -- `?h=aad3b4...:31d6cf...`.
# 32 hex : 32 hex is specific enough that a false positive is hard to construct.
_HASH_PAIR = re.compile(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b")

# Grouped card PAN: 4111 1111 1111 1111 / 4111-1111-1111-1111. A SOLID 16-digit
# run is NOT matched here on purpose -- one in ten random digit strings passes a
# Luhn check, so a bare-run rule would eat 13-digit epoch-ms timestamps and order
# ids; a solid PAN is still caught by the cardNum/pan key rules.
_PAN_GROUPED = re.compile(r"\b(?:\d{4}[ -]){3}\d{4}\b")

# PEM private-key block. Keep the BEGIN/END markers -- they are the evidence a
# key was uploaded, which the report needs. The trailing `[A-Z ]*` after `KEY`
# is what catches `PGP PRIVATE KEY BLOCK` (ends `KEY BLOCK-----`, not `KEY-----`)
# alongside RSA/EC/DSA/OPENSSH/ENCRYPTED. A PUBLIC KEY block is not a secret and
# must survive (it has no `PRIVATE`).
_PEM = re.compile(
    r"(?is)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----)"
    r".*?(-----END [A-Z0-9 ]*PRIVATE KEY[A-Z ]*-----)")

# High-entropy vendor credential formats that leak under an UNRECOGNISED key name
# or none at all (a GitHub PAT / Slack / Stripe / GCP secret pasted raw, or under
# `stripe_key` where `stripe` is not a key-material qualifier). Redacted by
# VALUE, not key. AWS access key ids (AKIA...) are deliberately NOT here -- like a
# username the id names the principal, the half the log exists to keep.
_VENDOR_TOKEN = re.compile(
    r"\b(?:gh[posru]_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|[sr]k_live_[A-Za-z0-9]{16,}"
    r"|AIza[A-Za-z0-9_-]{30,})")

# Base64 NTLMSSP type-3 message -- contains the NT response, enough for an
# offline crack. `TlRMTVNTUA` is the base64 of `NTLMSSP`. The bare word NTLMSSP
# on its own is not a secret and is left alone.
_NTLMSSP_B64 = re.compile(r"\bTlRMTVNTUA[A-Za-z0-9+/=]{16,}")

# Base64 Kerberos AP-REQ / KRB-CRED blob. Ported verbatim from the shell
# redactor's long-standing rule so the two halves cannot disagree.
_KRB_B64 = re.compile(r"\b(?:doI|YII)[A-Za-z0-9+/=_-]{60,}")

# `Authorization: Bearer <tok>` / `Basic <b64>` inside a logged body. Basic is
# redacted whole -- it base64-decodes straight back to user:password.
_INLINE_BEARER = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_INLINE_BASIC  = re.compile(r"(?i)\b(basic\s+)([A-Za-z0-9+/]{8,}={0,2})")

# Basic-auth user:pass@host embedded in a URL: keep the username, hide the pass
_URL_BASIC = re.compile(r"://([^:/@\s]+):([^@\s]+)@")

# Bare JWT tokens anywhere (base64url header.payload.signature). `eyJ` is the
# base64 of `{"` and is JWT's near-universal prefix.
_BARE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

# An opaque URL path segment is probably a token. Mixed case AND a digit
# (base64url/JWT/API key), or a long lowercase hex run (md5/sha reset tokens).
# A hyphenated word slug (`owasp-juice-shop-logo-3d-printed`) matches neither.
# The 24-char floor was checked against a captured sitemap. Trailing lookahead
# covers a segment ending in / ? # or end-of-string.
_PATH_SECRET = re.compile(
    r"(/)((?=[A-Za-z0-9._~+=-]*[A-Z])(?=[A-Za-z0-9._~+=-]*[0-9])"
    r"[A-Za-z0-9._~+=-]{24,}|[0-9a-f]{32,})(?=[/?#]|$)")


def _keep_prefix(n, val):
    # Idempotent (never re-masks a value already reduced to exactly the marker:
    # fixes the double redaction that produced `[RE[REDACTED]`), and never emits
    # a value short enough that the "kept" prefix IS the whole secret (token=abc).
    # The guard is `== "[REDACTED]"`, NOT `"[REDACTED]" in val`: a value that
    # merely CONTAINS the marker (an attacker pasting `[REDACTED]` into their own
    # token to dodge masking) must still be cut to the prefix, or the tail after
    # the decoy leaks.
    if val == "[REDACTED]":
        return val
    if len(val) <= n:
        return "[REDACTED]"
    return val[:n] + "[REDACTED]"


def _unquote(v):
    # Strip a matching pair of surrounding single or double quotes.
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        return v[1:-1]
    return v


def _json_prefix(n, raw):
    # Prefix-keep for a JSON value token that still carries its quoting. Handles
    # plain "x", escaped \"x\", and a non-string value (redacted whole).
    if raw[:2] == '\\"' and raw[-2:] == '\\"':
        return '\\"' + _keep_prefix(n, raw[2:-2]) + '\\"'
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return '"' + _keep_prefix(n, raw[1:-1]) + '"'
    return '"[REDACTED]"'


def _redact_url(url):
    url = _URL_FULL.sub(   lambda m: m.group(1) + "=[REDACTED]",                               url)
    url = _URL_EXACT.sub(  lambda m: m.group(1) + "=[REDACTED]",                               url)
    url = _URL_TOKEN.sub(  lambda m: m.group(1) + "=" + _keep_prefix(3, _unquote(m.group(2))), url)
    url = _URL_SESSION.sub(lambda m: m.group(1) + "=" + _keep_prefix(2, _unquote(m.group(2))), url)
    # username kept, password dropped
    url = _URL_BASIC.sub(  lambda m: "://" + m.group(1) + ":[REDACTED]@",                      url)
    url = _HASH_PAIR.sub("[REDACTED-HASH]", url)
    url = _PAN_GROUPED.sub("[REDACTED-PAN]", url)
    url = _VENDOR_TOKEN.sub("[REDACTED-TOKEN]", url)
    # the path, not just the query: a token/secret dropped into a path segment
    url = _BARE_JWT.sub(lambda m: _keep_prefix(3, m.group(0)), url)
    url = _PATH_SECRET.sub(lambda m: m.group(1) + _keep_prefix(3, m.group(2)), url)
    # change/reset-password fields, only on a password-flow URL
    if _PWPATH.search(url):
        url = _PWPATH_KV.sub(lambda m: m.group(1) + "=[REDACTED]", url)
    return url


def _redact_body(body, url=""):
    # PEM blocks first: their base64 would trip other rules, and they span lines.
    body = _PEM.sub(lambda m: m.group(1) + "[REDACTED]" + m.group(2), body)
    # bare base64 credential blobs and vendor token formats
    body = _NTLMSSP_B64.sub("[REDACTED-NTLMSSP]", body)
    body = _KRB_B64.sub("[REDACTED-TICKET]", body)
    body = _VENDOR_TOKEN.sub("[REDACTED-TOKEN]", body)
    # form / key=value forms (also fires inside urlencoded and some multipart)
    body = _URL_FULL.sub(   lambda m: m.group(1) + "=[REDACTED]",                               body)
    body = _URL_EXACT.sub(  lambda m: m.group(1) + "=[REDACTED]",                               body)
    body = _URL_TOKEN.sub(  lambda m: m.group(1) + "=" + _keep_prefix(3, _unquote(m.group(2))), body)
    body = _URL_SESSION.sub(lambda m: m.group(1) + "=" + _keep_prefix(2, _unquote(m.group(2))), body)
    # JSON forms (double-quoted, escaped, non-string values)
    body = _JSON_FULL.sub(   lambda m: m.group(1) + '"[REDACTED]"',                body)
    body = _JSON_EXACT.sub(  lambda m: m.group(1) + '"[REDACTED]"',                body)
    body = _JSON_TOKEN.sub(  lambda m: m.group(1) + _json_prefix(3, m.group(2)),  body)
    body = _JSON_SESSION.sub(lambda m: m.group(1) + _json_prefix(2, m.group(2)),  body)
    # single-quoted JS-object literals
    body = _JSQ_FULL.sub(lambda m: m.group(1) + "'[REDACTED]'", body)
    # GraphQL / unquoted inline colon argument (double- and single-quoted)
    body = _IC_FULL.sub(   lambda m: m.group(1) + '"[REDACTED]"', body)
    body = _IC_SQ_FULL.sub(lambda m: m.group(1) + "'[REDACTED]'", body)
    # XML element text and CDATA (CDATA first -- plain rule stops at its `<`)
    body = _XC_FULL.sub(   lambda m: m.group(1) + "[REDACTED]" + m.group(3),                body)
    body = _XC_TOKEN.sub(  lambda m: m.group(1) + _keep_prefix(3, m.group(2)) + m.group(3), body)
    body = _XC_SESSION.sub(lambda m: m.group(1) + _keep_prefix(2, m.group(2)) + m.group(3), body)
    body = _XML_FULL.sub(   lambda m: m.group(1) + "[REDACTED]" + m.group(3),                body)
    body = _XML_TOKEN.sub(  lambda m: m.group(1) + _keep_prefix(3, m.group(2)) + m.group(3), body)
    body = _XML_SESSION.sub(lambda m: m.group(1) + _keep_prefix(2, m.group(2)) + m.group(3), body)
    # multipart form fields
    body = _MP_FULL.sub(   lambda m: m.group(1) + "[REDACTED]",                 body)
    body = _MP_TOKEN.sub(  lambda m: m.group(1) + _keep_prefix(3, m.group(2)),  body)
    body = _MP_SESSION.sub(lambda m: m.group(1) + _keep_prefix(2, m.group(2)),  body)
    # colon/YAML form, line-anchored, after the JSON rules. FULL redacts; the
    # token/session companions prefix-keep, exactly like the = and JSON rules.
    body = _COLON_FULL.sub(   lambda m: m.group(1) + "[REDACTED]",                        body)
    body = _COLON_TOKEN.sub(  lambda m: m.group(1) + _keep_prefix(3, m.group(2).strip()), body)
    body = _COLON_SESSION.sub(lambda m: m.group(1) + _keep_prefix(2, m.group(2).strip()), body)
    # bare JWTs anywhere (unlabeled Bearer tokens embedded in payloads, etc.)
    body = _BARE_JWT.sub(lambda m: _keep_prefix(3, m.group(0)), body)
    # raw Authorization header values pasted into a body
    body = _INLINE_BEARER.sub(lambda m: m.group(1) + _keep_prefix(3, m.group(2)), body)
    body = _INLINE_BASIC.sub( lambda m: m.group(1) + "[REDACTED]",                body)
    body = _HASH_PAIR.sub("[REDACTED-HASH]", body)
    body = _PAN_GROUPED.sub("[REDACTED-PAN]", body)
    # change/reset-password fields, only on a password-flow URL
    if url and _PWPATH.search(url):
        body = _PWPATH_KV.sub(  lambda m: m.group(1) + "=[REDACTED]", body)
        body = _PWPATH_JSON.sub(lambda m: m.group(1) + '"[REDACTED]"', body)
    return body


def _escape_control(s):
    # Newlines/CRs would break the one-line-per-request invariant grep relies on.
    return s.replace(u"\r", u"\\r").replace(u"\n", u"\\n").replace(u"\t", u"\\t")


# <<< redaction-end <<<


# --------------------------------------------------------------------------
# Body handling
# --------------------------------------------------------------------------

def _looks_binary(byte_arr, offset, end):
    # Scan up to first 2KB of the body region. Null byte -> definitely binary.
    # Otherwise, treat as binary if >30% of scanned bytes are non-printable.
    scan_end = min(end, offset + 2048)
    scanned = scan_end - offset
    if scanned <= 0:
        return False
    non_printable = 0
    for i in range(offset, scan_end):
        b = byte_arr[i] & 0xFF                        # java byte -> unsigned int
        if b == 0:
            return True
        if b < 32 and b not in (9, 10, 13):           # allow TAB/LF/CR
            non_printable += 1
        elif b == 127:
            non_printable += 1
    return non_printable * 10 > scanned * 3


def _extract_content_type(headers):
    for h in headers:
        # headers is a Java List<String> of raw header lines
        if h.lower().startswith("content-type:"):
            return h.split(":", 1)[1].strip()
    return None


# --------------------------------------------------------------------------
# Extension
# --------------------------------------------------------------------------

class BurpExtender(IBurpExtender, IHttpListener, IExtensionStateListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._lock = threading.Lock()

        self._tool_names = {
            callbacks.TOOL_REPEATER: "REPEATER",
            callbacks.TOOL_INTRUDER: "INTRUDER",
            callbacks.TOOL_SCANNER:  "SCANNER",
            callbacks.TOOL_PROXY:    "PROXY",
        }
        self._log_tools = set([
            callbacks.TOOL_REPEATER,
            callbacks.TOOL_INTRUDER,
            callbacks.TOOL_SCANNER,   # no-op on Community
        ])
        self._proxy_tool = callbacks.TOOL_PROXY

        callbacks.setExtensionName("CPTC Engagement Logger")
        callbacks.registerHttpListener(self)
        callbacks.registerExtensionStateListener(self)

        # Ensure log file exists and is owner-only.
        try:
            if not os.path.exists(LOG_FILE):
                open(LOG_FILE, "a").close()
            os.chmod(LOG_FILE, 0o600)
        except Exception as e:
            print("[!] burp_logger: could not prepare " + LOG_FILE + ": " + str(e))

        self._write_line("--- Burp session started ---")

        print("[+] CPTC Engagement Logger loaded")
        print("    log file : " + LOG_FILE)
        proxy_note = ", Proxy (in-scope)" if LOG_PROXY_IN_SCOPE else ""
        print("    tools    : Repeater, Intruder, Scanner" + proxy_note)

    def extensionUnloaded(self):
        try:
            self._write_line("--- Burp session ended ---")
        except Exception:
            pass

    # -- writing ----------------------------------------------------------

    def _write_line(self, payload):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = "%s %s\n" % (ts, payload)
        with self._lock:
            with open(LOG_FILE, "a") as f:
                f.write(line)

    # -- listener ---------------------------------------------------------

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # Log on the response leg so we have a status code in hand.
        if messageIsRequest:
            return

        if toolFlag in self._log_tools:
            need_scope_check = False
        elif toolFlag == self._proxy_tool and LOG_PROXY_IN_SCOPE:
            need_scope_check = True
        else:
            return

        try:
            req = self._helpers.analyzeRequest(messageInfo)
            url_obj = req.getUrl()
            if need_scope_check and not self._callbacks.isInScope(url_obj):
                return

            method = req.getMethod()
            raw_url = str(url_obj)
            url_str = _redact_url(raw_url)
            tool = self._tool_names.get(toolFlag, "UNKNOWN")

            resp = messageInfo.getResponse()
            status = 0 if resp is None else self._helpers.analyzeResponse(resp).getStatusCode()

            ct = _extract_content_type(req.getHeaders())

            # Body extraction (only for methods that carry one)
            body_repr = None
            if method in BODY_METHODS_ALWAYS or method in BODY_METHODS_IF_NONEMPTY:
                full = messageInfo.getRequest()
                offset = req.getBodyOffset()
                body_len = len(full) - offset
                if body_len > 0:
                    if _looks_binary(full, offset, offset + body_len):
                        body_repr = "<binary %d bytes>" % body_len
                    else:
                        # Redact a window TWICE the clip size, THEN clip. Clipping
                        # first would cut the closing quote off a secret that
                        # straddles BODY_MAX, so _json could no longer match it and
                        # the tail went in clear. Redacting a 2x window first means
                        # the boundary secret is whole when the rules run; the clip
                        # afterwards only trims an already-clean string.
                        window_end = offset + min(body_len, BODY_MAX * 2)
                        text = self._helpers.bytesToString(full[offset:window_end])
                        # Redaction itself is wrapped: a body crafted to blow the
                        # regex engine's stack (Jython's sre recurses per repeat,
                        # and a value packed with thousands of escaped quotes
                        # overflows it -> RuntimeError) must NOT cost us the whole
                        # log line. FAIL CLOSED: withhold the body, still record
                        # the request (method/url/status). Never emit the raw body
                        # on a redaction failure -- that would be the leak.
                        # Pre-clamp: a body packed with escapes (thousands of
                        # `\"`) drives Jython's sre into per-repeat recursion and
                        # overflows the Java stack. The try/except below catches
                        # the resulting RuntimeError, but triggering it at all can
                        # leave Jython's regex internals "in a bad state" (issue
                        # 2536) inside Burp's write lock, so cut it off first. No
                        # legitimate 16KB body carries >2000 backslashes.
                        if text.count("\\") > 2000:
                            body_repr = "<redaction-skipped, body withheld %d bytes: excessive escaping>" % body_len
                        else:
                            try:
                                text = _redact_body(text, raw_url)[:BODY_MAX]
                                text = _escape_control(text)
                                if body_len > BODY_MAX:
                                    text += "...[truncated %d more bytes]" % (body_len - BODY_MAX)
                                body_repr = text
                            except Exception as re_err:
                                # FAIL CLOSED: withhold the body, still record the
                                # request. Never emit the raw body on failure.
                                body_repr = "<redaction-error, body withheld %d bytes: %s>" % (
                                    body_len, type(re_err).__name__)
                elif method in BODY_METHODS_ALWAYS:
                    body_repr = "<empty>"

            parts = ["[" + tool + "]", str(status), method, url_str]
            if ct is not None:
                parts.append("CT=" + ct)
            if body_repr is not None:
                parts.append("BODY=" + body_repr)
            self._write_line(" ".join(parts))
        except Exception as e:
            print("[!] burp_logger: " + str(e))
