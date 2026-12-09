#!/bin/bash
# Command logging setup for CPTC engagements.
# Produces a timestamped, human-readable log of every interactive command at
# ~/.zsh_history_readable  ->  hand this over if the client asks for activity logs.
# Both zsh and bash interactive shells write to the same log.
#
# Each line: <time> (exit <code>) <command>
#   2026-07-07 22:05:01 (exit 0) nmap -sV 10.0.0.5
#
# POLICY: every SECRET is redacted; every USERNAME is kept in full.
#
# Redacted -> [REDACTED]:
#   passwords, NTLM/LM hashes, Kerberos keys and tickets, and web secrets
#   (Authorization/Cookie/X-API-Key headers, --cookie/--token/--api-token, HTTP
#   basic auth, and key=value secrets in query strings, POST bodies and JSON --
#   matched WITH their decoration, so passwordRepeat/newPassword/password2 count,
#   along with one-time codes, key material, DB connection strings, request
#   signatures and security answers) for known tools
#   (netexec/nxc, impacket, evil-winrm, smbclient, ldapsearch, hydra, sshpass,
#   curl -u, certipy, Rubeus-style /ticket:, user:pass@host, ...).
#
# NOT redacted: usernames, domains, hostnames and IPs. Keeping them is
# deliberate - the log's job is to let the client answer "which account touched
# this host at time T", and a masked username makes it useless for exactly the
# incident-response question it exists to answer. The secret is what must never
# be in the file; the identity is the point of the file.
#
# The command still RUNS unmodified; only the LOGGED text is scrubbed.
# This is best-effort pattern matching - see the redactor's notes.
#
# Usage:  bash command_logging.sh      (idempotent - safe to re-run)
# Then:   source ~/.zshrc  (or ~/.bashrc, or open a new shell)


# ---------------------------------------------------------------------------
# WHOSE HOME IS IT?  - duplicated from lib.sh ON PURPOSE
# ---------------------------------------------------------------------------
# This script is standalone: start.sh, all.sh and smol-all.sh all invoke it, and
# it must work without sourcing anything. Keep in step with cptc_user_home() in
# lib.sh.
#
# It writes into the OPERATOR's home. Under sudo, $HOME is /root, so everything
# below would configure root's account and the real user would get none of it -
# while the verification afterwards looked in the real home and reported it
# missing. The home is therefore derived from this script's own path: an operator
# clones the repo into their own home, so the path names them.
_cptc_script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cptc_user_home() {
    local dir u home
    dir="$_cptc_script_dir"
    if [[ $dir =~ ^/home/([^/]+)(/|$) ]]; then
        u="${BASH_REMATCH[1]}"
        home=$(getent passwd "$u" 2>/dev/null | cut -d: -f6)
        if [ -n "$home" ] && [ -d "$home" ]; then printf '%s\n' "$home"; return 0; fi
        if [ -d "/home/$u" ]; then printf '%s\n' "/home/$u"; return 0; fi
    fi
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        if [ -n "$home" ] && [ -d "$home" ]; then printf '%s\n' "$home"; return 0; fi
    fi
    printf '%s\n' "$HOME"
}
USER_HOME="${USER_HOME:-$(cptc_user_home)}"
CPTC_USER="$(stat -c %U "$USER_HOME" 2>/dev/null || id -un)"
own_user() {
    [ "$(id -u)" -eq 0 ] || return 0
    [ -n "${CPTC_USER:-}" ] || return 0
    chown -R "$CPTC_USER:" "$@" 2>/dev/null
    return 0
}

ZSHRC="$USER_HOME/.zshrc"
BASHRC="$USER_HOME/.bashrc"
MARKER="cptc engagement logging"
# 🔴 REDACTOR REVISION. Bump this on EVERY change to _emit_redactor.
#
# Until 2026-12-07 the install below was guarded only by $MARKER, so on any box
# that had already run this script a re-run printed "nothing to do" and exited.
# That made a redactor fix UNDELIVERABLE exactly where it mattered: the operator
# boxes already set up, whose ~/.zshrc kept the leaking copy for the rest of the
# engagement with nothing to indicate it. The 2026-12-07 audit fix would have
# reached no machine that had been through start.sh once.
#
# The block now carries its revision. A re-run with a NEWER revision backs the
# rc file up, removes the stale block and installs the current one.
REDACTOR_REV="2026-12-09"
REVMARK="cptc engagement logging rev $REDACTOR_REV"

# Remove an outdated logging block in place, keeping a timestamped backup.
cptc_strip_block() {
    local rc=$1
    cp "$rc" "$rc.cptc-bak-$(date +%Y%m%d-%H%M%S)"
    sed -i '/^# >>> cptc engagement logging >>>$/,/^# <<< cptc engagement logging <<<$/d' "$rc"
}

# Decide what to do with one rc file: "fresh", "update" or "current".
cptc_block_state() {
    local rc=$1
    grep -q "$REVMARK" "$rc" 2>/dev/null && { printf 'current\n'; return; }
    grep -q "$MARKER"  "$rc" 2>/dev/null && { printf 'update\n';  return; }
    printf 'fresh\n'
}

# --- warn about stale one-liners from an earlier version of this script ---
# (the old version appended an un-guarded preexec() + HISTFILESIZE line;
#  HISTFILESIZE is a bash var and does nothing in zsh, so history still rolled off)
if grep -q "zsh_history_readable" "$ZSHRC" 2>/dev/null && ! grep -q "$MARKER" "$ZSHRC" 2>/dev/null; then
    echo "[!] Found logging lines from an older version of this script in $ZSHRC."
    echo "    Remove the old 'preexec()' and 'HISTSIZE/HISTFILESIZE' lines to avoid"
    echo "    stacking duplicate hooks, then re-run this script."
    exit 1
fi

# --- the credential redactor, defined ONCE ---------------------------------
# This block is IDENTICAL for zsh and bash - only the hook wiring around it
# differs - and it used to be pasted into both rc blocks verbatim: ~120 lines,
# twice, in one file. That is exactly how a new redaction rule gets added to the
# zsh copy only, while the bash copy keeps writing that credential into the SAME
# log file, with nothing anywhere to warn you. Emitted from here into both.
_emit_redactor() {
cat <<'REDACTOR_EOF'
# Credential redaction: scrub passwords/hashes/keys from the LOGGED text only
# (the command still RUNS unmodified).
# USERNAMES ARE KEPT IN FULL - they are not masked at all. That is deliberate and
# is the whole point of the log: the client needs to answer "which account touched
# this host at time T", and a masked username defeats the only question the file
# exists to answer. See command_logging.sh's header, and the note at the bottom of
# this block. (This comment used to claim usernames were partially masked, which
# had not been true for some time.)
_cptc_tool() {                              # first real tool, skipping wrappers
    local cmd=$1 first rest
    while [ -n "$cmd" ]; do
        read -r first rest <<< "$cmd"
        case ${first##*/} in
            sudo|doas|proxychains|proxychains4|python|python2|python3|ruby|perl|env|time|stdbuf|nohup|*=*)
                cmd=$rest ;;
            *) printf '%s' "${first##*/}"; return ;;
        esac
    done
}
_cptc_redact() {
    local cmd=$1 tool prog
    tool=$(_cptc_tool "$cmd")
    # A flag value may be bare, '\x27quoted\x27' or "quoted" (\x27 = a single quote).
    #
    # 2026-12-07: the bare branch was [^[:space:]]+, which ATE THE CLOSING QUOTE of
    # a quoted argument, on 45 lines of one audit:
    #   -U "office.htb/jdoe%Hunter2!"  ->  -U "office.htb/jdoe%[REDACTED]
    # The secret went, the quote went with it, and the log line was left
    # syntactically broken - which matters, because the client is meant to be able
    # to replay these lines. Excluding quotes from the BARE branch costs nothing: a
    # secret never contains a quote that is not already its own delimiter, and the
    # two quoted branches still match a quoted secret whole.
    local V="(\x27[^\x27]*\x27|\"[^\"]*\"|[^[:space:]\x27\"]+)"
    # Same, but the bare branch may not START with '-', so a rule that redacts the
    # token after a flag cannot eat the NEXT FLAG when the value is absent
    # ('-p -x', 'ssh-keygen -p -P old'). Quoted values are still accepted, because
    # a quoted secret legitimately starts with the quote.
    local VNF="(\x27[^\x27]*\x27|\"[^\"]*\"|[^-[:space:]\x27\"][^[:space:]\x27\"]*)"
    # ---- key=value vocabulary, shared by the generic rules below -------------
    # KEEP IN STEP WITH burp_logger.py's _FULL_SPECS / _TOKEN_SPECS /
    # _SESSION_SPECS / _EXACT_FULL_KEYS. Same policy, different input shape.
    #
    # 2026-10-09: these rules used to list BARE roots - `(password|passwd|pwd|
    # pass|token|secret|api_key|apikey)=` - so a key with anything appended
    # logged in clear: `passwordRepeat=`, `password_confirmation=`, `password2=`.
    # A change-password or registration form posts one of those on every
    # submission. (Prefixes were already safe here, because these rules have no
    # left anchor and match the root mid-key: `newPassword=` matches at
    # `Password=` and the `new` is simply left outside the match. burp_logger.py
    # was anchored with \b and so failed on the PREFIX instead - the two halves
    # of one policy leaked on different inputs.) $DEC adds the suffix; the
    # families after $STRONG/$WEAK were missing from both redactors outright.
    local DEC="[A-Za-z0-9_.-]*"
    # value: bare up to & ; , / quote / space, or a quoted string. The ; and ,
    # terminators stop one Cookie/CSV pair swallowing the next (`token=a; sess=b`).
    local KV="=(\x27[^\x27]*\x27|\"[^\"]*\"|[^\&;,\x27\"[:space:]]+)"
    local STRONG="password|passwd|passphrase|passcode|credentials?|secret"
    # short roots take a CLOSED suffix set, not $DEC: the client sells theme-park
    # PASSES, so passType=/passholder=/passenger= must survive as ticketing
    # evidence. (A prefixed short root is still redacted - guestPass=, bypass= -
    # which is the accepted cost of catching userpass= and db_pw=.)
    local WEAK="pwd|pw|pass"
    local WSFX="([0-9]+|[_-]?(confirm(ation)?|repeat|retype|verify|check|again|new|old|hashed|hash))?"
    local CODES="otp|totp|hotp|mfa|2fa|two[_-]?factor|one[_-]?time[_-]?(code|password|pass)|(sms|auth|authorization|verification|verify|recovery|backup|security|activation)[_-]?code|pin[_-]?code"
    # `key` alone is far too common to redact, so it is gated on a qualifier
    local KEYMAT="(master|encryption|private|priv|signing|sign|secret|client|access|api|aes|rsa|dsa|ssh|host|consumer|app)[_-]?key"
    # connection strings EMBED a username and password
    local CONNSTR="connection[_-]?string|conn[_-]?str(ing)?|dsn|(database|db|mongo|redis|amqp|postgres|mysql)[_-]?(url|uri)"
    local ANSWER="(security|secret)[_-]?(question[_-]?)?answer"
    # no suffix on the hash roots: `hashtag=` is a marketing field and the client
    # runs campaign hashtags. password_hash=/pwhash= are caught by $STRONG/$WEAK.
    local HASHK="nt[_-]?hash|lm[_-]?hash|ntlm|hash(es|ed)?"
    # payment data -- cardholder data in a deliverable pulls PCI scope. The
    # ambiguous short roots (pan vs a map pan, cid vs a cidr) go in $EXACTK so a
    # suffix cannot drag in panel=/cidr=.
    local PAYK="card[_-]?num(ber)?|cardno|cc[_-]?num(ber)?|cvv2?|cvc2?|security[_-]?code|iban|sort[_-]?code|routing[_-]?number|account[_-]?number"
    # SAML / WS-Fed / OIDC-logout blobs carry a full authentication context.
    local SAMLK="samlresponse|samlrequest|saml[_-]?assertion|wresult|id[_-]?token[_-]?hint"
    # WiFi / IPsec pre-shared key. Matched with a prefix (wpa_psk, wifi_psk) but
    # no suffix, so pskreporting= keeps its value.
    local PSKK="wpa[_-]?psk|wifi[_-]?psk|pre[_-]?shared[_-]?key|psk"
    # token/session take a NARROW suffix, not $DEC: $DEC redacted every field
    # whose name merely BEGINS with the root (sessionCount=, tokenType= -- an
    # OAuth response_type we write up). $TS keeps the real ones (access_token,
    # session_id, JSESSIONID) via a closed credential-ish suffix set. KEEP IN
    # STEP with burp_logger.py's _TS.
    local TS="([0-9]+|[_-]?(id|key|value|val|str|string|secret|hash|jwt|bearer|data))?"
    local TOKENK="bearer|jwt|authorization|oauth|signature|hmac"
    local SESSK="session|sessid|phpsessid|jsessionid"
    # EXACT roots only, delimiter-anchored: this season's client sells tickets,
    # so ticketId=/ticket_type=/parkTicket= are the IDOR evidence the report
    # needs. Only a bare ticket= is treated as Kerberos. Same for pin= vs mapPin=,
    # pan= vs a map pan, cid= vs a cidr.
    local EXACTK="ticket|krbcred|kirbi|ccache|tgt|tgs|pin|pan|cid|auth"

    # ---- flags whose VALUE is a secret, for ANY tool -------------------------
    # 2026-12-07: this list is now anchored on (^|[[:space:]]). It was not, and
    # `-password` therefore matched the TAIL of netexec's `-M change-password`:
    #   nxc ... -M change-password -o NEWPASS='...'
    # logged as
    #   nxc ... -M change-password [REDACTED] NEWPASS='...'
    # The rule destroyed the `-o` flag and left the new password in clear - the
    # worst possible trade, made silently. Anchor every flag alternation.
    #
    # Flags added 2026-12-07 after an audit of real AD/ADCS invocations, each of
    # which was logging its secret verbatim because the name was on no list:
    #   --hash        netexec's SINGULAR form (we only had -hashes/--hashes)
    #   -aes          certipy's form (we only had -aesKey/--aesKey)
    #   --pass        curl's key passphrase
    #   --key-pass    curl's key passphrase, long form
    #   -krbpass -krbhexpass   krbrelayx
    #   -newpass -newhashes    changepasswd.py (the NEW credential, which is the
    #                          one a report must never print)
    #   -computer-pass         addcomputer.py
    #   -passin -passout       openssl, incl. its pass:/env: prefix forms
    #   -pk                    jwt-tool signing key
    # Longest alternative first within a shared prefix.
    local SECFLAG="--password|-password|--passphrase|-passphrase|--passwd|-passwd"
    SECFLAG="$SECFLAG|--key-pass|-key-pass|--pass|--pw-nt-hash|--pw|-pw"
    SECFLAG="$SECFLAG|--hashes|-hashes|--hash|-newhashes|-nthashes|-nthash|-lmhash"
    SECFLAG="$SECFLAG|--aesKey|-aesKey|-aes|-krbhexpass|-krbpass|-newpass"
    SECFLAG="$SECFLAG|-computer-pass|--pfx-pass|-pfx-pass|--cert-pass|-cert-pass"
    SECFLAG="$SECFLAG|--passin|-passin|--passout|-passout|-pk"
    SECFLAG="$SECFLAG|--api-token|--auth-token|--bearer|--api-key|--apikey|--token|--http-token"
    SECFLAG="$SECFLAG|--ticket|-ticket|--tgt|--tgs|--krbcred"
    # always-on: unambiguous secret patterns, any tool
    prog="
      s/(^|[[:space:]])($SECFLAG)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g
      s/([[:alnum:]._\$\x27\"-]+:)(\x27[^\x27]*\x27|\"[^\"]*\")@([[:alnum:].:-]+)/\\1[REDACTED]@\\3/g
      s/([[:alnum:]._\$\x27\"-]+:)[^[:space:]\x27\"\/]+(@[[:alnum:].:-]+)/\\1[REDACTED]\\2/g
      s/(-U[[:space:]]*[^%[:space:]]+%)[^[:space:]\x27\"]+/\\1[REDACTED]/g
      s/(--http-auth[[:space:]=]+[^:[:space:]]+:)[^[:space:]\x27\"]+/\\1[REDACTED]/g
      s/(authorization:[[:space:]]*)[^\x27\"]*/\\1[REDACTED]/gI
      s/(cookie:[[:space:]]*)[^\x27\"]*/\\1[REDACTED]/gI
      s/((--cookie|--cookies)[[:space:]=]+)$V/\\1[REDACTED]/g
      s/(($STRONG)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($WEAK)$WSFX)$KV/\\1=[REDACTED]/gI
      s/(($CODES)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($KEYMAT)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($CONNSTR)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($PAYK)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($SAMLK)$DEC)$KV/\\1=[REDACTED]/gI
      s/($PSKK)$KV/\\1=[REDACTED]/gI
      s/(($ANSWER)$DEC)$KV/\\1=[REDACTED]/gI
      s/((cred|creds)$TS)$KV/\\1=[REDACTED]/gI
      s/($HASHK)$KV/\\1=[REDACTED]/gI
      s/((token)$TS)$KV/\\1=[REDACTED]/gI
      s/(($TOKENK)$DEC)$KV/\\1=[REDACTED]/gI
      s/(($SESSK)$TS)$KV/\\1=[REDACTED]/gI
      s/((^|[^A-Za-z0-9_.-])($EXACTK))$KV/\\1=[REDACTED]/gI
      s/(x-[a-z-]*(key|token):[[:space:]]*)[^\x27\"]*/\\1[REDACTED]/gI
      s/(\"[A-Za-z0-9_.-]{0,40}($STRONG|$CODES|$KEYMAT|$CONNSTR|$PAYK|$SAMLK|$ANSWER|$TOKENK)$DEC\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"/\\1\"[REDACTED]\"/gI
      s/(\"[A-Za-z0-9_.-]{0,40}(token|cred|creds|$SESSK)$TS\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"/\\1\"[REDACTED]\"/gI
      s/(\"[A-Za-z0-9_.-]{0,40}($WEAK)$WSFX\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"/\\1\"[REDACTED]\"/gI
      s/(\"($HASHK|$EXACTK)\"[[:space:]]*:[[:space:]]*)\"[^\"]*\"/\\1\"[REDACTED]\"/gI
      s/[0-9a-fA-F]{32}:[0-9a-fA-F]{32}/[REDACTED-HASH]/g
      s/\\bTlRMTVNTUA[A-Za-z0-9+\\/=]{16,}/[REDACTED-NTLMSSP]/g
      s/\\b([0-9]{4}[ -]){3}[0-9]{4}\\b/[REDACTED-PAN]/g
      s/\\b(gh[posru]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|[sr]k_live_[A-Za-z0-9]{16,}|AIza[A-Za-z0-9_-]{30,})/[REDACTED-TOKEN]/g
      s#(/(ticket|krbcred):)[^[:space:]]+#\\1[REDACTED]#g
      s/(doI|YII)[A-Za-z0-9+\/=_-]{60,}/[REDACTED-TICKET]/g
      s/((aws_secret_access_key|aws_session_token|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)[[:space:]]+)[^[:space:]]+/\\1[REDACTED]/g
    "
    # The two user:pass rules above widened their PRE-COLON character class to
    # include a quote (2026-12-07). They were [[:alnum:]._$-]+, and impacket's
    # machine-account form puts a quote immediately before the colon:
    #   psexec.py office.htb/\x27SVC01$\x27:Sntl003Pass!@10.10.11.76
    # so the class had nothing legal to match and the rule could not anchor. It
    # was present and assembled on all 28 impacket invocations in one audit and
    # fired on none of them. Every OTHER impacket credential form (-hashes :NT,
    # LM:NT, -aesKey, unquoted targets) already worked - this one character class
    # was the whole hole.
    #
    # The aws rule is always-on and matches a BARE POSITIONAL secret:
    #   aws configure set aws_secret_access_key wJalrXUtnFEMIK7MDENGbPxRfiCY
    # There is no flag to gate on, but the key names are unambiguous enough that
    # this is safe for any tool. aws_access_key_id is deliberately NOT redacted -
    # it identifies the principal, which is the half of the pair the log exists to
    # record (same reasoning as usernames, below).

    # ---- -p VALUE: DENY BY DEFAULT ------------------------------------------
    # 2026-12-07: this was an ALLOWLIST of ~25 tool names, and a tool missing from
    # it logged its password in clear with no warning anywhere. An audit of real
    # invocations found four more leaking - ldapdomaindump, rusthound-ce,
    # dnstool.py, gMSADumper.py - and the list had already been patched twice for
    # exactly this. An allowlist is the wrong default here: the cost of a miss is
    # a cleartext credential in the file we hand the client, and the cost of a
    # false positive is a redacted port number in a log whose full command is also
    # in the operator's shell history. So -p is now a SECRET unless the tool is
    # named below, where -p means something the report needs instead:
    #   a PORT        nmap scp ssh ldapsearch nc socat telnet ftp smbclient ...
    #   a PROXY       gobuster ffuf wfuzz feroxbuster
    #   a PARAMETER   sqlmap  (-p id)
    #   a PORT MAP    docker podman kubectl  (-p 8080:80)
    #   NO VALUE      ssh-keygen (-p = change passphrase), tar, find, grep, rsync
    # Adding a tool here is the dangerous direction - confirm its -p is genuinely
    # not a secret first. Removing one is always safe.
    local DENY_P=" nmap masscan rustscan naabu zmap unicornscan ssh ssh-keygen scp sftp rsync mosh telnet ftp tftp nc ncat netcat socat smbclient rpcclient nmblookup smbcacls smbget ldapsearch ldapmodify ldapadd ldapdelete ldapwhoami sqlmap ffuf wfuzz feroxbuster dirb dirsearch gobuster nikto whatweb nuclei httpx katana docker podman docker-compose kubectl helm redis-cli java javac git grep egrep fgrep rg ag tar unzip7 find xargs cp mv mkdir install ping ping6 traceroute tracepath tcpdump tshark hping3 curl wget chisel ss netstat lsof fuser snmpwalk snmpget onesixtyone responder "
    case "$DENY_P" in
      *" $tool "*) ;;
      *) prog="$prog
        s/(^|[[:space:]])(-p)([[:space:]]+|=)$VNF/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # The ATTACHED form - no space, no '=' - as in 'mysql -u root -ptoor'. This one
    # stays TOOL-GATED rather than deny-by-default, because '-p' immediately
    # followed by letters is how a great many unrelated long flags begin
    # (-parallel, -passive, -print) and redacting those would rewrite the flag
    # NAME out of the log while the generic rule above already covers the
    # separated form for the same tools. Anchored to start-or-whitespace followed
    # by a SINGLE dash so it cannot chew into '--password'.
    case " mysql mysqldump mysqladmin mariadb sshpass 7z 7za 7zr zip unzip netexec nxc crackmapexec cme evil-winrm evil-winrm.rb hydra medusa smbmap " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-p)[^[:space:]=-][^[:space:]\x27\"]*/\\1\\2[REDACTED]/g" ;;
    esac
    # -P: still an ALLOWLIST, and deliberately so. -P is a PASSWORD LIST FILE for
    # hydra and medusa - the path is not a secret, and redacting it deletes the one
    # detail the report's reproduction steps need ("which wordlist?") - a PORT for
    # scp, and 'show progress' for rsync. Only these tools take a secret there.
    #   gobuster    -P  basic-auth password
    #   ssh-keygen  -P  OLD passphrase, -N NEW passphrase (both were leaking)
    #   zip/7z      -P  archive password
    case " gobuster ssh-keygen zip unzip 7z 7za 7zr " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-P|-N)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # kerbrute's spray password is POSITIONAL, so there is no flag to key off:
    #   kerbrute passwordspray [flags] <userfile> <password>      -> LAST token
    #   kerbrute bruteuser     [flags] <password> <user>          -> SECOND-LAST
    # Both are gated on the tool AND the subcommand. A token starting with '-' is
    # skipped so 'kerbrute passwordspray -h' is not mangled.
    case " kerbrute " in
      *" $tool "*) prog="$prog
        s/(passwordspray.*[[:space:]])[^-[:space:]][^[:space:]]*[[:space:]]*\$/\\1[REDACTED]/
        s/(bruteuser.*[[:space:]])[^-[:space:]][^[:space:]]*([[:space:]]+[^[:space:]]+)[[:space:]]*\$/\\1[REDACTED]\\2/" ;;
    esac
    # gpp-decrypt's only argument IS the cpassword blob.
    case " gpp-decrypt " in
      *" $tool "*) prog="$prog
        s/(gpp-decrypt[[:space:]]+)$VNF/\\1[REDACTED]/" ;;
    esac
    # 'net rpc password <user> <NEWPASSWORD>' - the new password is positional, and
    # the -U rule above only covers the AUTHENTICATING one. Both were in the log,
    # one redacted and one not, on the same line.
    case " net " in
      *" $tool "*) prog="$prog
        s/(rpc[[:space:]]+password[[:space:]]+[^[:space:]]+[[:space:]]+)$VNF/\\1[REDACTED]/" ;;
    esac
    # 'bloodyAD ... set password <target> <NEWPASSWORD>' - same shape, same bug:
    # -p redacted the credential we authenticated with and left the one we set.
    case " bloodyAD bloodyad " in
      *" $tool "*) prog="$prog
        s/(set[[:space:]]+password[[:space:]]+[^[:space:]]+[[:space:]]+)$VNF/\\1[REDACTED]/" ;;
    esac
    # -w = LDAP bind password; -p on these tools is a PORT (denylisted above)
    case " ldapsearch ldapmodify ldapadd ldapdelete ldapwhoami ldappasswd " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-w)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # -H = NTLM hash (nxc/cme/evil-winrm); NOT smbmap/ldapsearch -H (=host)
    case " netexec nxc crackmapexec cme evil-winrm evil-winrm.rb " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-H)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # -K = evil-winrm's PRIVATE-KEY PASSPHRASE. Lowercase -k is the key FILE and
    # is a path, not a secret - leave it, the report needs it.
    case " evil-winrm evil-winrm.rb " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-K)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # dpapi.py -key is a DECRYPTED DPAPI MASTERKEY - real key material, not a
    # path. Gated on the tool because '-key <file>' is a path for plenty of others.
    case " dpapi.py dpapi impacket-dpapi " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-key)([[:space:]]+|=)$V/\\1\\2\\3[REDACTED]/g" ;;
    esac
    # hydra -C <user>:<pass>. hydra's -C is normally a FILE of colon-separated
    # pairs, and a path is not a secret, so this fires only when the value itself
    # contains a colon - which a wordlist path effectively never does.
    case " hydra medusa " in
      *" $tool "*) prog="$prog
        s/(^|[[:space:]])(-C)([[:space:]]+|=)([^:[:space:]\x27\"]+:)[^[:space:]\x27\"]+/\\1\\2\\3\\4[REDACTED]/g" ;;
    esac
    # -u user:pass (curl/wget); gated so docker -u 1000:1000 is left alone
    case " curl wget " in
      *" $tool "*) prog="$prog
        s/((-[[:alpha:]]*u|--user)[[:space:]=]+[^:[:space:]]+:)[^[:space:]\x27\"]+/\\1[REDACTED]/g" ;;
    esac
    # gated: impacket "domain/user:password" with no @host. The value class
    # excludes quotes for the same reason $V does - it was eating the closing
    # quote of "office.htb/jdoe:Hunter2!" and leaving the line unbalanced.
    case $tool in
      *.py|impacket-*) prog="$prog"'
        s#(/[[:alnum:]._$\x27"-]+:)[^[:space:]@\x27"]+#\1[REDACTED]#g
      ' ;;
    esac

    # NO USERNAME MASKING. Usernames, domains and hosts are kept verbatim - see
    # the policy note in this script's header. Every rule above targets only the
    # secret half of a pair, so "-u administrator -p hunter2" logs the account
    # in full and the password not at all.
    printf '%s\n' "$cmd" | sed -E "$prog"
}
REDACTOR_EOF
}

# --- install the logging block (guarded so re-running is a no-op) ---
_state=$(cptc_block_state "$ZSHRC")
if [ "$_state" = current ]; then
    echo "[=] Logging block in $ZSHRC is at rev $REDACTOR_REV (nothing to do)"
else
    [ "$_state" = update ] && cptc_strip_block "$ZSHRC" \
        && echo "[~] Replacing an OUTDATED logging block in $ZSHRC (backup kept)"
{
cat <<'EOF'

# >>> cptc engagement logging >>>
# cptc engagement logging rev 2026-12-09 -- bump REDACTOR_REV in command_logging.sh on any
# change to the redactor, or an already-configured box keeps the old one forever.
# Grow history so nothing rolls off mid-engagement. In zsh the on-disk cap is
# SAVEHIST (NOT HISTFILESIZE, which is bash-only); EXTENDED_HISTORY timestamps
# the native ~/.zsh_history and INC_APPEND_HISTORY flushes each command as it
# runs, so a crash or lost box still leaves a record.
export HISTSIZE=100000
export SAVEHIST=100000
setopt EXTENDED_HISTORY INC_APPEND_HISTORY

# Human-readable log with time and exit status for the client.
_cptc_log=~/.zsh_history_readable
typeset -g _cptc_cmd _cptc_ts

EOF
_emit_redactor
cat <<'EOF'

_cptc_preexec() {
    _cptc_cmd=$1
    _cptc_ts=$(date '+%Y-%m-%d %H:%M:%S')   # time the command was launched
}
_cptc_precmd() {
    local ret=$?                            # must be captured first
    [[ -n $_cptc_cmd ]] || return           # skip empty prompts / startup
    local safe=$(_cptc_redact "$_cptc_cmd") # scrub secrets before writing
    printf '%s (exit %d) %s\n' \
        "$_cptc_ts" "$ret" "$safe" >> "$_cptc_log"
    _cptc_cmd=
}
# add-zsh-hook APPENDS to the preexec/precmd hook arrays instead of replacing a
# distro's existing preexec()/precmd() (Kali/Debian define a precmd that sets the
# terminal title) -- so our logging coexists with the stock prompt.
autoload -Uz add-zsh-hook
add-zsh-hook preexec _cptc_preexec
add-zsh-hook precmd _cptc_precmd
# <<< cptc engagement logging <<<
EOF
} >> "$ZSHRC"
    echo "[+] Logging block (rev $REDACTOR_REV) installed in $ZSHRC"
fi

# --- install the same logging into bash (guarded so re-running is a no-op) ---
_state=$(cptc_block_state "$BASHRC")
if [ "$_state" = current ]; then
    echo "[=] Logging block in $BASHRC is at rev $REDACTOR_REV (nothing to do)"
else
    [ "$_state" = update ] && cptc_strip_block "$BASHRC" \
        && echo "[~] Replacing an OUTDATED logging block in $BASHRC (backup kept)"
{
cat <<'EOF'

# >>> cptc engagement logging >>>
# cptc engagement logging rev 2026-12-09 -- bump REDACTOR_REV in command_logging.sh on any
# change to the redactor, or an already-configured box keeps the old one forever.
# Grow history so nothing rolls off mid-engagement, and flush each command as it
# runs (histappend + PROMPT_COMMAND) so a crash still leaves a record.
export HISTSIZE=100000
export HISTFILESIZE=100000
export HISTTIMEFORMAT='%Y-%m-%d %H:%M:%S '
shopt -s histappend

# Human-readable log with time and exit status for the client.
# Reads bash's own history to get the exact line typed (full pipelines/&&),
# de-duped by history number. Time logged is when the command RETURNED.
_cptc_log=~/.zsh_history_readable
_cptc_last_hist=-1
_cptc_primed=          # bash loads ~/.bash_history AFTER .bashrc, so we can't
                       # seed at source time; seed on the first prompt instead

EOF
_emit_redactor
cat <<'EOF'
_cptc_precmd() {
    local ret=$? line num cmd
    line=$(HISTTIMEFORMAT= history 1)              # "  512  nmap -sV 10.0.0.5"
    num=${line%%[^ 0-9]*}; num=${num//[!0-9]/}     # leading history number
    if [[ -z $_cptc_primed ]]; then                # first prompt of the shell:
        _cptc_primed=1; _cptc_last_hist=${num:--1} # adopt pre-existing history,
        return                                     # don't log the prior session
    fi
    [[ -z $num || $num == "$_cptc_last_hist" ]] && return   # nothing new typed
    _cptc_last_hist=$num
    cmd=${line#*"$num"}; cmd=${cmd#"${cmd%%[![:space:]]*}"}  # strip num + ltrim
    cmd=$(_cptc_redact "$cmd")                               # scrub secrets before writing
    printf '%s (exit %d) %s\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$ret" "$cmd" >> "$_cptc_log"
}
# Keep our logger armed even if something reassigns PROMPT_COMMAND. Kali's stock
# .bashrc sets PROMPT_COMMAND="PROMPT_COMMAND=echo" (a newline-before-prompt hack)
# that drops any prepended hook after the first prompt. This DEBUG trap re-adds us
# before each interactive command if we've been knocked out -- cheap, distro-agnostic,
# and it only fires at the interactive prompt (functions/subshells don't inherit it).
_cptc_arm() {
    case "${PROMPT_COMMAND[*]}" in
        *_cptc_precmd*) ;;                                    # still armed
        *) PROMPT_COMMAND="_cptc_precmd${PROMPT_COMMAND:+; $PROMPT_COMMAND}" ;;
    esac
}
trap '_cptc_arm' DEBUG
_cptc_arm      # initial install (prepend so $? is captured before other hooks)
# <<< cptc engagement logging <<<
EOF
} >> "$BASHRC"
    echo "[+] Logging block (rev $REDACTOR_REV) installed in $BASHRC"
fi

# --- make sure the log file exists and is only readable by you ---
touch "$USER_HOME/.zsh_history_readable"
chmod 600 "$USER_HOME/.zsh_history_readable"
# If we got here as root (sudo run), hand the files back - otherwise the shell
# hooks cannot append to their own log and nothing is recorded.
own_user "$USER_HOME/.zsh_history_readable" "$ZSHRC" "$BASHRC"

echo "[+] Readable log: $USER_HOME/.zsh_history_readable (zsh + bash both write here)"
echo "[*] Run 'source $USER_HOME/.zshrc' (or ~/.bashrc, or open a new shell) to activate."
