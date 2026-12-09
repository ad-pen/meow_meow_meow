#!/bin/bash
# redaction_test.sh - prove the engagement logs do not leak credentials.
#
# WHY THIS EXISTS
# The evidence layer has TWO redactors: the shell one in command_logging.sh and
# the Burp one in burp_logger.py. They enforce the same policy against different
# input, in different languages, and nothing cross-checked them - so they drifted.
# On 2026-10-05 a battery found seven installed tools whose `-p <password>` logged
# in clear, `mysql -u root -ptoor`, a positional kerbrute spray password, a bare
# `aws_secret_access_key`, and `user=admin&pass=hunter2` in a POST body (the Burp
# key list had `password` but not a bare `pass`). Each would have reached a file
# we hand the client. Per the KB, leaking client data was the single most common
# penalty of the CPTC 11 season.
#
# A redactor nobody tests is the same failure as a sha256 nobody computed: it
# looks like protection while protecting nothing.
#
# WHAT IT DOES
# Extracts the real shell redactor from command_logging.sh (the actual heredoc
# written into ~/.zshrc and ~/.bashrc), imports the real functions from
# burp_logger.py (the code between the redaction-begin/end markers), runs both
# against the batteries below, and fails if any known secret survives or any
# identity is destroyed. The Burp half runs under python3 AND, when the jar is
# present, under Jython 2.7 - the runtime Burp actually uses, where regex
# escaping can differ.
#
# RUN IT: after any change to either redactor, and as part of a rehearsal.
#   bash redaction_test.sh          # quiet unless something fails
#   bash redaction_test.sh -v       # show every case and its redacted form
#
# Exit 0 = clean. Exit 1 = a leak, an over-redaction, or a broken extraction.

set -u

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

ok()   { PASS=$((PASS+1)); [ "$VERBOSE" -eq 1 ] && echo -e "  ${GREEN}ok${NC}   $1"; return 0; }
bad()  { FAIL=$((FAIL+1)); echo -e "  ${RED}FAIL${NC} $1"; return 0; }

# ---------------------------------------------------------------------------
# Extract the shell redactor from the heredoc that command_logging.sh emits.
# ---------------------------------------------------------------------------
awk "/cat <<'REDACTOR_EOF'/{f=1;next} /^REDACTOR_EOF\$/{f=0} f" \
    "$SCRIPT_DIR/command_logging.sh" > "$TMP/redactor.sh"

if [ ! -s "$TMP/redactor.sh" ]; then
    echo -e "${RED}[-]${NC} Could not extract the redactor from command_logging.sh."
    echo "    The REDACTOR_EOF heredoc markers moved - fix this script's awk."
    exit 1
fi
if ! bash -n "$TMP/redactor.sh" 2>/dev/null; then
    echo -e "${RED}[-]${NC} The extracted redactor is not valid shell."
    exit 1
fi

# ---------------------------------------------------------------------------
# THE SHELL BATTERY.  <secret-that-must-not-survive> <TAB> <command>
# Keep every entry a REAL invocation of a tool these scripts install.
# ---------------------------------------------------------------------------
cat > "$TMP/cases.tsv" <<'CASES'
Summer2026!	nxc smb 10.0.0.5 -u administrator -p 'Summer2026!'
Summer2026!	netexec smb 10.0.0.5 -u svc -p 'Summer2026!' --shares
31d6cfe0d16ae931b73c59d7e0c089c0	netexec smb 10.0.0.5 -u svc -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
BrouhahaTung2023!	impacket-secretsdump corp.com/jeffadmin:'BrouhahaTung2023!'@192.168.50.70
P@ssw0rd	evil-winrm -i 10.0.0.5 -u admin -p 'P@ssw0rd'
lDaP_1n_th3_cle4r!	ldapsearch -x -H ldap://10.0.0.5 -D 'CORP\svc' -w 'lDaP_1n_th3_cle4r!' -b "DC=corp,DC=com"
lDaP_1n_th3_cle4r!	certipy find -u svc_ldap@corp.com -p 'lDaP_1n_th3_cle4r!' -dc-ip 10.0.0.5
Secret1!	certipy-ad auth -u admin -p 'Secret1!' -dc-ip 10.0.0.5
CloudPass1!	az login -u admin@corp.com -p 'CloudPass1!'
AzurePass1	roadrecon auth -u admin@corp.com -p 'AzurePass1'
Guest123	enum4linux -u guest -p 'Guest123' 10.0.0.5
UXLCI5iETU	python3 targetedKerberoast.py -d corp.com -u emily -p 'UXLCI5iETU'
Spring2026!	pywhisker -d corp.com -u lowpriv -p 'Spring2026!' --target victim
Thestrokes23	bloodhound-python -d corp.com -u fsmith -p Thestrokes23 -ns 10.0.0.5 -c all
Thestrokes23	bloodhound-ce-python -d corp.com -u fsmith -p Thestrokes23 -ns 10.0.0.5
Welcome123!	kerbrute passwordspray -d corp.com users.txt 'Welcome123!'
toor	mysql -u root -ptoor -h 10.0.0.5
hunter2	curl -u admin:hunter2 https://target/api
eyJhbGciOiJIUzI1NiJ9.abcdef	curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef' https://target/api
abc123deadbeef	curl -H 'Cookie: PHPSESSID=abc123deadbeef' https://target/
Winter2026	sshpass -p 'Winter2026' ssh user@10.0.0.5
35CE465C01BC1577DE3410452165E5244779C17B64E6D89459C1EC3C8DAA362B	python3 getST.py corp.com/FAKE01 -impersonate administrator -aesKey 35CE465C01BC1577DE3410452165E5244779C17B64E6D89459C1EC3C8DAA362B
wJalrXUtnFEMIK7MDENGbPxRfiCY	aws configure set aws_secret_access_key wJalrXUtnFEMIK7MDENGbPxRfiCY
ghp_AbCdEf123456	git clone https://user:ghp_AbCdEf123456@github.com/org/repo
Nexus123	sudo impacket-GetUserSPNs -request -dc-ip 10.0.0.5 corp.com/pete:Nexus123
Pass123	proxychains4 nxc smb 10.0.0.5 -u admin -p 'Pass123'
hunter2	curl -X POST -d 'username=admin&passwordRepeat=hunter2' https://t/register
hunter2	curl -X POST -d 'username=admin&password_confirmation=hunter2' https://t/register
hunter2	curl -X POST -d 'newPassword=hunter2&oldPassword=hunter2' https://t/account
hunter2	curl -X POST -d 'password2=hunter2' https://t/signup
hunter2	curl -X POST -d 'userpass=hunter2&db_pw=hunter2' https://t/cfg
hunter2	curl -d '{"username":"admin","passwordRepeat":"hunter2"}' https://t/api
hunter2	curl -d '{"newPassword":"hunter2"}' https://t/api
hunter2	curl 'https://t/reset?confirm_password=hunter2&id=1001'
hunter2	curl -X POST -d 'clientSecret=hunter2' https://t/oauth/token
hunter2	curl -X POST -d 'x-api-key=hunter2' https://t/api
hunter2	curl -X POST -d 'auth_token=hunter2&id_token=hunter2' https://t/api
hunter2	curl -X POST -d 'otp=hunter2&mfa=hunter2' https://t/verify
hunter2	curl -X POST -d 'recovery_code=hunter2' https://t/2fa
hunter2	curl -X POST -d 'private_key=hunter2&ssh_key=hunter2' https://t/keys
hunter2	curl -X POST -d 'connection_string=hunter2' https://t/admin/db
hunter2	curl -X POST -d 'security_answer=hunter2' https://t/recover
hunter2	curl -X POST -d 'signature=hunter2&hmac=hunter2' https://t/api
hunter2	curl -X POST -d 'session_id=hunter2' https://t/api
aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0	curl -d 'h=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0' https://t/pth
4111111111111111	curl -X POST -d 'cardNum=4111111111111111' https://t/api/Cards
5555555555554444	curl -X POST -d 'card_number=5555555555554444&cvc=123' https://t/pay
4111 1111 1111 1111	curl -X POST -d 'note=charge 4111 1111 1111 1111 now' https://t/pay
PHNhbWxwCANARYvalue	curl -X POST -d 'SAMLResponse=PHNhbWxwCANARYvalue' https://t/acs
SUPERSECRETTOKEN123	curl -X POST -d 'access_token=SUPERSECRETTOKEN123' https://t/api
SUPERSECRETSESSION123	curl -X POST -d 'session_id=SUPERSECRETSESSION123' https://t/api
SECRETVAL1x	curl -H 'Cookie: token=SECRETVAL1x;session=SECRETVAL2x' https://t/
TlRMTVNTUAADAAAAGAAYAIIabcdefMORE1234567890	curl -H 'Authorization: NTLM TlRMTVNTUAADAAAAGAAYAIIabcdefMORE1234567890' https://t/
CANARY_PSK	curl -X POST -d 'wpa_psk=CANARY_PSK' https://t/wifi
CANARY_CRED	curl -X POST -d 'db_cred=CANARY_CRED' https://t/cfg
ghp_AbCdEf0123456789ABCDEFxy	git remote add x https://ghp_AbCdEf0123456789ABCDEFxy@github.com/o/r
CASES

# Commands that must come through UNTOUCHED. Over-redaction is a real defect: it
# destroys the attribution and reproduction detail the log exists to provide.
cat > "$TMP/keep.tsv" <<'KEEP'
445	nmap -p 445,139 -sV 10.0.0.0/24
389	ldapsearch -x -H ldap://10.0.0.5 -p 389 -b "DC=corp,DC=com"
1000:1000	docker run -u 1000:1000 alpine
rockyou.txt	hydra -l admin -P /usr/share/wordlists/rockyou.txt ssh://10.0.0.5
administrator	nxc smb 10.0.0.5 -u administrator -p 'Summer2026!'
svc_ldap@corp.com	certipy find -u svc_ldap@corp.com -p 'lDaP_1n_th3_cle4r!' -dc-ip 10.0.0.5
10.0.0.5	nxc smb 10.0.0.5 -u administrator -p 'Summer2026!'
corp.com	bloodhound-python -d corp.com -u fsmith -p Thestrokes23 -ns 10.0.0.5 -c all
users.txt	kerbrute passwordspray -d corp.com users.txt 'Welcome123!'
1001	curl 'https://t/api?ticketId=1001'
season	curl 'https://t/api?ticket_type=season&passType=season'
Lucas	curl 'https://t/api?passenger=Lucas&passholder=Lucas'
butterfamilyfarms	curl 'https://t/api?hashtag=butterfamilyfarms'
Kathleen	curl 'https://t/news?author=Kathleen'
SUMMER20	curl 'https://t/api?code=SUMMER20'
ride_id	curl 'https://t/api?key=ride_id'
3600	curl -X POST -d 'sessionTimeout=3600&tokenType=code' https://t/api
code	curl -X POST -d 'sessionTimeout=3600&tokenType=code' https://t/api
adminuser	curl 'https://t/app?panel=adminuser'
10.0.0.0	curl 'https://t/net?cidr=10.0.0.0'
visa	curl -X POST -d 'cardType=visa' https://t/pay
enabled	curl -X POST -d 'pskreporting=enabled' https://t/wifi
100	curl -X POST -d 'credit=100' https://t/shop
KEEP

# ---------------------------------------------------------------------------
# 1. Shell redactor - secrets must not survive
# ---------------------------------------------------------------------------
echo -e "${BLUE}[*]${NC} Shell redactor (command_logging.sh) - secrets must be removed"
cat > "$TMP/run_leak.sh" <<'RUNNER'
source "$1"
while IFS=$'\t' read -r secret cmd; do
    [ -z "${cmd:-}" ] && continue
    printf '%s\t%s\t%s\n' "$secret" "$cmd" "$(_cptc_redact "$cmd")"
done < "$2"
RUNNER
while IFS=$'\t' read -r secret cmd out; do
    [ -z "${out:-}" ] && continue
    if printf '%s' "$out" | grep -qF -- "$secret"; then
        bad "LEAKED '$secret'"
        echo "       cmd: $cmd"
        echo "       log: $out"
    else
        ok "$cmd"
        [ "$VERBOSE" -eq 1 ] && echo "         -> $out"
    fi
done < <(bash "$TMP/run_leak.sh" "$TMP/redactor.sh" "$TMP/cases.tsv")

# ---------------------------------------------------------------------------
# 2. Shell redactor - identities and non-secrets must be preserved
# ---------------------------------------------------------------------------
echo -e "${BLUE}[*]${NC} Shell redactor - identities and paths must be preserved"
while IFS=$'\t' read -r keep cmd out; do
    [ -z "${out:-}" ] && continue
    if printf '%s' "$out" | grep -qF -- "$keep"; then
        ok "kept '$keep'"
    else
        bad "OVER-REDACTED: lost '$keep'"
        echo "       cmd: $cmd"
        echo "       log: $out"
    fi
done < <(bash "$TMP/run_leak.sh" "$TMP/redactor.sh" "$TMP/keep.tsv")

# ---------------------------------------------------------------------------
# 3. Burp redactor - same policy, different input shape. Written to a file so
#    the identical battery runs under python3 and, if present, Jython 2.7.
# ---------------------------------------------------------------------------
cat > "$TMP/burp_battery.py" <<'PY'
# -*- coding: utf-8 -*-
import re, sys
src = open(sys.argv[1]).read()
# Anchor on the explicit markers burp_logger.py carries for this purpose, so the
# anchor cannot drift when the key tables are restructured.
try:
    start = src.index("# >>> redaction-begin")
    end = src.index("# <<< redaction-end")
except ValueError:
    sys.stderr.write("redaction-begin/redaction-end markers missing from burp_logger.py\n")
    sys.exit(2)
ns = {"re": re}
exec(compile(src[start:end], "burp_logger_redaction", "exec"), ns)
ru, rb = ns["_redact_url"], ns["_redact_body"]

def out(kind, tok, case, result):
    # kind in LEAK/KEEP/MANGLE; verdict yes/no has kind-specific meaning handled
    # by the bash side. We print whether the token is PRESENT in the result.
    present = "yes" if tok in result else "no"
    sys.stdout.write("%s\t%s\t%s\t%s\n" % (kind, present, case.replace("\t", " "), result.replace("\t", " ")))

# ---- URL leaks (secret must be gone) ----
URL_LEAK = [
    ("hunter2AA", "https://t/api?password=hunter2AA&user=admin"),
    ("S3cretAA", "https://admin:S3cretAA@t/panel"),
    ("hunter2AA", "https://t/login?pass=hunter2AA"),
    ("hunter2AA", "https://t/reg?passwordRepeat=hunter2AA"),
    ("hunter2AA", "https://t/reg?newPassword=hunter2AA&user=admin"),
    ("hunter2AA", "https://t/api?x-api-key=hunter2AA"),
    ("hunter2longAA", "https://t/api?auth_token=hunter2longAA"),
    ("hunter2AA", "https://t/2fa?otp=hunter2AA&mfa=hunter2AA"),
    ("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
     "https://t/pth?h=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"),
    ("4111111111111111", "https://t/pay?cardNum=4111111111111111"),
    # L2 change/reset-password, gated on the URL
    ("CANARY_PW_1!", "https://localhost:3000/rest/user/change-password?current=CANARY_PW_1!&new=CANARY_PW_2!&repeat=CANARY_PW_2!"),
    ("CANARY_PW_2!", "https://localhost:3000/rest/user/change-password?current=CANARY_PW_1!&new=CANARY_PW_2!&repeat=CANARY_PW_2!"),
    # L3 secret-looking path segments
    ("SIGCANARYlongenoughvalue", "http://t/rest/user/reset/eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJkYXRhIjp7ImlkIjoyNX19.SIGCANARYlongenoughvalue"),
    ("CANARYPATHKEY1234567890ABC", "http://t/api/v1/key/CANARYPATHKEY1234567890ABC/data"),
    ("YWRtaW46Q0FOQVJZX1BBVEhfQjY0", "http://t/login/YWRtaW46Q0FOQVJZX1BBVEhfQjY0"),
]
# ---- body leaks: (secret, body, url) ----
BODY_LEAK = [
    ("hunter2AA", '{"username":"admin","password":"hunter2AA"}', ""),
    ("hunter2AA", 'user=admin&pass=hunter2AA', ""),
    ("hunter2AA", 'user=admin&pwd=hunter2AA', ""),
    ("hunter2AA", 'login=admin&credential=hunter2AA', ""),
    ("Summer2026!", 'username=admin&password=Summer2026!', ""),
    ("payload.sigAA", '{"access_token":"eyJhbGciOiJIUzI1NiJ9.payload.sigAA"}', ""),
    ("topsecretAA", 'secret=topsecretAA&apikey=ABCDEF123456', ""),
    ("hunter2AA", '{"username":"admin","passwordRepeat":"hunter2AA"}', ""),
    ("hunter2AA", '{"newPassword":"hunter2AA","oldPassword":"hunter2AA"}', ""),
    ("hunter2AA", '{"password_confirmation":"hunter2AA"}', ""),
    ("hunter2AA", 'username=admin&passwordRepeat=hunter2AA', ""),
    ("hunter2AA", 'userpass=hunter2AA&db_pw=hunter2AA', ""),
    ("hunter2AA", '{"clientSecret":"hunter2AA"}', ""),
    ("hunter2AA", '{"security_answer":"hunter2AA"}', ""),
    ("hunter2AA", '{"ssh_key":"hunter2AA"}', ""),
    ("hunter2AA", 'recovery_code=hunter2AA&backup_code=hunter2AA', ""),
    ("abc123deadbeef", 'Authorization: Basic abc123deadbeef==', ""),
    ("abc123deadbeef", '{"h":"Bearer abc123deadbeef"}', ""),
    # L1 payment
    ("4111111111111111", '{"fullName": "Canary Tester", "cardNum": "4111111111111111", "expMonth": 12}', ""),
    ("5555555555554444", 'card_number=5555555555554444&cvc=123', ""),
    ("4111 1111 1111 1111", 'pan=4111 1111 1111 1111', ""),
    ("4242 4242 4242 4242", '{"note":"paid with 4242 4242 4242 4242 today"}', ""),
    ("123456789012", '{"iban":"123456789012","account_number":"998877"}', ""),
    # L2 body, gated on reset URL
    ("CANARY_ANS", '{"answer":"CANARY_ANS","new":"CANARY_NEW"}', "https://t/rest/user/reset-password"),
    ("CANARY_NEW", '{"answer":"CANARY_ANS","new":"CANARY_NEW"}', "https://t/rest/user/reset-password"),
    # L4 XML
    ("CANARY_XML_1", '<?xml version="1.0"?><order><user>b2b-admin</user><password>CANARY_XML_1</password><item>apple</item></order>', ""),
    ("CANARY_NS", '<ns:password>CANARY_NS</ns:password>', ""),
    ("CANARY_ATTR", '<cred password="CANARY_ATTR"/>', ""),
    # L5 multipart
    ("CANARY_MP_1", '------B\r\nContent-Disposition: form-data; name="password"\r\n\r\nCANARY_MP_1\r\n------B--', ""),
    # L6 escaped-quote JSON + GraphQL
    ("CANARY_GQL_1", '{"query":"mutation{login(password:\\"CANARY_GQL_1\\")}"}', ""),
    ("ARY_51leak", '{"password":"CANzzARY_51leak"}', ""),
    ("CANARY_NEST", '{"body":"{\\"password\\":\\"CANARY_NEST\\"}"}', ""),
    # L7 non-string JSON values
    ("CANARY_ARR_1", '{"passwords":["CANARY_ARR_1"]}', ""),
    ("123456", '{"pin":123456}', ""),
    ("CANARY_OBJ", '{"creds":{"password":"CANARY_OBJ"}}', ""),
    # L8 colon/YAML
    ("CANARY_YAML_1", 'password: CANARY_YAML_1', ""),
    ("CANARY_TAB", 'password:\tCANARY_TAB', ""),
    ("CANARY_INI", 'api_key: CANARY_INI', ""),
    # L9 SAML
    ("PHNhbWxwCANARYsamlresponsevalue", 'SAMLResponse=PHNhbWxwCANARYsamlresponsevalue', ""),
    ("CANARYWR", 'wresult=CANARYWR', ""),
    # L10 PEM
    ("CANARY_PEM_1", '-----BEGIN RSA PRIVATE KEY-----\nCANARY_PEM_1\n-----END RSA PRIVATE KEY-----', ""),
    ("CANARY_PJ1", '{"key":"-----BEGIN RSA PRIVATE KEY-----\\nCANARY_PJ1\\n-----END RSA PRIVATE KEY-----"}', ""),
    ("CANARY_OSSH", '-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY_OSSH\n-----END OPENSSH PRIVATE KEY-----', ""),
    # L12 single-quoted JS object
    ("CANARY_SQ1", "{'password':'CANARY_SQ1'}", ""),
    ("CANARY_SQ2", "{'api_key':'CANARY_SQ2'}", ""),
    # L13 CDATA
    ("CANARY_CD1", '<password><![CDATA[CANARY_CD1]]></password>', ""),
    # L14 NTLMSSP
    ("TlRMTVNTUAADAAAAGAAYAIIabcdefCANARYMORE1234567",
     'Authorization: NTLM TlRMTVNTUAADAAAAGAAYAIIabcdefCANARYMORE1234567', ""),
    # L15 Kerberos base64 (both prefixes)
    ("YIIFuAYJKoZIhvcSAQICAQBuggWnMIIFo6ADAgEFoQMCAQ4CANARYKRB1aAaAaAbBbBcC",
     'ticket=YIIFuAYJKoZIhvcSAQICAQBuggWnMIIFo6ADAgEFoQMCAQ4CANARYKRB1aAaAaAbBbBcC', ""),
    ("doIFuAYJKoZIhvcSAQICAQBuggWnMIIFo6ADAgEFoQMCAQ4CANARYKRB2aAaAaAbBbBcC",
     'blob=doIFuAYJKoZIhvcSAQICAQBuggWnMIIFo6ADAgEFoQMCAQ4CANARYKRB2aAaAaAbBbBcC', ""),
    # L16 short values fully removed
    ("abc", 'token=abc', ""),
    ("ab", 'session=ab', ""),
    ("ab", '{"token":"ab"}', ""),
    # L17 no leak
    ("123456", '{"totpToken":"123456"}', ""),
    # O1 decorated token/session still redacted
    ("SUPERSECRETTOKENVALUE123", 'access_token=SUPERSECRETTOKENVALUE123', ""),
    ("SUPERSECRETTOKENVALUE123", 'refresh_token=SUPERSECRETTOKENVALUE123', ""),
    ("SUPERSECRETTOKENVALUE123", 'id_token=SUPERSECRETTOKENVALUE123', ""),
    ("SUPERSECRETTOKENVALUE123", 'csrf_token=SUPERSECRETTOKENVALUE123', ""),
    ("SUPERSECRETTOKENVALUE123", 'tokenValue=SUPERSECRETTOKENVALUE123', ""),
    ("SUPERSECRETSESSIONVALUE1", 'sessionId=SUPERSECRETSESSIONVALUE1', ""),
    ("SUPERSECRETSESSIONVALUE1", 'JSESSIONID=SUPERSECRETSESSIONVALUE1', ""),
    ("SUPERSECRETTOKENVALUE123", '{"access_token":"SUPERSECRETTOKENVALUE123"}', ""),
    # O2 value class stops at ; and ,
    ("SECRETVAL1x", 'Cookie: token=SECRETVAL1x; session=SECRETVAL2x', ""),
    ("SECRETVAL2x", 'Cookie: token=SECRETVAL1x; session=SECRETVAL2x', ""),
    ("SECRETPWvalue", 'password=SECRETPWvalue,user=admin', ""),
    # --- red-team round 2 (adversarial agent findings) ---
    ("hunter2Secret", 'new_password: hunter2Secret', ""),            # colon decorated FULL
    ("hunter2keyval", 'X-Api-Key: hunter2keyval', ""),
    ("Tk0SecretTokenValue8vN1Qz", 'access_token: Tk0SecretTokenValue8vN1Qz', ""),  # colon token
    ("SecretSessionValue123abc", 'JSESSIONID: SecretSessionValue123abc', ""),
    ("CANARY_PGP", '-----BEGIN PGP PRIVATE KEY BLOCK-----\nCANARY_PGP\n-----END PGP PRIVATE KEY BLOCK-----', ""),
    ("sk_live_0123456789ABCDEFGHIJ", '{"stripe_key":"sk_live_0123456789ABCDEFGHIJ"}', ""),  # vendor under unlisted key
    ("ghp_AbCdEf0123456789ABCDEFxy", 'note=ghp_AbCdEf0123456789ABCDEFxy', ""),
    ("CANARY_SQGQL", '{"query":"mutation{login(password:\'CANARY_SQGQL\')}"}', ""),  # single-quote graphql
    ("REALtokenTAILxyz", 'token=abc[REDACTED]REALtokenTAILxyz', ""),  # decoy-marker bypass
    ("CANARY_PSK_VALUE", 'wpa_psk=CANARY_PSK_VALUE', ""),
    ("Tk0SecretTokenValue8vN1Qz", 'Set-Cookie: auth=Tk0SecretTokenValue8vN1Qz', ""),  # bare auth cookie
    ("Zq7PasswordLeakSauce9xW", 'Cookie: auth_cred=Zq7PasswordLeakSauce9xW; x=1', ""),
]
# ---- MANGLE: a specific broken-output marker must NOT appear ----
MANGLE = [
    ("[RE[REDACTED]", '{"totpToken":"123456"}', ""),
]
# ---- KEEP: identity / evidence must survive. (keep, case, fn-tag, url) ----
KEEP_URL = [
    ("admin", "https://t/api?password=hunter2AA&user=admin"),
    ("1001", "https://t/order?id=1001"),
    ("1001", "https://t/api?ticketId=1001"),
    ("season", "https://t/api?ticket_type=season"),
    ("ABC123", "https://t/api?parkTicket=ABC123"),
    ("season", "https://t/api?passType=season"),
    ("Lucas", "https://t/api?passenger=Lucas"),
    ("34.2", "https://t/map?mapPin=34.2"),
    ("true", "https://t/api?pinned=true"),
    ("bff", "https://t/api?hashtag=bff"),
    ("Kathleen", "https://t/news?author=Kathleen"),
    ("SUMMER20", "https://t/api?code=SUMMER20"),
    ("ride_id", "https://t/api?key=ride_id"),
    ("adminuser", "https://t/app?panel=adminuser"),
    ("10.0.0.0", "https://t/net?cidr=10.0.0.0"),
    ("visa", "https://t/pay?cardType=visa"),
    ("1", "https://t/rest/products?new=1&sort=price"),
    ("2", "https://t/api/orders?current=2"),
    ("6", "http://t/rest/basket/6"),
    ("search", "http://t/rest/products/search"),
    ("owasp-juice-shop-logo-3d-printed", "http://t/products/owasp-juice-shop-logo-3d-printed"),
]
KEEP_BODY = [
    ("admin", '{"username":"admin","password":"hunter2AA"}'),
    ("12345", '{"amount":100,"account":"12345"}'),
    ("Canary Tester", '{"fullName": "Canary Tester", "cardNum": "4111111111111111"}'),
    ("Buttercup", '{"passholder":"Buttercup"}'),
    ("1700000000123", '{"orderId":1700000000123}'),
    ("weak", 'the password: field looks weak'),
    ("MFwwDQYJKoZIhvcN", '-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcN\n-----END PUBLIC KEY-----'),
    ("NTLMSSP", 'the NTLMSSP negotiation failed'),
    ("1234", 'sessionCount=1234'),
    ("3600", 'sessionTimeout=3600'),
    ("1700000000", 'tokenExpiry=1700000000'),
    ("en-US", 'session_lang=en-US'),
    ("code", 'tokenType=code'),
    ("4", 'sessionsRemaining=4'),
    ("code", '{"tokenType":"code"}'),
    ("1234", '{"sessionCount":1234}'),
    ("admin", 'password=SECRETPWvalue,user=admin'),
    ("omar@corp.com", '{"contact":"omar@corp.com"}'),
    ("apple", "q=apple')) --"),
    # --- red-team round 2 keep negatives ---
    ("code", 'tokenType: code'),          # colon: decorated-but-benign token key survives
    ("5", 'sessionCount: 5'),
    ("admin", 'username: admin'),
    ("enabled", 'pskreporting=enabled'),  # psk empty-suffix spares this
    ("100", 'credit=100'),                # cred closed suffix spares credit
    ("5", 'credits=5'),
    ("true", 'authenticated=true'),       # bare-auth exact spares authenticated
    ("AKIAIOSFODNN7EXAMPLE", '{"principal":"AKIAIOSFODNN7EXAMPLE"}'),  # AWS key-id identity survives
]

for secret, case in URL_LEAK:
    out("LEAK", secret, case, ru(case))
for secret, body, url in BODY_LEAK:
    out("LEAK", secret, body, rb(body, url) if url else rb(body))
for marker, body, url in MANGLE:
    out("MANGLE", marker, body, rb(body, url) if url else rb(body))
for keep, case in KEEP_URL:
    out("KEEP", keep, case, ru(case))
for keep, case in KEEP_BODY:
    out("KEEP", keep, case, rb(case))
PY

run_burp() {   # $1 = engine label, $2... = interpreter argv
    local label="$1"; shift
    echo -e "${BLUE}[*]${NC} Burp redactor (burp_logger.py) - $label"
    "$@" "$TMP/burp_battery.py" "$SCRIPT_DIR/burp_logger.py" > "$TMP/burp.out" 2>"$TMP/burp.err"
    if [ ! -s "$TMP/burp.out" ]; then
        bad "could not run burp battery under $label"
        sed 's/^/       /' "$TMP/burp.err"
        return
    fi
    while IFS=$'\t' read -r kind present case out; do
        case "$kind:$present" in
            LEAK:yes)   bad "[$label] LEAKED in: $case"; echo "       -> $out" ;;
            LEAK:no)    ok "[$label] $case"; [ "$VERBOSE" -eq 1 ] && echo "         -> $out" ;;
            MANGLE:yes) bad "[$label] MANGLED output in: $case"; echo "       -> $out" ;;
            MANGLE:no)  ok "[$label] clean output: $case" ;;
            KEEP:yes)   ok "[$label] kept: $case" ;;
            KEEP:no)    bad "[$label] OVER-REDACTED: $case"; echo "       -> $out" ;;
        esac
    done < "$TMP/burp.out"
}

if command -v python3 >/dev/null 2>&1; then
    run_burp "python3" python3 -I
else
    echo -e "  ${YELLOW}skip${NC} python3 not available"
fi

JYJAR="$HOME/.BurpSuite/jython-standalone.jar"
if command -v java >/dev/null 2>&1 && [ -f "$JYJAR" ]; then
    run_burp "jython 2.7" java -jar "$JYJAR"
else
    echo -e "  ${YELLOW}skip${NC} Jython not available (jar or java missing) - CPython pass only"
fi

# ---------------------------------------------------------------------------
echo
echo -e "${GREEN}═══════════════════════════════════════${NC}"
echo -e "Redaction test:  ${GREEN}${PASS} passed${NC}   ${RED}${FAIL} failed${NC}"
echo -e "${GREEN}═══════════════════════════════════════${NC}"
if [ "$FAIL" -gt 0 ]; then
    echo -e "${RED}[-]${NC} A failure here means a credential reaches a file we hand the client,"
    echo -e "${RED}   ${NC} or that the log lost the identity it exists to record. Fix before the freeze."
    exit 1
fi
echo -e "${GREEN}[+]${NC} Both redactors enforce the policy: secrets removed, identities kept."
