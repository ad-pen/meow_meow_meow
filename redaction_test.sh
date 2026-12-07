#!/bin/bash
# redaction_test.sh - prove the engagement logs do not leak credentials.
#
# WHY THIS EXISTS
# The evidence layer has TWO redactors: the shell one in command_logging.sh and
# the Burp one in burp_logger.py. They enforce the same policy against different
# input, in different languages, and nothing cross-checked them - so they drifted.
# On 2026-10-05 a test battery found:
#   * seven installed tools whose `-p <password>` was logged IN CLEAR, because the
#     shell redactor gates that flag behind a tool allowlist they were missing
#     from (certipy and certipy-ad among them, i.e. all ADCS and Certighost work);
#   * `mysql -u root -ptoor` - the attached form with no separator;
#   * `kerbrute passwordspray ... 'Welcome123!'` - a positional password, in the
#     signature invocation of the password-spray tool;
#   * `aws configure set aws_secret_access_key ...` - a bare positional secret;
#   * `user=admin&pass=hunter2` in a POST body, because burp_logger.py's key list
#     had `password` and `passwd` but not a bare `pass`.
# Each of those would have gone into a file we hand the client. Per the KB,
# leaking client data was the single most common penalty of the CPTC 11 season.
#
# A redactor nobody tests is the same failure as a sha256 nobody computed: it
# looks like protection while protecting nothing.
#
# WHAT IT DOES
# Extracts the real redactor from command_logging.sh (not a copy - the actual
# heredoc that gets written into ~/.zshrc and ~/.bashrc), imports the real
# functions from burp_logger.py, runs both against the battery below, and fails
# if any known secret survives or any identity is destroyed.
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
# 2026-12-07 AUDIT BATTERY. A teammate ran ~330 real AD/ADCS/web invocations
# through the shell redactor and found 41 that logged their secret verbatim,
# plus two that corrupted the log line itself. Every one is below. The seven
# root causes, because each is a CLASS and not a typo:
#   1. `-p VALUE` was gated behind a tool ALLOWLIST, so any tool missing from it
#      logged the password in clear - ldapdomaindump, rusthound-ce, dnstool.py,
#      gMSADumper.py. `-p` is now deny-by-default with a denylist of tools where
#      it means a port, a proxy, a parameter or nothing.
#   2. A QUOTED USERNAME stopped the user:pass@host rules from anchoring, because
#      the pre-colon character class had no quote in it: impacket's machine
#      account form `dom/'SVC01$':pw@host` defeated all 28 impacket invocations.
#   3. Flags carrying a secret that appeared on NO list: --hash (netexec's
#      singular), -aes (certipy's), --pass/--key-pass (curl), -K (evil-winrm),
#      -N/-P (ssh-keygen), -key (dpapi masterkey), -krbpass, -krbhexpass,
#      -newpass, -newhashes, -computer-pass, -pk, -passin/-passout.
#   4. POSITIONAL secrets, with no flag to anchor on: kerbrute bruteuser,
#      gpp-decrypt, `net rpc password <user> <new>`, `bloodyAD set password
#      <target> <new>`. The last two are the worst shape in the set - the rules
#      DID fire and redacted the password we authenticated WITH, while the new
#      password we were SETTING went to the log in clear, on the same line.
#   5. openssl's `-passin pass:SECRET` / `env:SECRET` - a colon, not an `=`.
#   6. `-password` was unanchored and matched the TAIL of `-M change-password`,
#      so it redacted the following `-o` flag and left NEWPASS= in clear.
#   7. hydra -C user:pass and changepasswd.py -newhashes.
# Two log-corruption bugs, same cause: a bare value class of [^[:space:]]+ ate
# the CLOSING QUOTE of a quoted argument on 45 lines, leaving the line unbalanced
# and unreplayable.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# THE BATTERY.  <secret-that-must-not-survive> <TAB> <command>
# Keep every entry a REAL invocation of a tool these scripts install. Add a case
# whenever a tool is added to the build.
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
Sntl006Pass!	ldapdomaindump -u "office.htb\\jdoe" -p "Sntl006Pass!" 10.10.11.76
Sntl011Pass!	bloodhound-ce-python -c all -d office.htb -u jdoe -p "Sntl011Pass!" -ns 10.10.11.76 --zip
Sntl012Pass!	rusthound-ce -d office.htb -u jdoe -p "Sntl012Pass!" -i 10.10.11.76 -z
Sntl054Pass!	targetedKerberoast.py -d office.htb -u jdoe -p 'Sntl054Pass!' --request-user svc_sql
Sntl055Pass!	certipy shadow auto -u "jdoe@office.htb" -p "Sntl055Pass!" -account svc_target -dc-ip 10.10.11.76
Sntl057Pass!	pywhisker.py -d office.htb -u jdoe -p "Sntl057Pass!" --target svc_target --action add
Sntl059Pass!	certipy find -u "jdoe@office.htb" -p "Sntl059Pass!" -dc-ip 10.10.11.76 -vulnerable -stdout
Sntl064Pass!	certipy template -u "jdoe@office.htb" -p "Sntl064Pass!" -template 'UserTmpl' -save-old
Sntl065Pass!	certipy ca -ca 'office-CA' -add-officer jdoe -u "jdoe@office.htb" -p "Sntl065Pass!"
Sntl075Pass!	certipy account update -u ctrl@office.htb -p "Sntl075Pass!" -user svc -upn administrator@office.htb
Sntl087Pass!	dnstool.py -u "office.htb\\jdoe" -p "Sntl087Pass!" -r FAKE.office.htb -d 10.10.14.5 --action add 10.10.11.76
Sntl097Pass!	gMSADumper.py -u jdoe -p "Sntl097Pass!" -d office.htb
KEYSNTL205OLDPP	ssh-keygen -p -P KEYSNTL205OLDPP -N KEYSNTL206NEWPP -f id_rsa
KEYSNTL206NEWPP	ssh-keygen -p -P KEYSNTL205OLDPP -N KEYSNTL206NEWPP -f id_rsa
KEYSNTL212SSHPASSF	sshpass -P passphrase -p KEYSNTL212SSHPASSF ssh -i id_rsa svc@10.10.11.76
Mx252Pw!q	certipy auth -u "jdoe@office.htb" -p "Mx252Pw!q" -dc-ip 10.10.11.76
Mx254Pw!q	certipy relay -u "jdoe@office.htb" -p "Mx254Pw!q" -dc-ip 10.10.11.76
Mx268Pw!q	rusthound-ce -u jdoe -p "Mx268Pw!q" -d office.htb
Mx276Pw!q	dnstool.py -u jdoe -p "Mx276Pw!q" -d office.htb
Sntl003Pass!	psexec.py office.htb/'SVC01$':Sntl003Pass!@10.10.11.76
Mx004Pw!q	psexec.py "office.htb/'SVC01$':Mx004Pw!q@10.10.11.76"
Mx046Pw!q	secretsdump.py "office.htb/'SVC01$':Mx046Pw!q@10.10.11.76"
Mx081Pw!q	mssqlclient.py "office.htb/'SVC01$':Mx081Pw!q@10.10.11.76"
Mx186Pw!q	rpcdump.py "office.htb/'SVC01$':Mx186Pw!q@10.10.11.76"
bb208ddddddddddddddddddddddddf	nxc smb 10.10.11.76 -u jdoe --hash bb208ddddddddddddddddddddddddf
bb235ddddddddddddddddddddddddf	cme smb 10.10.11.76 -u jdoe --hash bb235ddddddddddddddddddddddddf
KEYSNTL213PRIVKEY	curl -s --key-pass KEYSNTL213PRIVKEY https://10.10.11.76/certsrv/
Mx320Pw!q	curl --key u.key --pass Mx320Pw!q https://10.10.11.76/
Mx309Pw!q	evil-winrm -i 10.10.11.76 -S -k u.key -c u.crt -K "Mx309Pw!q"
ae259ccccccccccccccccccccccccccccccccccccccccccccccccccccccccf	certipy find -u "jdoe@office.htb" -aes ae259ccccccccccccccccccccccccccccccccccccccccccccccccccccccccf -k -dc-ip 10.10.11.76
Sntl078Pass!	addcomputer.py "office.htb/jdoe:Sntl077Pass!" -computer-name 'FAKE$' -computer-pass 'Sntl078Pass!' -dc-ip 10.10.11.76
Mx192Pw!q	addcomputer.py "office.htb/jdoe@10.10.11.76" -computer-name 'FAKE$' -computer-pass 'Mx192Pw!q'
BLOBSNTL106xQ9zAbCdEf==	dpapi.py credential -file blob.bin -key BLOBSNTL106xQ9zAbCdEf==
0xKEYSNTL220DPAPIMK	dpapi.py credential -file cred.bin -key 0xKEYSNTL220DPAPIMK
bb202ddddddddddddddddddddddddf	krbrelayx.py -krbhexpass bb202ddddddddddddddddddddddddf -t ldap://10.10.11.76
Mx201Pw!q	krbrelayx.py -krbpass Mx201Pw!q -t ldap://10.10.11.76
Sntl027Pass!	changepasswd.py "office.htb/jdoe:'Sntl026Pass!'@10.10.11.76" -newpass 'Sntl027Pass!'
Mx190Pw!q	changepasswd.py "office.htb/jdoe@10.10.11.76" -newpass 'Mx190Pw!q'
Sntl058Pass!	gettgtpkinit.py -cert-pfx x.pfx -pfx-pass 'Sntl058Pass!' "office.htb/svc_target" target.ccache
KEYSNTL209PKPASS	gettgtpkinit.py -cert-pfx administrator.pfx -pfx-pass 'KEYSNTL209PKPASS' office.htb/administrator admin.ccache
KEYSNTL215JWTPRIV	jwt-tool -S rs256 -pk KEYSNTL215JWTPRIV token.jwt
Sntl009Pass!	kerbrute passwordspray -d office.htb --dc 10.10.11.76 users.txt 'Sntl009Pass!'
BLOBSNTL015xQ9zAbCdEf==	gpp-decrypt 'BLOBSNTL015xQ9zAbCdEf=='
Mx329Pw!q	gpp-decrypt 'Mx329Pw!q'
Sntl046Pass!	net rpc password svc_target 'Sntl046Pass!' -U "office.htb/jdoe%Sntl045Pass!" -S 10.10.11.76
Sntl045Pass!	net rpc password svc_target 'Sntl046Pass!' -U "office.htb/jdoe%Sntl045Pass!" -S 10.10.11.76
Sntl048Pass!	bloodyAD --host 10.10.11.76 -d office.htb -u jdoe -p "Sntl047Pass!" set password svc_target 'Sntl048Pass!'
Mx262Pw!q	bloodyAD --host 10.10.11.76 -d office.htb -u jdoe -p x set password svc 'Mx262Pw!q'
Mx313Pw!q	kerbrute bruteuser -d office.htb --dc 10.10.11.76 'Mx313Pw!q' jdoe
Mx327Pw!q	openssl rsa -in a.pem -passin env:Mx327Pw!q
KEYSNTL202PEMPASS	openssl rsa -in svc.pem -out svc_dec.pem -passin pass:KEYSNTL202PEMPASS
KEYSNTL203P12PASS	openssl pkcs12 -export -in svc.crt -inkey svc.pem -out svc.pfx -passout pass:KEYSNTL203P12PASS
Mx326Pw!q	openssl pkcs12 -export -in a.crt -inkey a.key -out a.pfx -passout pass:Mx326Pw!q
Sntl025Pass!	nxc smb 10.10.11.76 -u jdoe -p 'Sntl024Pass!' -M change-password -o NEWPASS='Sntl025Pass!'
Mx238Pw!q	cme smb 10.10.11.76 -u jdoe -p x -M change-password -o NEWPASS='Mx238Pw!q'
bb191ddddddddddddddddddddddddf	changepasswd.py "office.htb/jdoe@10.10.11.76" -newhashes :bb191ddddddddddddddddddddddddf
Mx316Pw!q	hydra -C jdoe:Mx316Pw!q 10.10.11.76 smb
Sntl063Pass!	certipy req -u "jdoe@office.htb" -p "Sntl063Pass!" -dc-ip 10.10.11.76 -target dc01.office.htb -ca 'office-CA' -template 'UserTmpl' -upn administrator@office.htb -sid S-1-5-21-2080224631-1096141356-2714268440-500
Sntl066Pass!	certipy ca -ca 'office-CA' -enable-template SubCA -u "jdoe@office.htb" -p "Sntl066Pass!"
Sntl067Pass!	certipy req -ca 'office-CA' -template SubCA -upn administrator@office.htb -u "jdoe@office.htb" -p "Sntl067Pass!"
Sntl068Pass!	certipy ca -ca 'office-CA' -issue-request 23 -u "jdoe@office.htb" -p "Sntl068Pass!"
Sntl069Pass!	certipy req -ca 'office-CA' -retrieve 23 -u "jdoe@office.htb" -p "Sntl069Pass!"
Sntl073Pass!	certipy req -u jdoe@office.htb -p "Sntl073Pass!" -ca 'office-CA' -template WebServer -application-policies 'Certificate Request Agent'
Sntl074Pass!	certipy req -u jdoe@office.htb -p "Sntl074Pass!" -ca 'office-CA' -template User -pfx agent.pfx -on-behalf-of "office.htb\\administrator"
Sntl076Pass!	certipy req -u svc@office.htb -p "Sntl076Pass!" -ca 'office-CA' -template User
Mx240Pw!q	certipy find -u "jdoe@office.htb" -p "Mx240Pw!q" -dc-ip 10.10.11.76
Mx244Pw!q	certipy shadow auto -u "jdoe@office.htb" -p "Mx244Pw!q" -dc-ip 10.10.11.76
Mx246Pw!q	certipy template -u "jdoe@office.htb" -p "Mx246Pw!q" -dc-ip 10.10.11.76
Mx248Pw!q	certipy ca -u "jdoe@office.htb" -p "Mx248Pw!q" -dc-ip 10.10.11.76
Mx250Pw!q	certipy account update -u "jdoe@office.htb" -p "Mx250Pw!q" -dc-ip 10.10.11.76
Mx256Pw!q	certipy cert -u "jdoe@office.htb" -p "Mx256Pw!q" -dc-ip 10.10.11.76
Mx266Pw!q	bloodhound-ce-python -u jdoe -p "Mx266Pw!q" -d office.htb
Mx270Pw!q	gMSADumper.py -u jdoe -p "Mx270Pw!q" -d office.htb
Mx272Pw!q	pywhisker.py -u jdoe -p "Mx272Pw!q" -d office.htb
Mx274Pw!q	targetedKerberoast.py -u jdoe -p "Mx274Pw!q" -d office.htb
Mx286Pw!q	ldapdomaindump -u jdoe -p "Mx286Pw!q" -d office.htb
Mx324Pw!q	sshpass -P passphrase -p Mx324Pw!q ssh -i id_rsa svc@10.10.11.76
Mx011Pw!q	wmiexec.py "office.htb/'SVC01$':Mx011Pw!q@10.10.11.76"
Mx018Pw!q	smbexec.py "office.htb/'SVC01$':Mx018Pw!q@10.10.11.76"
Mx025Pw!q	dcomexec.py "office.htb/'SVC01$':Mx025Pw!q@10.10.11.76"
Mx032Pw!q	atexec.py "office.htb/'SVC01$':Mx032Pw!q@10.10.11.76"
Mx039Pw!q	smbclient.py "office.htb/'SVC01$':Mx039Pw!q@10.10.11.76"
Mx053Pw!q	GetUserSPNs.py "office.htb/'SVC01$':Mx053Pw!q@10.10.11.76"
Mx060Pw!q	GetNPUsers.py "office.htb/'SVC01$':Mx060Pw!q@10.10.11.76"
Mx067Pw!q	lookupsid.py "office.htb/'SVC01$':Mx067Pw!q@10.10.11.76"
Mx074Pw!q	reg.py "office.htb/'SVC01$':Mx074Pw!q@10.10.11.76"
Mx088Pw!q	getTGT.py "office.htb/'SVC01$':Mx088Pw!q@10.10.11.76"
Mx095Pw!q	getST.py "office.htb/'SVC01$':Mx095Pw!q@10.10.11.76"
Mx102Pw!q	rbcd.py "office.htb/'SVC01$':Mx102Pw!q@10.10.11.76"
Mx109Pw!q	owneredit.py "office.htb/'SVC01$':Mx109Pw!q@10.10.11.76"
Mx116Pw!q	dacledit.py "office.htb/'SVC01$':Mx116Pw!q@10.10.11.76"
Mx123Pw!q	addcomputer.py "office.htb/'SVC01$':Mx123Pw!q@10.10.11.76"
Mx130Pw!q	changepasswd.py "office.htb/'SVC01$':Mx130Pw!q@10.10.11.76"
Mx137Pw!q	goldenPac.py "office.htb/'SVC01$':Mx137Pw!q@10.10.11.76"
Mx144Pw!q	ntlmrelayx.py "office.htb/'SVC01$':Mx144Pw!q@10.10.11.76"
Mx151Pw!q	addspn.py "office.htb/'SVC01$':Mx151Pw!q@10.10.11.76"
Mx158Pw!q	describeTicket.py "office.htb/'SVC01$':Mx158Pw!q@10.10.11.76"
Mx165Pw!q	findDelegation.py "office.htb/'SVC01$':Mx165Pw!q@10.10.11.76"
Mx172Pw!q	GetADUsers.py "office.htb/'SVC01$':Mx172Pw!q@10.10.11.76"
Mx179Pw!q	samrdump.py "office.htb/'SVC01$':Mx179Pw!q@10.10.11.76"
bb217ddddddddddddddddddddddddf	netexec smb 10.10.11.76 -u jdoe --hash bb217ddddddddddddddddddddddddf
bb226ddddddddddddddddddddddddf	crackmapexec smb 10.10.11.76 -u jdoe --hash bb226ddddddddddddddddddddddddf
0xKM194keymat	dpapi.py credential -file c.bin -key 0xKM194keymat
Mx199Pw!q	gettgtpkinit.py -cert-pfx a.pfx -pfx-pass 'Mx199Pw!q' office.htb/jdoe a.ccache
Mx304Pw!q	net rpc password svc 'Mx304Pw!q' -U office.htb/jdoe%x -S 10.10.11.76
Mx312Pw!q	kerbrute passwordspray -d office.htb --dc 10.10.11.76 users.txt 'Mx312Pw!q'
KEYSNTL204P12IN	openssl pkcs12 -in administrator.pfx -nodes -passin pass:KEYSNTL204P12IN -out admin.pem
Mx325Pw!q	openssl rsa -in a.pem -passin pass:Mx325Pw!q -out b.pem
Mx211Pw!q	nxc smb 10.10.11.76 -u jdoe -p x -M change-password -o NEWPASS='Mx211Pw!q'
Mx220Pw!q	netexec smb 10.10.11.76 -u jdoe -p x -M change-password -o NEWPASS='Mx220Pw!q'
Mx229Pw!q	crackmapexec smb 10.10.11.76 -u jdoe -p x -M change-password -o NEWPASS='Mx229Pw!q'
Sntl077Pass!	addcomputer.py "office.htb/jdoe:Sntl077Pass!" -computer-name 'FAKE$' -computer-pass 'Sntl078Pass!' -dc-ip 10.10.11.76
Sntl026Pass!	changepasswd.py "office.htb/jdoe:'Sntl026Pass!'@10.10.11.76" -newpass 'Sntl027Pass!'
Hunter2!	smbclient //10.10.11.76/C$ -U "office.htb/jdoe%Hunter2!"
Hunter2!	GetUserSPNs.py "office.htb/jdoe:Hunter2!" -dc-ip 10.10.11.76 -request
Winter2026!	nxc smb 10.0.0.10 -u administrator -p 'Winter2026!' --shares
aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0	nxc smb 10.0.0.10 -u administrator -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0	curl -d 'h=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0' https://t/pth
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
-o	nxc smb 10.10.11.76 -u jdoe -p 'Sntl024Pass!' -M change-password -o NEWPASS='Sntl025Pass!'
"	smbclient //10.10.11.76/C$ -U "office.htb/jdoe%Hunter2!"
-dc-ip 10.10.11.76 -request	GetUserSPNs.py "office.htb/jdoe:Hunter2!" -dc-ip 10.10.11.76 -request
-p 1-65535	nmap -sV -Pn -p 1-65535 10.0.0.9
-p-	nmap -Pn -p- 10.0.0.9
-p 389	ldapsearch -x -H ldap://10.0.0.10 -p 389 -b dc=corp,dc=com
-P /usr/share/wordlists/rockyou.txt	hydra -l admin -P /usr/share/wordlists/rockyou.txt 10.0.0.5 http-post-form
-p 2222	ssh -p 2222 user@10.0.0.20
-p 8080:80	docker run -p 8080:80 nginx
-p id	sqlmap -u http://10.0.0.5/x?id=1 -p id --batch
-p http://127.0.0.1:8080	gobuster dir -u http://10.0.0.5 -p http://127.0.0.1:8080 -w list.txt
administrator	nxc smb 10.0.0.10 -u administrator -p 'Winter2026!'
ticketId=8841	curl 'http://10.0.0.5/api/order?ticketId=8841'
passType=season	curl 'http://10.0.0.5/buy?passType=season'
-u 1000:1000	docker run -u 1000:1000 alpine id
-p -	nmap -Pn -sV -p - 10.0.0.9
-p 1-65535 --min-rate 1000	nmap -Pn -p 1-65535 --min-rate 1000 10.0.0.0/24
-P /usr/share/wordlists/rockyou.txt	medusa -h 10.0.0.5 -u admin -P /usr/share/wordlists/rockyou.txt -M http
-P 445	smbmap -H 10.0.0.10 -P 445
-P 2222	scp -P 2222 loot.zip user@10.0.0.20:/tmp/
-p	ssh-keygen -p -f id_rsa
-p 5985	nc -nv 10.0.0.10 -p 5985
-k u.key	evil-winrm -i 10.10.11.76 -S -k u.key -c u.crt
-w list.txt	gobuster dir -u http://10.0.0.5 -w list.txt -t 50
-C creds.txt	hydra -C creds.txt 10.0.0.5 smb
administrator	nxc smb 10.0.0.10 -u administrator -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
-M change-password -o	nxc smb 10.10.11.76 -u jdoe -p x -M change-password -o NEWPASS='Mx211Pw!q'
jdoe	psexec.py "office.htb/jdoe:Hunter2!@10.10.11.76"
passType=season	curl 'http://10.0.0.5/buy?passType=season&ticketId=99'
-key /tmp/tls.key	openssl s_server -key /tmp/tls.key -cert /tmp/tls.crt -accept 8443
-P 3306	mysql -h 10.0.0.5 -P 3306 -ptoor
aws_access_key_id AKIAIOSFODNN7	aws configure set aws_access_key_id AKIAIOSFODNN7
-i 10.10.11.76	evil-winrm -i 10.10.11.76 -u administrator -H aad3b435b51404eeaad3b435b51404ee
/etc/passwd	cat /etc/passwd
grep -p	grep -p root /etc/passwd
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
# 3. Burp redactor - same policy, different input shape
# ---------------------------------------------------------------------------
echo -e "${BLUE}[*]${NC} Burp redactor (burp_logger.py) - URLs and bodies"
if ! command -v python3 >/dev/null 2>&1; then
    echo -e "  ${YELLOW}skip${NC} python3 not available"
else
    python3 - "$SCRIPT_DIR/burp_logger.py" <<'PY' > "$TMP/burp.out" 2>"$TMP/burp.err"
import re, sys

# Import the real redaction code out of the extension without importing Burp's
# Java classes (which only exist inside Jython). Everything from the "Redaction"
# banner up to the IBurpExtender class is pure-Python and self-contained.
src = open(sys.argv[1]).read()
# Anchor on the explicit markers burp_logger.py carries for this purpose. Two
# earlier anchors were wrong in opposite directions: the "# Redaction" banner also
# appears in the file's header comment, so it swept in `from burp import ...` and
# the import failed outside Jython; its replacement, _FULL_KEYS, worked until that
# symbol was restructured into _FULL_SPECS, at which point the whole Burp half of
# this test reported "could not import" instead of running. A marker that exists
# only to be an anchor cannot drift out from under us like that.
try:
    start = src.index("# >>> redaction-begin")
    end = src.index("# <<< redaction-end")
except ValueError:
    sys.exit("redaction-begin/redaction-end markers missing from burp_logger.py")
ns = {"re": re}
exec(compile(src[start:end], "burp_logger_redaction", "exec"), ns)
ru, rb = ns["_redact_url"], ns["_redact_body"]

URL_CASES = [
    ("hunter2",        "https://t/api?password=hunter2&user=admin"),
    ("S3cret",         "https://admin:S3cret@t/panel"),
    ("31d6cfe0d16ae931b73c59d7e0c089c0",
                       "https://t/api?ntlm=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"),
    ("hunter2",        "https://t/login?pass=hunter2"),
    ("hunter2",        "https://t/login?pw=hunter2"),
    # the 2026-10-09 class: decoration around a known root
    ("hunter2",        "https://t/reg?passwordRepeat=hunter2"),
    ("hunter2",        "https://t/reg?password_confirmation=hunter2"),
    ("hunter2",        "https://t/reg?newPassword=hunter2&user=admin"),
    ("hunter2",        "https://t/reg?password2=hunter2"),
    ("hunter2",        "https://t/api?x-api-key=hunter2"),
    ("hunter2",        "https://t/api?auth_token=hunter2"),
    ("hunter2",        "https://t/api?session_id=hunter2"),
    ("hunter2",        "https://t/2fa?otp=hunter2&mfa=hunter2"),
    ("hunter2",        "https://t/keys?private_key=hunter2"),
    ("hunter2",        "https://t/db?connection_string=hunter2"),
    ("hunter2",        "https://t/api?signature=hunter2"),
    ("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
                       "https://t/pth?h=aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"),
]
BODY_CASES = [
    ("hunter2",        '{"username":"admin","password":"hunter2"}'),
    ("hunter2",        'user=admin&pass=hunter2'),
    ("hunter2",        'user=admin&pwd=hunter2'),
    ("hunter2",        'login=admin&credential=hunter2'),
    ("Summer2026!",    'username=admin&password=Summer2026!'),
    ("payload.sig",    '{"access_token":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}'),
    ("topsecret",      'secret=topsecret&apikey=ABCDEF123456'),
    ("hunter2",        '{"username":"admin","passwordRepeat":"hunter2"}'),
    ("hunter2",        '{"newPassword":"hunter2","oldPassword":"hunter2"}'),
    ("hunter2",        '{"password_confirmation":"hunter2"}'),
    ("hunter2",        'username=admin&passwordRepeat=hunter2'),
    ("hunter2",        'userpass=hunter2&db_pw=hunter2'),
    ("hunter2",        '{"clientSecret":"hunter2"}'),
    ("hunter2",        '{"security_answer":"hunter2"}'),
    ("hunter2",        '{"ssh_key":"hunter2"}'),
    ("hunter2",        'recovery_code=hunter2&backup_code=hunter2'),
    ("abc123deadbeef", 'Authorization: Basic abc123deadbeef=='),
    ("abc123deadbeef", '{"h":"Bearer abc123deadbeef"}'),
]
KEEP_CASES = [
    ("admin",   "https://t/api?password=hunter2&user=admin",  ru),
    ("1001",    "https://t/order?id=1001",                    ru),
    ("admin",   '{"username":"admin","password":"hunter2"}',  rb),
    ("12345",   '{"amount":100,"account":"12345"}',           rb),
    # the client sells tickets and passes: these are ticketing/IDOR evidence,
    # not secrets, and over-redacting them costs us report detail.
    ("1001",    "https://t/api?ticketId=1001",                 ru),
    ("season",  "https://t/api?ticket_type=season",            ru),
    ("ABC123",  "https://t/api?parkTicket=ABC123",             ru),
    ("season",  "https://t/api?passType=season",               ru),
    ("Lucas",   "https://t/api?passenger=Lucas",               ru),
    ("34.2",    "https://t/map?mapPin=34.2",                   ru),
    ("true",    "https://t/api?pinned=true",                   ru),
    ("bff",     "https://t/api?hashtag=bff",                   ru),
    ("Kathleen","https://t/news?author=Kathleen",              ru),
    ("SUMMER20","https://t/api?code=SUMMER20",                 ru),
    ("ride_id", "https://t/api?key=ride_id",                   ru),
    ("Buttercup", '{"passholder":"Buttercup"}',                rb),
]

for secret, case in URL_CASES:
    print("LEAK\t%s\t%s\t%s" % ("yes" if secret in ru(case) else "no", case, ru(case)))
for secret, case in BODY_CASES:
    print("LEAK\t%s\t%s\t%s" % ("yes" if secret in rb(case) else "no", case, rb(case)))
for keep, case, fn in KEEP_CASES:
    print("KEEP\t%s\t%s\t%s" % ("yes" if keep in fn(case) else "no", case, fn(case)))
PY
    if [ -s "$TMP/burp.err" ] && [ ! -s "$TMP/burp.out" ]; then
        bad "could not import burp_logger.py's redaction code"
        echo "       burp_logger.py lost its redaction-begin/redaction-end markers in"
        echo "       commit 9ed57bb (finals), which replaced the redactor with the stale"
        echo "       pre-2026-10-09 copy. Restore it:"
        echo "         git show a99227f:burp_logger.py > burp_logger.py"
        echo "         sed -i '1i # -*- coding: utf-8 -*-' burp_logger.py"
        sed 's/^/       /' "$TMP/burp.err"
    else
        while IFS=$'\t' read -r kind verdict case out; do
            case "$kind:$verdict" in
                LEAK:yes) bad "LEAKED in: $case"; echo "       -> $out" ;;
                LEAK:no)  ok "$case"; [ "$VERBOSE" -eq 1 ] && echo "         -> $out" ;;
                KEEP:yes) ok "kept identity in: $case" ;;
                KEEP:no)  bad "OVER-REDACTED: $case"; echo "       -> $out" ;;
            esac
        done < "$TMP/burp.out"
    fi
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
