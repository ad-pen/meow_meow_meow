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
