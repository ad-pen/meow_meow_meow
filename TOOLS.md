# PSUT VAPT — Toolset installed by `all.sh`

Every tool the box build drops, grouped by area. This is the single source of
truth the installer comments point at (`all.sh` references measured sizes here).

**Build it:**

```
bash all.sh              # full suite: base + web + cloud + OT + reporting + AD
bash all.sh --mobile     # ALSO the mobile kit + nuclei-templates (+~2.3 GB)
bash all.sh --no-ad      # skip the AD/internal section (~650 MB)
bash all.sh --ad-only    # ONLY the AD/internal section (== the old ad.sh)
bash smol-all.sh         # emergency "lost a box mid-engagement" build (3–6 min)
```

Legend — **(default)** installs always · **`--mobile`** only with that flag ·
**AD** is the AD/internal section (skipped by `--no-ad`, the only thing `--ad-only` runs).

---

## Scanning & recon (default)
nmap · masscan · gobuster · feroxbuster · ffuf · dirsearch · nuclei · nikto ·
whatweb · wfuzz · dnsrecon · enum4linux · nbtscan · onesixtyone · snmp ·
sipvicious · smbclient · smbmap · smtp-user-enum · oscanner · tnscmd10g ·
sslscan · redis-tools

## Web / app testing (default)
**Burp Suite Community** (latest jar from PortSwigger — logging extension wired in) ·
jwt_tool · arjun · phpggc · ysoserial · cyberchef · steghide · binwalk · exiftool

## Passwords & hashes (default)
hydra · john · hashcat · seclists · Kali wordlists · rockyou

## Network, pivoting & traffic (default)
netcat-traditional · socat · proxychains4 · sshuttle · **chisel** · wireshark ·
tcpdump · masscan · aircrack-ng
(**ligolo-ng** — routed-TUN pivot — ships in the AD section)

## Privilege escalation → `~/dropzone/privesc/` (default)
linpeas · winpeas.exe · PrivescCheck.ps1 · privesc.ps1 · pspy64 ·
username-anarchy · upshell (TTY-upgrade helper)

## Cloud — AWS (default)
awscli · pacu · principalmapper (pmapper — IAM privesc paths)

## Cloud — Azure / Entra ID (default)
azure-cli · roadtools/roadrecon · AzureHound (feeds BloodHound CE)

## Go web tools → `~/go/bin/` (default)
httpx · subfinder · httprobe · waybackurls

## OT / ICS (default) — ⚠️ read-only doctrine, see `all.sh` comments
asyncua (OPC-UA) · icspacket (DNP3 / MMS / IEC-104 / CIP / BACnet) ·
opcattack · modbuster

## Reporting pipeline (default)
tesseract-ocr · python3-docx · python3-openpyxl · python3-pil ·
python3-pytesseract · PyMuPDF (fitz) · libreoffice-writer

## Shell / runtime / build (default)
tmux · screen · terminator · remmina · rlwrap · mc · flameshot · scrot · maim ·
docker.io · docker-compose · git · curl · wget · unzip ·
openjdk-11-jdk + default-jdk (JDK 21) · python3-pwntools · requests ·
beautifulsoup4 · build-essential · cmake · ninja-build · pkg-config

---

## AD / Internal (AD section — `--no-ad` skips, `--ad-only` runs only this)

**Core:** impacket-scripts · netexec (nxc) · certipy-ad · evil-winrm ·
responder · ldap-utils (ldapsearch) · krb5-user (kinit/klist) · freerdp3-x11
(xfreerdp3) · ntpsec-ntpdate (clock-skew fix)

**Graphing — TWO stacks, do NOT mix collections (ingest fails silently):**
- **BloodHound CE** (on Kali) ← bloodhound-ce-python · SharpHound 2.x · AzureHound
- **BloodHound 4.3.1 legacy** (Windows box) ← bloodhound.py · SharpHound 1.x
- neo4j (for legacy tooling)

**Kerberos / certs / coercion:** Kerbrute · targetedKerberoast · PKINITtools ·
pywhisker (shadow creds) · krbrelayx (printerbug / PetitPotam relay) ·
Certipy · gMSADumper · KeyTabExtract

**Enumeration / lateral:** PowerView.py · bloodyAD · windapsearch · PowerUpSQL
(MSSQL) · aardwolf

**Exploits (cloned, read first):**
- **Certighost — CVE-2026-54121** (AD CS → DC cert → DCSync). Unvetted PoC; enumerate read-only with `certipy find … -vulnerable` first.
- **CVE-2023-29360** (MSKSSRV.SYS LPE) — source only, build during prep.

### Windows payload set → `~/dropzone/windows/` (served to targets over HTTP/SMB)
mimikatz.exe · Rubeus & Ghostpack binaries · PrintSpoofer64 · GodPotato-NET4 ·
JuicyPotato · SeManageVolumeExploit · SharpEfsPotato (built w/ mono) ·
LaZagne.exe · accesschk64 · PSTools (PsExec…) · adPEAS.ps1 · PowerView.ps1 ·
Powermad.ps1 · Invoke-RunasCs.ps1 · SessionGopher.ps1 · Invoke-PowerShellTcp.ps1 ·
ligolo agent (Windows + Linux)

---

## Mobile kit (`--mobile` only)
jadx · apktool · adb · frida-tools · **MobSF** (static/dynamic APK/IPA analysis, docker image) · Android Studio · nuclei-templates (full clone)

---

## Measured sizes & timings

| Item | Cost |
|---|---|
| **Full default build** | ~25–30 min (download-bound) |
| `smol-all.sh` (emergency) | 3–6 min |
| Burp Suite Community | 653 MB download |
| seclists | ~2 GB |
| azure-cli (+deps) | ~175 MB |
| `--no-ad` saves | ~650 MB (BloodHound CE, neo4j, Windows payloads) |
| **`--mobile` adds** | **~5 GB** — nuclei-templates 731 MB (full history) + Android Studio 1.5 GB download / ~4 GB disk + MobSF docker image ~2.5 GB |

## Deliberately NOT installed (so nobody re-adds them)
- **zaproxy** — second intercepting proxy we don't use; Burp is the one wired into the evidence log.
- **ScoutSuite** — pulled ~1.7 GB of Oracle/Alibaba/GCP/DO SDKs for ~7 min; one command if ever needed (`pip install scoutsuite --break-system-packages`).
- **PowerUp.ps1** — PowerSploit archived/unmaintained; covered by winPEAS + PrivescCheck.
- **BloodHound on the Windows box** — can't run CE there; legacy viewer only.

---
*Generated from `all.sh` / `lib.sh`. Keep in step when the build changes.*
