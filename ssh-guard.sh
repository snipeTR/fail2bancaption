#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 snipeTR
# =============================================================================
#  ssh-guard.sh  —  fail2ban SSH protection setup wizard  (v1.2.0, English UI)
# =============================================================================
#  Rule presets:
#    STRICT (default) : 4 failures in 1 hour  → 1 week ban · repeat → 99 months · aggressive mode
#    SOFT             : 5 failures in 15 min  → 1 hour ban · repeat → 7 days    · normal mode
#    CUSTOM           : you enter the values
#  IP blocks of the selected ISPs are never banned.
#  Optional: restrict SSH to IPv4 only (disable SSH logins over IPv6).
#  Optional: fetch other ISPs' blocks from RIPE by AS number (IPv4 + IPv6).
#
#  Supported distributions (any with a fail2ban package):
#    Debian / Ubuntu / Mint (apt)     RHEL / Alma / Rocky / CentOS / Oracle (dnf/yum + EPEL)
#    Fedora (dnf)                     openSUSE / SLES (zypper)
#    Arch / Manjaro (pacman)          Alpine (apk)
#  Init: systemd (including socket activation), OpenRC, SysV
#  Firewall: firewalld, nftables, iptables
#
#  The same script with a Turkish UI: ssh-guard-kur.sh
#  Both write the same files, so either one can uninstall what the other installed.
#
#  Usage:
#    sudo bash ssh-guard.sh                      # interactive wizard
#    sudo bash ssh-guard.sh --dry-run            # preview without changing anything
#    sudo bash ssh-guard.sh -y --preset=soft --groups=ttnet,turkcell
#    sudo bash ssh-guard.sh --uninstall
#    bash ssh-guard.sh --help
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
  echo "This script must be run with bash:  sudo bash $0" >&2
  exit 1
fi
if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  echo "This script requires bash 4 or newer (found: $BASH_VERSION)." >&2
  exit 1
fi

set -o pipefail
umask 022
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

SG_VERSION="1.2.0"
SCRIPT_NAME="${0##*/}"
[ "$SCRIPT_NAME" = bash ] && SCRIPT_NAME="ssh-guard.sh"
JAIL_FILE="/etc/fail2ban/jail.d/zz-ssh-guard.local"
F2B_FILE="/etc/fail2ban/fail2ban.d/zz-ssh-guard.local"
SSHD_MAIN="/etc/ssh/sshd_config"
# sshd uses the first value it reads → the drop-in name starts with "00-" so it is read first
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf"
SSHD_MARK="# ssh-guard: SSH IPv4 only (to remove: ssh-guard.sh --uninstall)"
# Marker written by the Turkish version (ssh-guard-kur.sh); recognised on uninstall
SSHD_MARK_ALT="# ssh-guard: SSH yalnizca IPv4 (kaldirmak icin: ssh-guard-kur.sh --uninstall)"
SOCKET_DROPIN_NAME="zz-ssh-guard-ipv4.conf"
LOG_FILE="/var/log/ssh-guard.log"
BACKUP_ROOT="/var/backups/ssh-guard"
BACKTITLE="SSH Guard · fail2ban setup wizard · v$SG_VERSION"
MONTH_S=2629800   # 30.4375 days

# =============================================================================
#  ISP IP BLOCKS
#  Edit labels and blocks here. To add a group, add an ID to GROUP_ORDER and
#  define its G_LABEL / G_CIDRS values.
# =============================================================================
GROUP_ORDER=(ttnet turkcell vodafone ttmobil)
declare -A G_LABEL G_CIDRS

G_LABEL[ttnet]="Türk Telekom / TTNET (fixed line)"
G_CIDRS[ttnet]="78.160.0.0/11 81.212.0.0/14 85.96.0.0/12 88.224.0.0/11 95.0.0.0/12
                176.232.0.0/13 195.174.0.0/15 212.156.0.0/16 212.174.0.0/15"

G_LABEL[turkcell]="Turkcell (mobile)"
G_CIDRS[turkcell]="5.24.0.0/14 31.140.0.0/14 85.110.0.0/16 176.236.0.0/14 178.240.0.0/13
                   213.74.0.0/16"

G_LABEL[vodafone]="Vodafone (mobile)"
G_CIDRS[vodafone]="31.223.0.0/16 46.154.0.0/15 149.140.0.0/16 176.54.0.0/15 185.85.184.0/22
                   213.14.0.0/16"

G_LABEL[ttmobil]="Türk Telekom (mobile)"
G_CIDRS[ttmobil]="5.46.0.0/15 31.145.0.0/16 31.206.0.0/16 46.221.0.0/18 176.88.0.0/14
                  188.56.0.0/13 212.15.0.0/19"

# =============================================================================
#  ISPs FETCHED FROM RIPE (by AS number)
#  If selected, their current IPv4 + IPv6 blocks are downloaded from
#  stat.ripe.net during setup. Other ISPs can be entered by AS number in the wizard.
# =============================================================================
ASN_ORDER=(superonline turknet vodafonenet)
declare -A A_LABEL A_ASN
A_LABEL[superonline]="Turkcell Superonline (fixed line)"; A_ASN[superonline]=34984
A_LABEL[turknet]="TurkNet (fixed line)";                   A_ASN[turknet]=12735
A_LABEL[vodafonenet]="Vodafone Net (fixed line)";          A_ASN[vodafonenet]=15924

# =============================================================================
#  RULE PRESETS
# =============================================================================
#                maxretry findtime bantime repeat mode
PRESET_STRICT=(  4        1h       1w      99mo   aggressive )
PRESET_SOFT=(    5        15m      1h      7d     normal     )

apply_preset() {   # also accepts the Turkish names sert / yumusak
  local -a p
  local id
  case $1 in
    strict|sert)  p=("${PRESET_STRICT[@]}"); id=strict ;;
    soft|yumusak) p=("${PRESET_SOFT[@]}");   id=soft ;;
    *)            return 1 ;;
  esac
  MAXRETRY=${p[0]}; FINDTIME=${p[1]}; BANTIME=${p[2]}; REPEAT=${p[3]}; SSH_MODE=${p[4]}
  PRESET=$id
}

preset_desc() {
  local -a p
  case $1 in strict) p=("${PRESET_STRICT[@]}") ;; soft) p=("${PRESET_SOFT[@]}") ;; esac
  printf '%s failures in %s → %s · repeat → %s · %s' \
    "${p[0]}" "$(human "$(to_seconds "${p[1]}")")" "$(human "$(to_seconds "${p[2]}")")" \
    "$(human "$(to_seconds "${p[3]}")")" "${p[4]}"
}

# =============================================================================
#  Defaults (can be changed on the command line)
# =============================================================================
MODE=install
ASSUME_YES=0
DRY_RUN=0
FORCE_TEXT=0
SEL_GROUPS="__default__"
EXTRA_IGNORE=""
PRESET=strict
apply_preset strict
DISABLE_IPV6=0          # 0 = leave SSH IPv6 alone, 1 = disable (asked in interactive mode)
IPV6_CLI_SET=0
IPV6_FAILED=0
NO_GAUGE=0
SEL_ASNS=""             # AS numbers to fetch from RIPE
ASN_CIDRS=""            # blocks fetched from RIPE
ASN_INFO=""

LOG=""
UI=text
GAUGE=0
GAUGE_PID=""
BACKUP_DIR=""
WROTE_FILES=0
APT_UPDATED=0
IPV6_RESULT=""
NOTES=()
declare -A CLI_OPT
declare -A FILE_STATE   # file → backed | created  (rollback never goes beyond this)

# =============================================================================
#  Helpers
# =============================================================================
if [ -t 1 ]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_C=$'\e[36m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else
  C_R=""; C_G=""; C_Y=""; C_C=""; C_B=""; C_0=""
fi

info() { printf '%s==>%s %s\n' "$C_C" "$C_0" "$*"; }
warn() { printf '%s !%s  %s\n' "$C_Y" "$C_0" "$*" >&2; }
die()  { gauge_close; printf '%s ✖  %s%s\n' "$C_R" "$*" "$C_0" >&2; exit 1; }
log()  { [ -n "$LOG" ] && printf '[%s] %s\n' "$(date '+%F %T')" "$*" >>"$LOG"; return 0; }
# 4>&- : processes that go to the background must not inherit the progress bar's descriptor
run()  { log "\$ $*"; if [ -n "$LOG" ]; then "$@" >>"$LOG" 2>&1 4>&-; else "$@" >/dev/null 2>&1 4>&-; fi; }

usage() {
  local ids; ids=$(IFS=,; echo "${GROUP_ORDER[*]}")
  cat <<EOF
SSH Guard v$SG_VERSION — fail2ban SSH protection setup wizard

Usage: sudo bash $SCRIPT_NAME [options]

  (no options)              Interactive setup wizard
  --dry-run                 Show detection and generated config without changing anything
  --uninstall               Remove the SSH Guard rule (and the IPv6 setting); fail2ban package stays
  -y, --yes                 Install without questions (defaults + given options)

  --preset=strict|soft      Rule preset                        (default: strict)
       strict : $(preset_desc strict)
       soft   : $(preset_desc soft)
  --maxretry=N              Failed attempts before a ban
  --findtime=TIME           Window in which failures are counted
  --bantime=TIME            First ban length
  --repeat=TIME             Ban length for repeat offenders    (e.g. 7d, 1mo, 99mo)
  --repeat-months=N         Same as --repeat=Nmo
  --mode=normal|aggressive  sshd filter mode

  --groups=a,b              Whitelisted ISPs: $ids, all, none
  --ignore=IP,CIDR          Extra IPs / blocks to whitelist (IPv4 or IPv6)
  --asn=N,N                 Fetch these AS numbers' current blocks from RIPE and whitelist them
                            (e.g. 34984 Superonline, 12735 TurkNet, 9121 TTNET incl. IPv6)

  --ipv6-off                Disable SSH over IPv6 (IPv4 only)
  --ipv6-keep               Leave SSH IPv6 alone               (default with -y)

  --text                    Plain-text UI instead of whiptail/dialog
  --no-gauge                Plain-text progress instead of a progress bar
  -h, --help                This help

TIME format: 30m, 1h, 12h, 1d, 7d, 1w, 1mo, 99mo, or seconds.
Values given separately (--maxretry etc.) override the chosen preset.

Examples:
  sudo bash $SCRIPT_NAME
  sudo bash $SCRIPT_NAME --dry-run
  sudo bash $SCRIPT_NAME -y --preset=soft --groups=ttnet,turkcell --ipv6-off
  curl -fsSL <url>/$SCRIPT_NAME | sudo bash
EOF
}

# ---- time ------------------------------------------------------------------
to_seconds() {
  local v=${1// /}
  [[ $v =~ ^([0-9]+)(s|m|h|d|w|mo|y)?$ ]] || return 1
  local n=$((10#${BASH_REMATCH[1]})) u=${BASH_REMATCH[2]:-s}
  case $u in
    s) echo "$n" ;;            m)  echo $((n * 60)) ;;
    h) echo $((n * 3600)) ;;   d)  echo $((n * 86400)) ;;
    w) echo $((n * 604800)) ;; mo) echo $((n * MONTH_S)) ;;
    y) echo $((n * 31557600)) ;;
  esac
}

plural() {   # plural 2 week → "2 weeks"
  if (( $1 == 1 )); then printf '%d %s' "$1" "$2"; else printf '%d %ss' "$1" "$2"; fi
}

human() {
  local s=$1
  if   (( s >= MONTH_S * 12 )); then
    awk -v s="$s" -v m="$MONTH_S" 'BEGIN{ printf "%d months (~%.1f years)", (s+m/2)/m, s/(m*12) }'
  elif (( s >= MONTH_S ));     then plural $(( (s + MONTH_S / 2) / MONTH_S )) month
  elif (( s % 604800 == 0 ));  then plural $((s / 604800)) week
  elif (( s % 86400 == 0 ));   then plural $((s / 86400)) day
  elif (( s % 3600 == 0 ));    then plural $((s / 3600)) hour
  elif (( s % 60 == 0 ));      then plural $((s / 60)) minute
  else plural "$s" second; fi
}

human_count() {
  local n=$1
  if   (( n >= 1000000 )); then awk -v n="$n" 'BEGIN{printf "%.1f million", n/1e6}'
  elif (( n >= 1000 ));    then awk -v n="$n" 'BEGIN{printf "%.1f thousand", n/1e3}'
  else printf '%d' "$n"; fi
}

ver_ge() {   # ver_ge 1.0.2 0.11  → 0 (true)
  local IFS=.
  local -a a=($1) b=($2)
  local i x y
  for ((i = 0; i < 3; i++)); do
    x=$((10#${a[i]:-0})); y=$((10#${b[i]:-0}))
    (( x > y )) && return 0
    (( x < y )) && return 1
  done
  return 0
}

# ---- IP / CIDR -------------------------------------------------------------
is_ipv4() {
  [[ $1 =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  local o
  for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
}
is_cidr4() {
  local b
  if [[ $1 == */* ]]; then
    b=${1#*/}
    [[ $b =~ ^[0-9]{1,2}$ ]] && (( 10#$b <= 32 )) || return 1
  fi
  is_ipv4 "${1%/*}"
}
# Expands an IPv6 address to a 32-digit hex string → REPLY  (embedded IPv4 not supported)
ip6_expand() {
  local a=${1,,} head tail h n i out=""
  local -a H=() T=()
  [[ $a == *:* && $a != *.* ]] || return 1
  if [[ $a == *::* ]]; then
    head=${a%%::*}; tail=${a#*::}
    [[ $tail == *::* ]] && return 1
  else
    head=$a; tail=""
  fi
  [ -n "$head" ] && IFS=: read -ra H <<<"$head"
  [ -n "$tail" ] && IFS=: read -ra T <<<"$tail"
  if [[ $a == *::* ]]; then
    n=$(( 8 - ${#H[@]} - ${#T[@]} )); (( n >= 1 )) || return 1
  else
    (( ${#H[@]} == 8 )) || return 1; n=0
  fi
  for h in "${H[@]}"; do [[ $h =~ ^[0-9a-f]{1,4}$ ]] || return 1; printf -v h '%04x' "0x$h"; out+=$h; done
  for ((i = 0; i < n; i++)); do out+=0000; done
  for h in "${T[@]}"; do [[ $h =~ ^[0-9a-f]{1,4}$ ]] || return 1; printf -v h '%04x' "0x$h"; out+=$h; done
  REPLY=$out
}
is_ip6ish() {   # IPv6 address or block (2001:db8::/32)
  [[ $1 == *:* ]] || return 1
  local b
  if [[ $1 == */* ]]; then
    b=${1#*/}
    [[ $b =~ ^[0-9]{1,3}$ ]] && (( 10#$b <= 128 )) || return 1
  fi
  ip6_expand "${1%/*}"
}
is_ip_or_cidr() { is_cidr4 "$1" || is_ip6ish "$1"; }

hex_prefix_eq() {   # hex_prefix_eq hexA hexB bits  → are the first "bits" bits equal
  local f=$(( $3 / 4 )) r=$(( $3 % 4 )) m
  [ "${1:0:f}" = "${2:0:f}" ] || return 1
  (( r == 0 )) && return 0
  m=$(( (0xF << (4 - r)) & 0xF ))
  (( (16#${1:f:1} & m) == (16#${2:f:1} & m) ))
}
ip6_in_cidr() {   # ip6_in_cidr 2a02:e0::5 2a02:e0::/32
  local b=128 x
  [[ $2 == */* ]] && b=$((10#${2#*/}))
  ip6_expand "$1" || return 1; x=$REPLY
  ip6_expand "${2%/*}" || return 1
  hex_prefix_eq "$x" "$REPLY" "$b"
}
ip6_prefix64() {   # the address's /64 block → REPLY
  ip6_expand "$1" || return 1
  local x=$REPLY i g out=""
  for i in 0 4 8 12; do printf -v g '%x' "0x${x:i:4}"; out+="$g:"; done
  REPLY="${out}:/64"
}
ip_in_any() {   # is an IPv4 or IPv6 address inside the block
  if is_ipv4 "$1"; then is_cidr4 "$2" && ip_in_cidr "$1" "$2"
  else is_ip6ish "$2" && ip6_in_cidr "$1" "$2"; fi
}

ip2int() {
  local IFS=. a b c d
  read -r a b c d <<<"$1"
  REPLY=$(( (10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d ))
}
ip_in_cidr() {   # ip_in_cidr 1.2.3.4 1.2.0.0/16
  local b=32 n m
  [[ $2 == */* ]] && b=$((10#${2#*/}))
  ip2int "${2%/*}"; n=$REPLY
  ip2int "$1"
  m=$(( b == 0 ? 0 : (0xFFFFFFFF << (32 - b)) & 0xFFFFFFFF ))
  (( (REPLY & m) == (n & m) ))
}

# Removes nested and duplicate blocks (IPv4 + IPv6) → DEDUPED array.
# Blocks are sorted from widest to narrowest; each block is compared only with
# the blocks already kept, so thousands of RIPE blocks are processed quickly (n × kept).
dedupe_cidrs() {
  DEDUPED=()
  local -a v4=() n4=() b4=() v6=() h6=() b6=() order=() kn=() kb=() kh=() khb=()
  local c b i j m keep seen=" "
  for c in "$@"; do
    [ -z "$c" ] && continue
    if is_cidr4 "$c"; then
      if [[ $c == */* ]]; then b=$((10#${c#*/})); else b=32; fi
      ip2int "${c%/*}"; v4+=("$c"); n4+=("$REPLY"); b4+=("$b")
    elif is_ip6ish "$c"; then
      ip6_expand "${c%/*}"
      if [[ $c == */* ]]; then b=$((10#${c#*/})); else b=128; fi
      v6+=("$c"); h6+=("$REPLY"); b6+=("$b")
    else
      [[ $seen == *" $c "* ]] || { DEDUPED+=("$c"); seen+="$c "; }
    fi
  done
  if (( ${#v4[@]} )); then
    mapfile -t order < <(for i in "${!v4[@]}"; do echo "${b4[i]} $i"; done | sort -n -k1,1 -k2,2 | awk '{print $2}')
    for i in "${order[@]}"; do
      keep=1
      for j in "${!kn[@]}"; do
        m=$(( kb[j] == 0 ? 0 : (0xFFFFFFFF << (32 - kb[j])) & 0xFFFFFFFF ))
        if (( (n4[i] & m) == (kn[j] & m) )); then keep=0; break; fi
      done
      if (( keep )); then kn+=("${n4[i]}"); kb+=("${b4[i]}"); DEDUPED+=("${v4[i]}"); fi
    done
  fi
  if (( ${#v6[@]} )); then
    mapfile -t order < <(for i in "${!v6[@]}"; do echo "${b6[i]} $i"; done | sort -n -k1,1 -k2,2 | awk '{print $2}')
    for i in "${order[@]}"; do
      keep=1
      for j in "${!kh[@]}"; do
        if hex_prefix_eq "${h6[i]}" "${kh[j]}" "${khb[j]}"; then keep=0; break; fi
      done
      if (( keep )); then kh+=("${h6[i]}"); khb+=("${b6[i]}"); DEDUPED+=("${v6[i]}"); fi
    done
  fi
  return 0
}

v4_ip_total() {   # number of IPv4 addresses, loopback excluded
  local c b t=0
  for c in "$@"; do
    is_cidr4 "$c" || continue
    [[ $c == 127.* ]] && continue
    if [[ $c == */* ]]; then b=$((10#${c#*/})); else b=32; fi
    t=$(( t + (1 << (32 - b)) ))
  done
  echo "$t"
}

group_of_ip() {   # ID of the group that contains the IP
  local ip=$1 g c
  is_ipv4 "$ip" || return 1
  for g in "${GROUP_ORDER[@]}"; do
    for c in ${G_CIDRS[$g]}; do ip_in_cidr "$ip" "$c" && { echo "$g"; return 0; }; done
  done
  return 1
}

# =============================================================================
#  UI layer: whiptail → dialog → plain text
# =============================================================================
pick_ui() {
  UI=text
  if (( ! FORCE_TEXT && ! ASSUME_YES )) && [ -t 0 ] && [ -t 1 ]; then
    if command -v whiptail >/dev/null 2>&1; then UI=whiptail
    elif command -v dialog >/dev/null 2>&1; then UI=dialog; fi
  fi
  if [ "$UI" != text ]; then
    local cm; cm=$(locale charmap 2>/dev/null)
    if [ "$cm" != "UTF-8" ] && locale -a 2>/dev/null | grep -qiE '^c\.utf-?8$'; then
      export LC_ALL=C.UTF-8
    fi
  fi
  local l c
  l=$(tput lines 2>/dev/null || echo 24); c=$(tput cols 2>/dev/null || echo 80)
  UH=$(( l - 4 )); (( UH > 26 )) && UH=26; (( UH < 12 )) && UH=12
  UW=$(( c - 6 )); (( UW > 84 )) && UW=84; (( UW < 50 )) && UW=50
}

text_box() {
  printf '\n%s%s┌─ %s %s\n' "$C_B" "$C_C" "$1" "$C_0"
  printf '%s\n' "$2" | while IFS= read -r line; do printf '%s│%s %s\n' "$C_C" "$C_0" "$line"; done
  printf '%s└─%s\n' "$C_C" "$C_0"
}

ui_msg() {
  case $UI in
    whiptail) whiptail --backtitle "$BACKTITLE" --title "$1" --ok-button "OK" --scrolltext \
                       --msgbox "$2" "$UH" "$UW" ;;
    dialog)   dialog --backtitle "$BACKTITLE" --title "$1" --ok-label "OK" --msgbox "$2" "$UH" "$UW"; clear ;;
    *)        text_box "$1" "$2"
              (( ASSUME_YES )) || read -rp "  Press Enter to continue… " _ ;;
  esac
}

ui_yesno() {   # ui_yesno title text [yes-label] [no-label] [no = default answer is no]
  local y=${3:-Yes} n=${4:-No} defno=${5:-} rc a d=1
  local -a extra=()
  (( ASSUME_YES )) && return 0
  [ "$defno" = no ] && { extra=(--defaultno); d=2; }
  case $UI in
    whiptail) whiptail --backtitle "$BACKTITLE" --title "$1" --yes-button "$y" --no-button "$n" \
                       "${extra[@]}" --scrolltext --yesno "$2" "$UH" "$UW" ;;
    dialog)   dialog --backtitle "$BACKTITLE" --title "$1" --yes-label "$y" --no-label "$n" \
                     "${extra[@]}" --yesno "$2" "$UH" "$UW"; rc=$?; clear; return $rc ;;
    *)        text_box "$1" "$2"
              while :; do
                read -rp "  [1] $y   [2] $n   → your choice ($d): " a || return 1
                case ${a:-$d} in 1) return 0 ;; 2) return 1 ;; esac
              done ;;
  esac
}

ui_input() {   # ui_input title text default → REPLY
  local out rc
  if (( ASSUME_YES )); then REPLY=$3; return 0; fi
  case $UI in
    whiptail) out=$(whiptail --backtitle "$BACKTITLE" --title "$1" --ok-button "OK" \
                     --cancel-button "Cancel" --inputbox "$2" "$UH" "$UW" "$3" 3>&1 1>&2 2>&3); rc=$? ;;
    dialog)   out=$(dialog --backtitle "$BACKTITLE" --title "$1" --ok-label "OK" \
                     --cancel-label "Cancel" --inputbox "$2" "$UH" "$UW" "$3" 3>&1 1>&2 2>&3); rc=$?; clear ;;
    *)        text_box "$1" "$2"
              read -rp "  [${3:-empty}] (- to clear) → " out || return 1
              rc=0; [ -z "$out" ] && out=$3; [ "$out" = "-" ] && out="" ;;
  esac
  REPLY=$out
  return $rc
}

ui_menu() {   # ui_menu title text default  tag description ... → REPLY
  local title=$1 text=$2 def=$3; shift 3
  local -a tags=() descs=()
  local i n out rc a d
  for ((i = 1; i <= $#; i += 2)); do tags+=("${!i}"); n=$((i + 1)); descs+=("${!n}"); done
  if (( ASSUME_YES )); then REPLY=$def; return 0; fi
  case $UI in
    whiptail) out=$(whiptail --backtitle "$BACKTITLE" --title "$title" --ok-button "Select" \
                     --cancel-button "Cancel" --default-item "$def" --menu "$text" "$UH" "$UW" \
                     "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$? ;;
    dialog)   out=$(dialog --backtitle "$BACKTITLE" --title "$title" --ok-label "Select" \
                     --cancel-label "Cancel" --default-item "$def" --menu "$text" "$UH" "$UW" \
                     "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?; clear ;;
    *)        text_box "$title" "$text"
              d=1
              for i in "${!tags[@]}"; do
                [ "${tags[i]}" = "$def" ] && d=$((i + 1))
                printf '   %2d) %s\n' $((i + 1)) "${descs[i]}"
              done
              while :; do
                read -rp "  → your choice ($d): " a || return 1
                a=${a:-$d}
                if [[ $a =~ ^[0-9]+$ ]] && (( a >= 1 && a <= ${#tags[@]} )); then out=${tags[a-1]}; rc=0; break; fi
              done ;;
  esac
  REPLY=$out
  return $rc
}

ui_checklist() {   # ui_checklist title text  tag description ON|OFF ... → PICKED array
  local title=$1 text=$2; shift 2
  local -a tags=() descs=() states=()
  local i out rc ans n
  for ((i = 1; i <= $#; i += 3)); do
    tags+=("${!i}"); n=$((i + 1)); descs+=("${!n}"); n=$((i + 2)); states+=("${!n}")
  done
  PICKED=()
  if (( ASSUME_YES )); then
    for i in "${!tags[@]}"; do [ "${states[i]}" = ON ] && PICKED+=("${tags[i]}"); done
    return 0
  fi
  case $UI in
    whiptail|dialog)
      if [ "$UI" = whiptail ]; then
        out=$(whiptail --backtitle "$BACKTITLE" --title "$title" --separate-output --ok-button "OK" \
              --cancel-button "Cancel" --checklist "$text" "$UH" "$UW" "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?
      else
        out=$(dialog --backtitle "$BACKTITLE" --title "$title" --separate-output --ok-label "OK" \
              --cancel-label "Cancel" --checklist "$text" "$UH" "$UW" "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?
        clear
      fi
      (( rc == 0 )) || return 1
      while IFS= read -r i; do i=${i//\"/}; [ -n "$i" ] && PICKED+=("$i"); done <<<"$out"
      ;;
    *)
      while :; do
        text_box "$title" "$text"
        for i in "${!tags[@]}"; do
          if [ "${states[i]}" = ON ]; then printf '   %s%2d) [x]%s %s\n' "$C_G" $((i + 1)) "$C_0" "${descs[i]}"
          else printf '   %2d) [ ] %s\n' $((i + 1)) "${descs[i]}"; fi
        done
        read -rp "  Type number(s) to toggle (e.g. 1 3), or press Enter to confirm: " ans || return 1
        [ -z "$ans" ] && break
        for n in ${ans//,/ }; do
          if [[ $n =~ ^[0-9]+$ ]] && (( n >= 1 && n <= ${#tags[@]} )); then
            i=$((n - 1))
            if [ "${states[i]}" = ON ]; then states[i]=OFF; else states[i]=ON; fi
          fi
        done
      done
      for i in "${!tags[@]}"; do [ "${states[i]}" = ON ] && PICKED+=("${tags[i]}"); done
      ;;
  esac
  return 0
}

gauge_open() {
  GAUGE=0
  (( NO_GAUGE )) && return 0
  if [ "$UI" = whiptail ] || [ "$UI" = dialog ]; then
    exec 4> >($UI --backtitle "$BACKTITLE" --title "Installing" --gauge "Preparing…" 9 "$UW" 0)
    GAUGE_PID=$!
    GAUGE=1
  fi
}
progress() {
  local p=$1; shift
  log "## $*"
  if (( GAUGE )); then printf 'XXX\n%d\n%s\nXXX\n' "$p" "$*" >&4
  else info "$*"; fi
}
gauge_close() {
  if (( GAUGE )); then
    GAUGE=0
    exec 4>&-
    [ -n "$GAUGE_PID" ] && wait "$GAUGE_PID" 2>/dev/null
    sleep 0.2
    [ "$UI" = dialog ] && clear
  fi
  return 0
}

IPV6_IN_PROGRESS=0
F2B_DONE=0              # fail2ban rule written, tested and running
PKG_INSTALLED_NOW=0     # packages were installed in this run
on_interrupt() {
  trap '' INT TERM       # a second Ctrl+C must not interrupt the rollback
  gauge_close
  echo
  warn "Interrupted by the user."
  local did=0
  if (( WROTE_FILES )); then
    # fail2ban files were written but the install was not finished → roll back
    restore_backup; did=1
    warn "fail2ban settings were restored to their state before the install."
  elif (( F2B_DONE )); then
    # the fail2ban part was finished → deliberately left installed
    did=1
    warn "The fail2ban rule was completed BEFORE the interruption and STAYS INSTALLED:"
    warn "  $JAIL_FILE"
    warn "  $F2B_FILE"
    warn "To remove it:  sudo bash $SCRIPT_NAME --uninstall"
  fi
  if (( IPV6_IN_PROGRESS )); then
    ipv6_files_restore     # only the SSH files touched in this run
    ssh_reload
    did=1
    warn "The SSH IPv6 change was rolled back; SSH runs with its previous settings."
  fi
  if (( PKG_INSTALLED_NOW )) && (( ! F2B_DONE )); then
    did=1
    warn "Packages installed in this run (fail2ban/nftables) remain on the system; they were not configured."
  fi
  (( did )) || warn "No changes were made."
  log "Interrupted by the user (fail2ban_done=$F2B_DONE, ipv6_in_progress=$IPV6_IN_PROGRESS, pkg_installed=$PKG_INSTALLED_NOW)."
  exit 130
}
trap on_interrupt INT TERM

# =============================================================================
#  Detection
# =============================================================================
os_field() { ( . /etc/os-release 2>/dev/null; eval "echo \"\${$1:-}\"" ); }

detect_pm() {
  PM=""
  local p
  for p in apt-get dnf yum zypper pacman apk; do
    command -v "$p" >/dev/null 2>&1 && { PM=$p; return; }
  done
}

detect_init() {
  if [ -d /run/systemd/system ]; then INIT=systemd
  elif command -v rc-service >/dev/null 2>&1; then INIT=openrc
  else INIT=sysv; fi
}

detect_ssh_ports() {
  SSH_PORTS=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -un | paste -sd, -)
  if [ -z "$SSH_PORTS" ]; then
    SSH_PORTS=$(cat "$SSHD_MAIN" /etc/ssh/sshd_config.d/*.conf 2>/dev/null \
                | awk 'tolower($1)=="port"{print $2}' | sort -un | paste -sd, -)
  fi
  SSH_PORTS=${SSH_PORTS:-22}
}

detect_log_source() {
  BACKEND=auto; SSH_UNIT=""; JOURNALMATCH=""; LOGPATH=""
  local u st f
  if [ "$INIT" = systemd ] && command -v journalctl >/dev/null 2>&1; then
    for u in sshd.service ssh.service; do
      st=$(systemctl show -p LoadState "$u" 2>/dev/null | cut -d= -f2)
      if [ "$st" = loaded ]; then
        SSH_UNIT=$(systemctl show -p Id "$u" 2>/dev/null | cut -d= -f2)
        break
      fi
    done
    if [ -n "$SSH_UNIT" ]; then
      BACKEND=systemd
      # OpenSSH ≥ 9.8 authenticates in sshd-session / sshd-auth processes
      JOURNALMATCH="_SYSTEMD_UNIT=$SSH_UNIT + _COMM=sshd + _COMM=sshd-session + _COMM=sshd-auth"
    fi
  fi
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    [ -f "$f" ] && { LOGPATH=$f; break; }
  done
}

detect_firewall() {
  FW=""; BANACTION=""; BANACTION_ALL=""
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    FW=firewalld; BANACTION=firewallcmd-ipset; BANACTION_ALL=firewallcmd-allports
  elif command -v nft >/dev/null 2>&1; then
    FW=nftables; BANACTION=nftables-multiport; BANACTION_ALL=nftables-allports
  elif command -v iptables >/dev/null 2>&1; then
    FW=iptables; BANACTION=iptables-multiport; BANACTION_ALL=iptables-allports
  fi
}

detect_f2b() {
  FB_INSTALLED=0; FB_VER=""
  if command -v fail2ban-client >/dev/null 2>&1; then
    FB_INSTALLED=1
    FB_VER=$(fail2ban-client -V 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)
  fi
  USE_INCREMENT=1
  [ -n "$FB_VER" ] && ! ver_ge "$FB_VER" 0.11 && USE_INCREMENT=0
  return 0
}

detect_client_ip() {
  CLIENT_IP=""
  local c=${SSH_CLIENT:-${SSH_CONNECTION:-}}
  c=${c%% *}
  [ -z "$c" ] && c=$(who -m 2>/dev/null | sed -n 's/.*(\([^)]*\)).*/\1/p')
  c=${c#::ffff:}
  if is_ipv4 "$c" || is_ip6ish "$c"; then CLIENT_IP=$c; fi
}

# Local addresses the SSH ports listen on (netstat if ss is missing)
ssh_listen_addrs() {
  local raw a p
  if command -v ss >/dev/null 2>&1; then
    raw=$(ss -tln 2>/dev/null | awk 'NR>1{print $4}')
  elif command -v netstat >/dev/null 2>&1; then
    raw=$(netstat -tln 2>/dev/null | awk '/LISTEN/{print $4}')
  else
    return 1
  fi
  while IFS= read -r a; do
    for p in ${SSH_PORTS//,/ }; do [[ $a == *:"$p" ]] && printf '%s\n' "$a"; done
  done <<<"$raw"
  return 0
}

detect_ssh_ipv6() {
  SSH_AF=$(sshd -T 2>/dev/null | awk '$1=="addressfamily"{print $2}')
  SSH_AF=${SSH_AF:-any}
  SSHD_HAS_INCLUDE=0
  grep -qsiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$SSHD_MAIN" && SSHD_HAS_INCLUDE=1
  SSH_SOCKET=""
  if [ "$INIT" = systemd ]; then
    local s
    for s in ssh.socket sshd.socket; do
      systemctl is-active --quiet "$s" 2>/dev/null && { SSH_SOCKET=$s; break; }
    done
  fi
  SSH_V6_LISTEN=unknown; SSH_V4_LISTEN=unknown
  local addrs
  if addrs=$(ssh_listen_addrs); then
    SSH_V6_LISTEN=0; SSH_V4_LISTEN=0
    # An IPv6 address has at least two ':' : [::]:22 (ss) or :::22 (netstat)
    grep -qE ':.*:' <<<"$addrs" && SSH_V6_LISTEN=1
    grep -qE '^(\*|[0-9.]+):[0-9]+$' <<<"$addrs" && SSH_V4_LISTEN=1
    # "*:22" can be a single socket covering both IPv4 and IPv6
    grep -qE '^\*:' <<<"$addrs" && [ "$SSH_V6_LISTEN" = 0 ] && [ "$SSH_AF" != inet ] && SSH_V6_LISTEN=1
  fi
}

detect_system() {
  OS_NAME=$(os_field PRETTY_NAME); [ -z "$OS_NAME" ] && OS_NAME=$(os_field NAME)
  OS_NAME=${OS_NAME:-Unknown}
  OS_ID=$(os_field ID); OS_LIKE=$(os_field ID_LIKE); OS_VER=$(os_field VERSION_ID)
  HOST=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo server)
  detect_pm; detect_init; detect_ssh_ports; detect_log_source
  detect_firewall; detect_f2b; detect_client_ip; detect_ssh_ipv6
}

# =============================================================================
#  Settings and config generation
# =============================================================================
parse_args() {
  local a k
  for a in "$@"; do
    case $a in
      -y|--yes)          ASSUME_YES=1 ;;
      --dry-run)         DRY_RUN=1 ;;
      --uninstall)       MODE=uninstall ;;
      --text)            FORCE_TEXT=1 ;;
      --preset=*)        apply_preset "${a#*=}" || die "Unknown preset: ${a#*=}  (valid: strict, soft)" ;;
      --groups=*)        SEL_GROUPS=${a#*=}; SEL_GROUPS=${SEL_GROUPS//,/ } ;;
      --ignore=*)        EXTRA_IGNORE=${a#*=}; EXTRA_IGNORE=${EXTRA_IGNORE//,/ } ;;
      --maxretry=*)      CLI_OPT[MAXRETRY]=${a#*=} ;;
      --findtime=*)      CLI_OPT[FINDTIME]=${a#*=} ;;
      --bantime=*)       CLI_OPT[BANTIME]=${a#*=} ;;
      --repeat=*)        CLI_OPT[REPEAT]=${a#*=} ;;
      --repeat-months=*) CLI_OPT[REPEAT]="${a#*=}mo" ;;
      --mode=*)          CLI_OPT[SSH_MODE]=${a#*=} ;;
      --ipv6-off)        DISABLE_IPV6=1; IPV6_CLI_SET=1 ;;
      --ipv6-keep)       DISABLE_IPV6=0; IPV6_CLI_SET=1 ;;
      --asn=*)           SEL_ASNS=${a#*=} ;;
      --no-gauge)        NO_GAUGE=1 ;;
      -h|--help)         usage; exit 0 ;;
      *)                 usage >&2; echo >&2; die "Unknown option: $a" ;;
    esac
  done
  # Values given separately override the preset
  for k in "${!CLI_OPT[@]}"; do printf -v "$k" '%s' "${CLI_OPT[$k]}"; PRESET=custom; done
  local g ok
  case $SEL_GROUPS in
    __default__|all) SEL_GROUPS="${GROUP_ORDER[*]}" ;;
    none)            SEL_GROUPS="" ;;
    *) for g in $SEL_GROUPS; do
         ok=0; for a in "${GROUP_ORDER[@]}"; do [ "$a" = "$g" ] && ok=1; done
         (( ok )) || die "Unknown ISP group: $g  (valid: ${GROUP_ORDER[*]})"
       done ;;
  esac
  for g in $EXTRA_IGNORE; do is_ip_or_cidr "$g" || die "Invalid IP/CIDR: $g"; done
  normalize_asns "$SEL_ASNS" || die "Invalid AS number:$BAD"
  SEL_ASNS=$REPLY
  return 0
}

normalize_asns() {   # "AS9121, 12735" → REPLY="9121 12735"; invalid ones in BAD
  local a out=""
  BAD=""
  for a in ${1//,/ }; do
    a=${a#[Aa][Ss]}
    if [[ $a =~ ^[0-9]{1,10}$ ]]; then
      [[ " $out " == *" $a "* ]] || out+="${out:+ }$a"
    else
      BAD+=" $a"
    fi
  done
  REPLY=$out
  [ -z "$BAD" ]
}

asn_label() {   # label for a known AS, empty for an unknown one
  local k
  for k in "${ASN_ORDER[@]}"; do [ "${A_ASN[$k]}" = "$1" ] && { printf '%s' "${A_LABEL[$k]}"; return 0; }; done
  return 0
}

http_get() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 30 "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO- -T 30 "$1"
  else return 1; fi
}

fetch_asn_prefixes() {   # prefixes announced by the AS according to RIPE → REPLY
  local j
  j=$(http_get "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$1&sourceapp=ssh-guard") || return 1
  REPLY=$(grep -oE '"prefix": *"[^"]+"' <<<"$j" | sed -E 's/.*"([^"]+)"$/\1/' | tr '\n' ' ')
  [ -n "${REPLY// /}" ]
}

fetch_asns() {   # SEL_ASNS → ASN_CIDRS, ASN_INFO; failed ones → ASN_FAILED
  ASN_CIDRS=""; ASN_INFO=""; ASN_FAILED=""; ASN_NOTOOL=0
  [ -z "$SEL_ASNS" ] && return 0
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    ASN_NOTOOL=1
    ASN_FAILED=" $SEL_ASNS"
    ASN_INFO="   Could not fetch blocks from RIPE: neither curl nor wget was found."
    return 1
  fi
  local a p v4 v6 list lbl
  for a in $SEL_ASNS; do
    lbl=$(asn_label "$a")
    info "Fetching blocks of AS$a${lbl:+ ($lbl)} from RIPE…"
    if fetch_asn_prefixes "$a"; then
      v4=0; v6=0; list=""
      for p in $REPLY; do
        if is_cidr4 "$p"; then v4=$((v4 + 1)); list+=" $p"
        elif is_ip6ish "$p"; then v6=$((v6 + 1)); list+=" $p"; fi
      done
      ASN_CIDRS+="$list"
      ASN_INFO+="   AS$a${lbl:+ $lbl}: $v4 IPv4 + $v6 IPv6 blocks"$'\n'
      log "AS$a: $v4 IPv4 + $v6 IPv6 blocks"
    else
      ASN_INFO+="   AS$a${lbl:+ $lbl}: FAILED (connection or RIPE error)"$'\n'
      ASN_FAILED+=" $a"
      log "AS$a: could not fetch from RIPE"
    fi
  done
  ASN_INFO=${ASN_INFO%$'\n'}
  [ -z "$ASN_FAILED" ]
}

apply_settings() {   # validates and computes the values in seconds; error → ERR
  ERR=""
  if ! [[ $MAXRETRY =~ ^[0-9]+$ ]] || (( 10#$MAXRETRY < 1 || 10#$MAXRETRY > 1000 )); then
    ERR="Failed attempts must be a whole number between 1 and 1000: '$MAXRETRY'"; return 1
  fi
  MAXRETRY=$((10#$MAXRETRY))
  FINDTIME_S=$(to_seconds "$FINDTIME") || { ERR="Invalid time format (counting window): '$FINDTIME'"; return 1; }
  BANTIME_S=$(to_seconds "$BANTIME")   || { ERR="Invalid time format (first ban): '$BANTIME'"; return 1; }
  REPEAT_S=$(to_seconds "$REPEAT")     || { ERR="Invalid time format (repeat ban): '$REPEAT'"; return 1; }
  (( FINDTIME_S > 0 && BANTIME_S > 0 )) || { ERR="Times must be greater than zero."; return 1; }
  (( REPEAT_S >= BANTIME_S )) || { ERR="The repeat ban ($REPEAT) cannot be shorter than the first ban ($BANTIME)."; return 1; }
  (( REPEAT_S <= 100 * 31557600 )) || { ERR="The repeat ban can be at most 100 years."; return 1; }
  case $SSH_MODE in normal|aggressive) ;; *) ERR="Mode must be 'normal' or 'aggressive'."; return 1 ;; esac
  MULT=$(( (REPEAT_S + BANTIME_S - 1) / BANTIME_S ))
  (( MULT < 1 )) && MULT=1
  REPEAT_REAL_S=$(( MULT * BANTIME_S ))
  DBPURGE_S=$(( REPEAT_REAL_S + 30 * 86400 ))
  return 0
}

build_ignore() {
  local -a all=(127.0.0.1/8 ::1)
  local g c
  for g in $SEL_GROUPS; do all+=(${G_CIDRS[$g]}); done
  all+=($ASN_CIDRS $EXTRA_IGNORE)
  dedupe_cidrs "${all[@]}"
  IGNORE_LIST=("${DEDUPED[@]}")
  IGNORE_BLOCKS=0; IGNORE_V6=0
  for c in "${IGNORE_LIST[@]}"; do
    [ "$c" = "127.0.0.1/8" ] || [ "$c" = "::1" ] && continue
    IGNORE_BLOCKS=$((IGNORE_BLOCKS + 1))
    [[ $c == *:* ]] && IGNORE_V6=$((IGNORE_V6 + 1))
  done
  IGNORE_IPS=$(v4_ip_total "${IGNORE_LIST[@]}")
}

format_ignore() {
  local out="ignoreip  =" i=0 c
  for c in "${IGNORE_LIST[@]}"; do
    if (( i > 0 && i % 5 == 0 )); then out+=$'\n'"           "; fi
    out+=" $c"; i=$((i + 1))
  done
  printf '%s' "$out"
}

selected_labels() {
  local g s="" lbl
  for g in $SEL_GROUPS; do s+="${s:+, }${G_LABEL[$g]}"; done
  for g in $SEL_ASNS; do lbl=$(asn_label "$g"); s+="${s:+, }AS$g${lbl:+ $lbl}"; done
  printf '%s' "${s:-(none)}"
}

preset_name() {
  case $PRESET in strict) printf 'Strict' ;; soft) printf 'Soft' ;; *) printf 'Custom' ;; esac
}

build_config() {
  local now ign
  now=$(date '+%F %T')
  ign=$(format_ignore)
  JAIL_CONTENT="# ======================================================================
# SSH Guard — generated by $SCRIPT_NAME v$SG_VERSION
# Date  : $now    Server: $HOST
# Rule  : $(preset_name) — $MAXRETRY failures in $(human "$FINDTIME_S") → $(human "$BANTIME_S") ban
#         Repeat offender → $(human "$REPEAT_REAL_S") ban
# Whitelist: $(selected_labels)
# Re-run the script instead of editing this file by hand.
# To remove: sudo bash $SCRIPT_NAME --uninstall
# ======================================================================

[sshd]
enabled   = true
port      = $SSH_PORTS
mode      = $SSH_MODE
maxretry  = $MAXRETRY
findtime  = $FINDTIME_S
bantime   = $BANTIME_S"
  [ -n "$BANACTION" ] && JAIL_CONTENT+=$'\n'"banaction = $BANACTION"
  if [ "$BACKEND" = systemd ]; then
    JAIL_CONTENT+=$'\n'"backend   = systemd"$'\n'"journalmatch = $JOURNALMATCH"
  else
    JAIL_CONTENT+=$'\n'"backend   = auto"$'\n'"logpath   = ${LOGPATH:-/var/log/auth.log}"
  fi
  if (( USE_INCREMENT )); then
    JAIL_CONTENT+="
# First ban is bantime × 1, every later ban is bantime × $MULT
bantime.increment   = true
bantime.multipliers = 1 $MULT
bantime.maxtime     = $REPEAT_REAL_S"
  fi
  JAIL_CONTENT+=$'\n'"$ign"
  if (( ! USE_INCREMENT )); then
    JAIL_CONTENT+="

# fail2ban < 0.11 has no incremental bans; repeat offenders are caught by recidive
[recidive]
enabled   = true
logpath   = /var/log/fail2ban.log
maxretry  = 2
findtime  = $(( BANTIME_S * 5 ))
bantime   = $REPEAT_REAL_S"
    [ -n "$BANACTION_ALL" ] && JAIL_CONTENT+=$'\n'"banaction = $BANACTION_ALL"
    JAIL_CONTENT+=$'\n'"$ign"
  fi

  local extra=""
  (( ! USE_INCREMENT )) && extra=$'\n'"logtarget  = /var/log/fail2ban.log"
  F2B_CONTENT="# SSH Guard — how long ban history is kept.
# Kept for $(human "$DBPURGE_S") instead of the default 1 day, so repeat offenders
# are remembered and long bans survive a restart.
# (Depending on the version the setting is read under [DEFAULT] or [Definition]; both are written.)
[DEFAULT]
dbpurgeage = $DBPURGE_S$extra

[Definition]
dbpurgeage = $DBPURGE_S$extra"

  SSHD_IPV6_CONTENT="$SSHD_MARK
AddressFamily inet"
  SOCKET_IPV6_CONTENT="# SSH Guard — make the SSH socket listen on IPv4 only
[Socket]
ListenStream="
  local p
  for p in ${SSH_PORTS//,/ }; do SOCKET_IPV6_CONTENT+=$'\n'"ListenStream=0.0.0.0:$p"; done
}

# =============================================================================
#  Screens
# =============================================================================
fb_status_text() {
  if (( FB_INSTALLED )); then printf '%s (installed)' "${FB_VER:-?}"
  elif [ -n "$PM" ]; then printf 'not installed → will be installed with %s' "$PM"
  else printf 'not installed — no package manager found!'; fi
}
log_status_text() {
  if [ "$BACKEND" = systemd ]; then printf 'systemd journal (%s)' "$SSH_UNIT"
  elif [ -n "$LOGPATH" ]; then printf 'file: %s' "$LOGPATH"
  else printf 'not found — will be retried during install'; fi
}
client_status_text() {
  local g
  if [ -z "$CLIENT_IP" ]; then printf 'not detected'; return; fi
  if g=$(group_of_ip "$CLIENT_IP"); then printf '%s  (in %s blocks)' "$CLIENT_IP" "${G_LABEL[$g]}"
  else printf '%s' "$CLIENT_IP"; fi
}
ipv6_status_text() {
  if [ "$SSH_AF" = inet ]; then printf 'off (AddressFamily inet)'
  elif [ "$SSH_V6_LISTEN" = 1 ]; then printf 'on (SSH also listens on IPv6)'
  elif [ "$SSH_V6_LISTEN" = 0 ]; then printf 'on, but SSH is not listening on IPv6 here'
  else printf 'on (AddressFamily %s)' "$SSH_AF"; fi
  [ -n "$SSH_SOCKET" ] && printf ' · via %s' "$SSH_SOCKET"
  return 0
}

screen_welcome() {
  local t
  t="This wizard protects your server against SSH password-guessing attacks.

WHAT IT DOES
  • Installs fail2ban (if missing) and adds an SSH protection rule
  • You choose the rule preset: Strict, Soft or Custom
  • IP blocks of the ISPs you select are never banned
  • Optionally fetches other ISPs' blocks from RIPE by AS number
  • Optionally restricts SSH to IPv4 only (disables SSH over IPv6)
  • Your existing fail2ban settings are kept; the rule goes into its own file

DETECTED SYSTEM
  Server            : $HOST
  Operating system  : $OS_NAME
  Package manager   : ${PM:-not found}
  Init system       : $INIT
  fail2ban          : $(fb_status_text)
  SSH port          : $SSH_PORTS
  SSH IPv6          : $(ipv6_status_text)
  Log source        : $(log_status_text)
  Firewall          : ${FW:-not found → nftables will be installed}
  Your IP           : $(client_status_text)"
  (( DRY_RUN )) && t+=$'\n\n'"  ** DRY RUN: nothing will be changed on this system **"
  ui_yesno "Welcome" "$t" "Continue" "Exit"
}

screen_settings() {
  (( ASSUME_YES )) && return 0
  local def=$PRESET
  ui_menu "Ban rules" "Which rule preset should be used?
Strict: keeps returning attackers out for years.
Soft: lowers the risk of locking yourself out by mistake." "$def" \
    strict "Strict — $(preset_desc strict)" \
    soft   "Soft   — $(preset_desc soft)" \
    custom "Custom — I will enter the values" || return 1
  case $REPLY in
    strict|soft) apply_preset "$REPLY"; apply_settings; return 0 ;;
  esac
  PRESET=custom
  while :; do
    ui_input "Failed attempts" "How many failed attempts before a ban? (1-1000)" "$MAXRETRY" || return 1
    MAXRETRY=$REPLY
    ui_input "Counting window" "Within what time should failed attempts be counted?
Examples: 10m, 15m, 1h, 12h, 1d" "$FINDTIME" || return 1
    FINDTIME=$REPLY
    ui_input "First ban length" "How long should the first ban last?
Examples: 1h, 1d, 1w, 2w" "$BANTIME" || return 1
    BANTIME=$REPLY
    ui_input "Repeat ban" "If an IP that was banned before is caught again, how long should it be banned?
Examples: 7d, 1mo, 12mo, 99mo  (cannot be shorter than the first ban)" "$REPEAT" || return 1
    REPEAT=$REPLY
    if ui_yesno "Filter mode" "Use aggressive mode?

Besides wrong passwords, aggressive mode also counts aborted connections
and invalid handshakes as failures, so bots are caught faster." "Aggressive" "Normal"; then
      SSH_MODE=aggressive
    else
      SSH_MODE=normal
    fi
    apply_settings && return 0
    ui_msg "Invalid value" "$ERR"
  done
}

screen_groups() {
  local -a items=()
  local g st txt
  for g in "${GROUP_ORDER[@]}"; do
    dedupe_cidrs ${G_CIDRS[$g]}
    st=OFF; [[ " $SEL_GROUPS " == *" $g "* ]] && st=ON
    items+=("$g" "$(printf '%-34s %2d blocks · %s IPs' "${G_LABEL[$g]}" "${#DEDUPED[@]}" \
                     "$(human_count "$(v4_ip_total "${DEDUPED[@]}")")")" "$st")
  done
  txt="Connections from the selected ISPs' IP blocks are NEVER banned.
Be sure to select the ISP you connect through; otherwise a few wrong
passwords could lock you out for a long time.

Your IP: $(client_status_text)"
  [ "$UI" != text ] && txt+=$'\n'"[Space] toggle · [Tab] buttons · [Enter] confirm"
  ui_checklist "ISPs to whitelist" "$txt" "${items[@]}" || return 1
  SEL_GROUPS="${PICKED[*]}"
  return 0
}

screen_extra() {
  local bad t
  while :; do
    t="Enter any other IPs or blocks to whitelist (separated by spaces or commas).
Example: 203.0.113.7  198.51.100.0/24  2001:db8::/32

You can leave this empty."
    ui_input "Extra whitelist entries" "$t" "$EXTRA_IGNORE" || return 1
    EXTRA_IGNORE=${REPLY//,/ }
    bad=""
    for t in $EXTRA_IGNORE; do is_ip_or_cidr "$t" || bad+=" $t"; done
    [ -z "$bad" ] && return 0
    (( ASSUME_YES )) && die "Invalid IP/CIDR:$bad"
    ui_msg "Invalid input" "These are not valid IPs/CIDRs:$bad"
  done
}

screen_asn() {
  if (( ! ASSUME_YES )); then
    local -a items=()
    local k a st known custom="" sel=""
    for k in "${ASN_ORDER[@]}"; do
      st=OFF; [[ " $SEL_ASNS " == *" ${A_ASN[$k]} "* ]] && st=ON
      items+=("$k" "$(printf '%-34s AS%s' "${A_LABEL[$k]}" "${A_ASN[$k]}")" "$st")
    done
    for a in $SEL_ASNS; do
      known=0
      for k in "${ASN_ORDER[@]}"; do [ "${A_ASN[$k]}" = "$a" ] && known=1; done
      (( known )) || custom+="${custom:+ }$a"
    done
    ui_checklist "More ISPs (from RIPE)" "The current IP blocks (IPv4 + IPv6) of the selected ISPs are fetched from
the public RIPE NCC database (stat.ripe.net) and added to the whitelist.
Needs internet access; only the AS number is sent to RIPE.

If you don't want this, continue without selecting any." "${items[@]}" || return 1
    for k in "${PICKED[@]}"; do sel+="${sel:+ }${A_ASN[$k]}"; done
    while :; do
      ui_input "Other AS numbers" "You can enter AS numbers for ISPs that are not in the list.
Example: 9121 → TTNET's current IPv4 + IPv6 blocks
Separate with spaces or commas; you can leave this empty." "$custom" || return 1
      normalize_asns "$REPLY" && break
      ui_msg "Invalid input" "Not a valid AS number:$BAD"
    done
    normalize_asns "$sel $REPLY"
    SEL_ASNS=$REPLY
  fi

  local a lbl failed_list msg
  while :; do
    fetch_asns && break
    failed_list=""
    for a in $ASN_FAILED; do lbl=$(asn_label "$a"); failed_list+="   AS$a${lbl:+  $lbl}"$'\n'; done
    if (( ASN_NOTOOL )); then
      msg="This server has neither curl nor wget; blocks cannot be fetched from RIPE."
    else
      msg="Could not reach RIPE (stat.ripe.net), or it returned an invalid response.
Check the internet connection and DNS."
    fi
    if (( ASSUME_YES )); then
      warn "Could not fetch AS blocks:${ASN_FAILED}"
      warn "$msg These ISPs will NOT be whitelisted."
      break
    fi
    ui_yesno "Could not fetch AS blocks" "The blocks of these ISPs could not be fetched from RIPE:
$failed_list
$msg

If you continue without them, connections from these ISPs will NOT
be whitelisted. If your own IP belongs to one of them, the next step
warns you and lets you whitelist your IP on its own." \
      "Retry" "Continue without" || break
  done
  [ -n "$ASN_FAILED" ] && NOTES+=("Blocks of these AS numbers could not be fetched and were NOT whitelisted:${ASN_FAILED}")
  return 0
}

screen_client_ip() {
  CLIENT_COVERED=""
  [ -z "$CLIENT_IP" ] && return 0
  local -a cands=()
  local g c add q
  for g in $SEL_GROUPS; do cands+=(${G_CIDRS[$g]}); done
  cands+=($ASN_CIDRS $EXTRA_IGNORE)
  dedupe_cidrs "${cands[@]}"
  for c in "${DEDUPED[@]}"; do
    if [ "$c" = "$CLIENT_IP" ] || ip_in_any "$CLIENT_IP" "$c"; then
      CLIENT_COVERED=yes; return 0
    fi
  done
  add=$CLIENT_IP
  q="Add this IP to the whitelist? (Recommended)"
  if is_ip6ish "$CLIENT_IP" && ip6_prefix64 "$CLIENT_IP"; then
    add=$REPLY
    q="IPv6 addresses change often because of privacy extensions, so your
/64 block will be whitelisted instead of the single address:
   $add

Add it? (Recommended)"
  fi
  if ui_yesno "Warning: your IP is not whitelisted" \
"The IP you are connected from ($CLIENT_IP) is not in any whitelisted block.

If you enter a wrong password $MAXRETRY times from this IP, you cannot connect
for $(human "$BANTIME_S"), and for $(human "$REPEAT_REAL_S") if it happens again.

$q" "Add" "Don't add"; then
    EXTRA_IGNORE="${EXTRA_IGNORE:+$EXTRA_IGNORE }$add"
    CLIENT_COVERED=added
  else
    CLIENT_COVERED=no
  fi
  return 0
}

screen_ipv6() {
  local client_v6=0 t
  [ -n "$CLIENT_IP" ] && is_ip6ish "$CLIENT_IP" && client_v6=1

  if (( ASSUME_YES )); then
    if (( DISABLE_IPV6 && client_v6 )); then
      DISABLE_IPV6=0
      NOTES+=("--ipv6-off was not applied because you are connected over IPv6.")
    fi
    return 0
  fi
  if [ "$SSH_AF" = inet ]; then
    DISABLE_IPV6=0
    ui_msg "SSH IPv6" "SSH already uses IPv4 only (AddressFamily inet). Nothing to do."
    return 0
  fi

  t="SSH IPv6 state: $(ipv6_status_text)

Disable SSH logins over IPv6?

  • 'AddressFamily inet' is written for sshd, so SSH listens on IPv4 only"
  [ -n "$SSH_SOCKET" ] && t+="
  • $SSH_SOCKET is also set to listen on IPv4 only"
  t+="
  • It is tested with 'sshd -t' first; on error nothing is applied
  • After applying, it checks that SSH listens on IPv4;
    if it doesn't, the change is rolled back automatically
  • Open sessions are not affected, only new connections

Why? The ISP whitelists are IPv4 blocks only. If you don't use IPv6,
disabling it reduces the attack surface."
  [ "$SSH_V6_LISTEN" = 0 ] && t+=$'\n\n'"Note: SSH is not listening on IPv6 on this server right now; disabling it has no practical effect."
  if (( client_v6 )); then
    t+="

!!! YOU ARE CONNECTED OVER IPv6 RIGHT NOW ($CLIENT_IP).
    If you disable it, new connections must use the server's IPv4 address."
  fi
  if ui_yesno "SSH over IPv6" "$t" "Disable IPv6" "Leave it" no; then
    DISABLE_IPV6=1
  else
    DISABLE_IPV6=0
  fi
  return 0
}

summary_text() {
  local g mark cl="" act t v6 asn_txt=""
  [ -n "$SEL_ASNS" ] && asn_txt=$'\n'"MORE ISPs (from RIPE)"$'\n'"$ASN_INFO"$'\n'
  for g in "${GROUP_ORDER[@]}"; do
    if [[ " $SEL_GROUPS " == *" $g "* ]]; then mark="[x]"; else mark="[ ]"; fi
    cl+="   $mark ${G_LABEL[$g]}"$'\n'
  done
  case $CLIENT_COVERED in
    yes)   act="whitelisted ✔" ;;
    added) act="added to the whitelist ✔" ;;
    no)    act="NOT WHITELISTED ✘" ;;
    *)     act="" ;;
  esac
  if (( DISABLE_IPV6 )); then v6="WILL BE DISABLED (IPv4 only)"
  else v6="left alone — $(ipv6_status_text)"; fi
  t="WHITELISTED ISPs
$cl
   Extra entries      : ${EXTRA_IGNORE:-none}
   Your IP            : ${CLIENT_IP:-not detected} ${act}
   Whitelist total    : $IGNORE_BLOCKS blocks · $(human_count "$IGNORE_IPS") IPv4 addresses · $IGNORE_V6 IPv6 blocks
$asn_txt
RULE ($(preset_name))
   $MAXRETRY failed attempts within $(human "$FINDTIME_S") → $(human "$BANTIME_S") ban
   Same IP banned again → $(human "$REPEAT_REAL_S") ban (×$MULT)
   Filter mode: $SSH_MODE · SSH port: $SSH_PORTS · Source: $(log_status_text)

SSH OVER IPv6
   $v6

ACTIONS
"
  if (( FB_INSTALLED )); then t+="   • fail2ban ${FB_VER:-?} is already installed, no package will be installed"$'\n'
  else t+="   • fail2ban will be installed with $PM"$'\n'; fi
  [ -z "$BANACTION" ] && t+="   • No firewall tool found → nftables will be installed"$'\n'
  t+="   • $JAIL_FILE will be written
   • $F2B_FILE will be written
   • fail2ban will be restarted"
  if (( DISABLE_IPV6 )); then
    if (( SSHD_HAS_INCLUDE )); then t+=$'\n'"   • $SSHD_DROPIN will be written"
    else t+=$'\n'"   • 'AddressFamily inet' will be added at the top of $SSHD_MAIN"; fi
    [ -n "$SSH_SOCKET" ] && t+=$'\n'"   • /etc/systemd/system/$SSH_SOCKET.d/$SOCKET_DROPIN_NAME will be written"
    t+=$'\n'"   • The SSH service will be reloaded (open sessions stay open)"
  fi
  t+=$'\n'"   • Previous versions of changed files will be backed up under $BACKUP_ROOT/"
  if grep -qs '^\[sshd\]' /etc/fail2ban/jail.local; then
    t+=$'\n\n'"   ! The [sshd] settings in /etc/fail2ban/jail.local will be overridden
     by this file (jail.local itself is not modified)."
  fi
  (( ! USE_INCREMENT )) && t+=$'\n\n'"   ! fail2ban $FB_VER does not support incremental bans; repeat offenders
     will be caught by the 'recidive' jail."
  printf '%s' "$t"
}

screen_summary() {
  ui_yesno "Summary — ready to install" "$(summary_text)

Start the installation?" "Install" "Cancel"
}

# =============================================================================
#  Install steps — fail2ban
# =============================================================================
pkg_install() {
  case $PM in
    apt-get)
      if (( ! APT_UPDATED )); then run apt-get update -q; APT_UPDATED=1; fi
      DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 run apt-get install -y -q "$@" ;;
    dnf|yum) run "$PM" install -y "$@" ;;
    zypper)  run zypper --non-interactive install --no-recommends "$@" ;;
    pacman)  run pacman -S --needed --noconfirm "$@" || run pacman -Sy --needed --noconfirm "$@" ;;
    apk)     run apk add --no-cache "$@" ;;
    *)       return 1 ;;
  esac
}

is_rhel_like() {   # distributions that need EPEL (not Fedora)
  [ "$OS_ID" = fedora ] && return 1
  case " $OS_ID $OS_LIKE " in *" rhel "*|*" centos "*|*" ol "*|*" rocky "*|*" almalinux "*) return 0 ;; esac
  return 1
}

install_fail2ban() {
  [ -n "$PM" ] || return 1
  pkg_install fail2ban && return 0
  if [[ $PM == dnf || $PM == yum ]] && is_rhel_like; then
    progress 18 "Enabling the EPEL repository for fail2ban…"
    pkg_install epel-release \
      || run "$PM" install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-${OS_VER%%.*}.noarch.rpm" \
      || return 1
    pkg_install fail2ban && return 0
  fi
  return 1
}

f2b_python() {
  local s line
  s=$(command -v fail2ban-server) || return 1
  IFS= read -r line <"$s" || return 1
  line=${line#\#!}
  set -- $line
  if [ "${1##*/}" = env ]; then echo "$2"; else echo "$1"; fi
}
has_py_systemd() {
  local py; py=$(f2b_python) || return 1
  "$py" -c 'import systemd.journal' >/dev/null 2>&1
}
install_py_systemd() {
  case $PM in
    apt-get|zypper) pkg_install python3-systemd ;;
    dnf|yum)        pkg_install python3-systemd || pkg_install fail2ban-systemd || pkg_install systemd-python ;;
    pacman)         pkg_install python-systemd ;;
    *)              return 1 ;;
  esac
}

f2b_test() {
  if [ -z "$FB_VER" ] || ver_ge "$FB_VER" 0.10; then run fail2ban-client -t
  else run fail2ban-client -d; fi
}

svc_restart() {
  case $INIT in
    systemd) run systemctl enable fail2ban; run systemctl restart fail2ban ;;
    openrc)  run rc-update add fail2ban default; run rc-service fail2ban restart ;;
    *)
      if [ -x /etc/init.d/fail2ban ]; then run /etc/init.d/fail2ban restart
      elif command -v service >/dev/null 2>&1 && service fail2ban status >/dev/null 2>&1; then run service fail2ban restart
      else run fail2ban-client restart || run fail2ban-client start; fi ;;
  esac
}

wait_f2b() {
  local i
  for ((i = 0; i < 20; i++)); do
    fail2ban-client ping >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

bk_name() { local n=${1#/etc/}; echo "${n//\//__}"; }

# The state of every file the script changes is kept in FILE_STATE:
#   backed  : the file existed, was backed up and the backup verified → rollback writes it back
#   created : the file did not exist, the script creates it          → rollback deletes it
#   (empty) : the script did not touch this file                     → rollback does NOTHING
# If a backup fails, backup_file returns 1 and the caller does NOT change that file.
backup_file() {
  local f=$1 b
  [ -n "${FILE_STATE[$f]:-}" ] && return 0
  if [ -e "$f" ]; then
    mkdir -p "$BACKUP_DIR" || { log "Could not create backup directory: $BACKUP_DIR"; return 1; }
    b="$BACKUP_DIR/$(bk_name "$f")"
    if cp -p "$f" "$b" && [ "$(cksum <"$f")" = "$(cksum <"$b")" ]; then
      FILE_STATE[$f]=backed
    else
      log "Backup failed or could not be verified: $f"
      rm -f "$b"
      return 1
    fi
  else
    FILE_STATE[$f]=created
  fi
  return 0
}

restore_file() {
  local f=$1 b
  case ${FILE_STATE[$f]:-} in
    backed)
      b="$BACKUP_DIR/$(bk_name "$f")"
      if [ -f "$b" ]; then cat "$b" >"$f"
      else log "WARNING: no backup found for $f, file left untouched."; fi ;;
    created)
      # The main sshd_config is never deleted
      [ "$f" = "$SSHD_MAIN" ] || rm -f "$f" ;;
  esac
  return 0
}

restore_backup() {
  (( WROTE_FILES )) || return 0
  restore_file "$JAIL_FILE"
  restore_file "$F2B_FILE"
  WROTE_FILES=0
  log "fail2ban backup restored."
  fail2ban-client ping >/dev/null 2>&1 && svc_restart
  return 0
}

fail() {
  gauge_close
  log "ERROR: $1"
  restore_backup
  ui_msg "Installation failed" "$1

Your previous fail2ban settings were restored.
Detailed log: $LOG_FILE

Last lines:
$(tail -n 12 "$LOG_FILE" 2>/dev/null)"
  exit 1
}

# =============================================================================
#  Install steps — SSH IPv6
# =============================================================================
socket_dropin_path() { echo "/etc/systemd/system/$SSH_SOCKET.d/$SOCKET_DROPIN_NAME"; }

ssh_reload() {
  case $INIT in
    systemd)
      if [ -n "$SSH_SOCKET" ]; then
        # Socket activation: the socket settings live in systemd; the service must be restarted.
        # ssh.service has KillMode=process, so open sessions stay open.
        run systemctl daemon-reload
        run systemctl restart "$SSH_SOCKET"
        [ -n "$SSH_UNIT" ] && systemctl is-active --quiet "$SSH_UNIT" && run systemctl restart "$SSH_UNIT"
      else
        run systemctl reload "$SSH_UNIT" || run systemctl restart "$SSH_UNIT"
      fi ;;
    openrc)
      run rc-service sshd reload || run rc-service sshd restart ;;
    *)
      local s
      for s in ssh sshd; do
        if [ -x "/etc/init.d/$s" ]; then run "/etc/init.d/$s" reload || run "/etc/init.d/$s" restart; return; fi
      done
      run service ssh reload || run service sshd reload ;;
  esac
}

ipv6_files_restore() {   # only files backed up / created in this run are rolled back
  restore_file "$SSHD_MAIN"
  restore_file "$SSHD_DROPIN"
  [ -n "$SSH_SOCKET" ] && restore_file "$(socket_dropin_path)"
  return 0
}

ipv6_fail() {   # ipv6_fail reason was_reloaded
  ipv6_files_restore
  [ "$2" = 1 ] && ssh_reload
  IPV6_FAILED=1
  IPV6_RESULT="could not be disabled, change rolled back — $1"
  log "IPv6: $IPV6_RESULT"
  return 1
}

# Watches SSH's listening state for up to 15 s after the reload.
# Returns: 0 = listening on IPv4 only           (success)
#          1 = not listening on IPv4            (must be rolled back)
#          2 = IPv4 works, IPv6 listener still open
#          3 = no ss/netstat, could not verify
wait_ssh_state() {
  local i
  for ((i = 0; i < 15; i++)); do
    sleep 1
    detect_ssh_ipv6
    [ "$SSH_V4_LISTEN" = unknown ] && return 3
    [ "$SSH_V4_LISTEN" = 1 ] && [ "$SSH_V6_LISTEN" = 0 ] && return 0
  done
  [ "$SSH_V4_LISTEN" = 1 ] && return 2
  return 1
}

apply_ipv6_off() {
  IPV6_RESULT=""
  if [ "$SSH_AF" = inet ]; then IPV6_RESULT="already off"; return 0; fi
  [ -f "$SSHD_MAIN" ] || { IPV6_FAILED=1; IPV6_RESULT="skipped — $SSHD_MAIN not found"; return 1; }
  command -v sshd >/dev/null 2>&1 || { IPV6_FAILED=1; IPV6_RESULT="skipped — sshd command not found"; return 1; }

  # ALL backups are taken first; if even one fails, no file is touched
  local sd=""
  [ -n "$SSH_SOCKET" ] && sd=$(socket_dropin_path)
  if ! backup_file "$SSHD_MAIN" \
     || { (( SSHD_HAS_INCLUDE )) && ! backup_file "$SSHD_DROPIN"; } \
     || { [ -n "$sd" ] && ! backup_file "$sd"; }; then
    IPV6_FAILED=1
    IPV6_RESULT="skipped — SSH files could not be backed up, nothing was changed"
    log "IPv6: $IPV6_RESULT"
    return 1
  fi

  if (( SSHD_HAS_INCLUDE )); then
    mkdir -p "${SSHD_DROPIN%/*}"
    printf '%s\n' "$SSHD_IPV6_CONTENT" >"$SSHD_DROPIN" && chmod 644 "$SSHD_DROPIN"
  else
    # No Include: the first value wins, so prepend to the main file
    { printf '%s\n' "$SSHD_IPV6_CONTENT"; cat "$BACKUP_DIR/$(bk_name "$SSHD_MAIN")"; } >"$SSHD_MAIN.ssh-guard.tmp" \
      && cat "$SSHD_MAIN.ssh-guard.tmp" >"$SSHD_MAIN"
    rm -f "$SSHD_MAIN.ssh-guard.tmp"
  fi
  if [ -n "$sd" ]; then
    mkdir -p "${sd%/*}"
    printf '%s\n' "$SOCKET_IPV6_CONTENT" >"$sd" && chmod 644 "$sd"
  fi
  log "---- IPv6 ----"$'\n'"$SSHD_IPV6_CONTENT"

  run sshd -t || { ipv6_fail "sshd -t rejected the configuration" 0; return 1; }
  local af
  af=$(sshd -T 2>/dev/null | awk '$1=="addressfamily"{print $2}')
  [ "$af" = inet ] || { ipv6_fail "another AddressFamily line is read earlier in sshd_config (effective: ${af:-?})" 0; return 1; }

  ssh_reload
  local st
  wait_ssh_state; st=$?
  case $st in
    0) IPV6_RESULT="disabled — SSH listens on IPv4 only" ;;
    1) ipv6_fail "SSH did not start listening on IPv4 within 15 seconds" 1
       return 1 ;;
    2) # No lockout risk (IPv4 works); the rollback decision is left to the caller
       IPV6_RESULT="setting written, but SSH still listens on IPv6 after 15 seconds"
       log "IPv6: $IPV6_RESULT"
       return 2 ;;
    3) IPV6_RESULT="disabled (listening addresses not verified: no ss/netstat)"
       NOTES+=("SSH IPv6: ss/netstat not found, so SSH's listening addresses could not be verified. Try connecting in a new session and keep the old one open.") ;;
  esac
  log "IPv6: $IPV6_RESULT"
  return 0
}

# =============================================================================
#  Install flow
# =============================================================================
do_install() {
  BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
  gauge_open

  progress 5 "Checking fail2ban…"
  if (( ! FB_INSTALLED )); then
    progress 10 "Installing fail2ban ($PM)… This can take a few minutes."
    install_fail2ban || fail "Could not install the fail2ban package ($PM)."
    PKG_INSTALLED_NOW=1
    detect_f2b
    (( FB_INSTALLED )) || fail "The package was installed but fail2ban-client was not found."
  fi

  progress 30 "Checking the firewall backend…"
  if [ -z "$BANACTION" ]; then
    pkg_install nftables || fail "No firewall tool was found and nftables could not be installed."
    PKG_INSTALLED_NOW=1
    detect_firewall
    [ -n "$BANACTION" ] || fail "nftables was installed but the 'nft' command was not found."
  fi

  progress 40 "Checking the SSH log source…"
  if [ "$BACKEND" = systemd ] && ! has_py_systemd; then
    progress 42 "Installing the Python systemd module for fail2ban…"
    install_py_systemd
    if ! has_py_systemd; then
      if [ -n "$LOGPATH" ]; then
        BACKEND=auto
        NOTES+=("The Python systemd module could not be installed; watching $LOGPATH instead of the journal.")
      else
        fail "fail2ban cannot read the journal (no python systemd module) and no SSH log file was found."
      fi
    fi
  fi
  if [ "$BACKEND" != systemd ] && [ -z "$LOGPATH" ]; then
    if [ "$INIT" = openrc ]; then
      progress 45 "Starting the syslog service…"
      run rc-update add syslog boot; run rc-service syslog start; sleep 1
      detect_log_source
    fi
    [ -n "$LOGPATH" ] || fail "No SSH log file was found (/var/log/auth.log, /var/log/secure,
/var/log/messages). Make sure a syslog service (rsyslog, syslog-ng,
busybox syslogd) is running."
  fi

  progress 50 "Preparing the configuration…"
  apply_settings || fail "$ERR"
  build_ignore
  build_config

  progress 55 "Backing up existing files…"
  mkdir -p "$BACKUP_DIR" /etc/fail2ban/jail.d /etc/fail2ban/fail2ban.d || fail "Could not create directories."
  backup_file "$JAIL_FILE" && backup_file "$F2B_FILE" \
    || fail "Could not back up the existing fail2ban files (the disk may be full); no file was changed."

  progress 60 "Writing the fail2ban configuration…"
  WROTE_FILES=1
  { printf '%s\n' "$JAIL_CONTENT" >"$JAIL_FILE" && printf '%s\n' "$F2B_CONTENT" >"$F2B_FILE"; } \
    || fail "Could not write the configuration files."
  chmod 644 "$JAIL_FILE" "$F2B_FILE"
  log "---- $JAIL_FILE ----"$'\n'"$JAIL_CONTENT"
  log "---- $F2B_FILE ----"$'\n'"$F2B_CONTENT"

  progress 66 "Testing the fail2ban configuration…"
  f2b_test || fail "The fail2ban configuration test failed."

  progress 74 "Restarting fail2ban…"
  svc_restart
  wait_f2b || fail "The fail2ban service could not be started."

  progress 82 "Checking the SSH jail…"
  sleep 2
  JAIL_STATUS=$(fail2ban-client status sshd 2>&1) || fail "The sshd jail is not active:
$JAIL_STATUS"
  # The fail2ban part is done. Later errors or Ctrl+C do NOT roll it back;
  # the user is told so clearly by on_interrupt and by the IPv6 warning screen.
  WROTE_FILES=0
  F2B_DONE=1

  local rc=0
  if (( DISABLE_IPV6 )); then
    progress 88 "Disabling SSH over IPv6 (tested, up to 15 s)…"
    IPV6_IN_PROGRESS=1
    apply_ipv6_off; rc=$?
    IPV6_IN_PROGRESS=0
  fi

  progress 100 "Done."
  sleep 0.5
  gauge_close

  if (( rc == 2 )); then
    # In -y mode ui_yesno returns "yes" → the safe option, rollback, is applied
    if ui_yesno "SSH still listens on IPv6" "The IPv6 setting was written and SSH works fine on IPv4,
but the IPv6 listener is still open after 15 seconds.

This usually means the SSH service did not recreate its listening
socket; the setting may take effect after the server is rebooted.

  Roll back : SSH settings return to their state before the change (recommended)
  Keep      : the setting stays and takes effect on reboot" "Roll back" "Keep"; then
      ipv6_fail "it was still listening on IPv6 after 15 seconds" 1
    else
      IPV6_RESULT="setting written; SSH still listens on IPv6, takes effect on reboot"
      NOTES+=("SSH IPv6: $IPV6_RESULT")
      log "IPv6: $IPV6_RESULT (user chose to keep it)"
    fi
  fi

  if (( IPV6_FAILED )); then
    ui_msg "Warning: the SSH IPv6 step did not complete" "The fail2ban rule IS INSTALLED and running.

SSH over IPv6 could not be disabled:
   $IPV6_RESULT

Your SSH settings were returned to their state before this step; SSH
works as before and your connection was not affected. The fail2ban
rule is independent of this step, so it was not rolled back.

Detailed log: $LOG_FILE"
  fi

  rmdir "$BACKUP_DIR" 2>/dev/null && BACKUP_DIR=""
  log "Installation finished."
}

screen_done() {
  local banned n t
  banned=$(printf '%s\n' "$JAIL_STATUS" | grep -o 'Currently banned:[[:space:]]*[0-9]*' | grep -o '[0-9]*$')
  t="SSH Guard is installed and running.

STATUS
   fail2ban           : ${FB_VER:-?}
   sshd jail          : active · currently banned: ${banned:-0} IPs
   Log source         : $(log_status_text)
   Firewall           : $BANACTION
   Rule               : $(preset_name) — $MAXRETRY failures / $(human "$FINDTIME_S") → $(human "$BANTIME_S"), repeat → $(human "$REPEAT_REAL_S")
   Whitelist          : $IGNORE_BLOCKS blocks · $(human_count "$IGNORE_IPS") IPv4 addresses · $IGNORE_V6 IPv6 blocks"
  if (( DISABLE_IPV6 )); then t+=$'\n'"   SSH IPv6           : $IPV6_RESULT"
  else t+=$'\n'"   SSH IPv6           : not touched"; fi
  for n in "${NOTES[@]}"; do t+=$'\n'"   ! $n"; done
  t+="

USEFUL COMMANDS
   fail2ban-client status sshd                  # status and banned IPs"
  ver_ge "${FB_VER:-0}" 0.11 && t+="
   fail2ban-client get sshd banip --with-time   # ban expiry times"
  t+="
   fail2ban-client set sshd unbanip <IP>        # unban an IP
   sudo bash $SCRIPT_NAME --uninstall           # remove this rule

FILES
   $JAIL_FILE
   $F2B_FILE"
  if (( DISABLE_IPV6 )) && [[ $IPV6_RESULT == disabled* || $IPV6_RESULT == "setting written"* ]]; then
    if (( SSHD_HAS_INCLUDE )); then t+=$'\n'"   $SSHD_DROPIN"; else t+=$'\n'"   $SSHD_MAIN (top 2 lines)"; fi
    [ -n "$SSH_SOCKET" ] && t+=$'\n'"   $(socket_dropin_path)"
  fi
  t+=$'\n'"   Log    : $LOG_FILE"
  [ -n "$BACKUP_DIR" ] && t+=$'\n'"   Backup : $BACKUP_DIR"
  t+="

If you lock yourself out, log in through your provider's web console
(VNC/KVM) and run 'fail2ban-client set sshd unbanip <IP>'."
  ui_msg "Installation complete ✔" "$t"
  [ "$UI" != text ] && printf '\n%s✔ SSH Guard installed.%s Details: %s\n' "$C_G" "$C_0" "$LOG_FILE"
  return 0
}

show_dry_run() {
  [ "$UI" != text ] && clear
  text_box "DRY RUN — nothing was changed on this system" "$(summary_text)"
  printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$JAIL_FILE" "$C_0" "$JAIL_CONTENT"
  printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$F2B_FILE" "$C_0" "$F2B_CONTENT"
  if (( DISABLE_IPV6 )); then
    if (( SSHD_HAS_INCLUDE )); then printf '\n%s# ---- %s ----%s\n' "$C_B" "$SSHD_DROPIN" "$C_0"
    else printf '\n%s# ---- %s (at the very top of the file) ----%s\n' "$C_B" "$SSHD_MAIN" "$C_0"; fi
    printf '%s\n' "$SSHD_IPV6_CONTENT"
    [ -n "$SSH_SOCKET" ] && printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$(socket_dropin_path)" "$C_0" "$SOCKET_IPV6_CONTENT"
  fi
  if [ -z "$FB_VER" ]; then
    printf '\n%sNote:%s fail2ban is not installed, so its version is unknown; 0.11+ was assumed.\n' "$C_Y" "$C_0"
  fi
}

# =============================================================================
#  Uninstall
# =============================================================================
remove_marked_lines() {   # removes the 2 lines the script added to the main sshd_config
  local tmp="$SSHD_MAIN.ssh-guard.tmp"
  awk -v m1="$SSHD_MARK" -v m2="$SSHD_MARK_ALT" \
      'skip { skip = 0; next } $0 == m1 || $0 == m2 { skip = 1; next } { print }' "$SSHD_MAIN" >"$tmp" \
    && cat "$tmp" >"$SSHD_MAIN"
  rm -f "$tmp"
}

do_uninstall() {
  detect_init
  pick_ui
  detect_log_source
  detect_ssh_ports
  detect_ssh_ipv6
  local -a files=()
  local f sd="" has_mark=0 ssh_changed=0
  [ -n "$SSH_SOCKET" ] && sd=$(socket_dropin_path)
  for f in "$JAIL_FILE" "$F2B_FILE" "$SSHD_DROPIN" $sd; do [ -f "$f" ] && files+=("$f"); done
  grep -qsxF -e "$SSHD_MARK" -e "$SSHD_MARK_ALT" "$SSHD_MAIN" && has_mark=1
  if (( ${#files[@]} == 0 && ! has_mark )); then
    ui_msg "Uninstall" "SSH Guard was not found on this server. Nothing to do."
    return 0
  fi
  local list=""
  for f in "${files[@]}"; do list+="   $f"$'\n'; done
  (( has_mark )) && list+="   the SSH Guard lines in $SSHD_MAIN"$'\n'
  ui_yesno "Remove SSH Guard?" "The following will be removed:
$list
The fail2ban package and your other fail2ban settings stay as they are.
If the SSH IPv6 setting was applied, it is reverted (open sessions are not affected).
Copies of the removed files are kept under $BACKUP_ROOT/." "Remove" "Cancel" || return 1

  LOG=$LOG_FILE; log "=== Uninstall started ==="
  BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-uninstall"
  mkdir -p "$BACKUP_DIR"
  for f in "${files[@]}"; do
    if backup_file "$f"; then
      rm -f "$f"
      [[ $f == "$SSHD_DROPIN" || $f == "$sd" ]] && ssh_changed=1
    else
      NOTES+=("$f was not deleted because it could not be backed up.")
    fi
  done
  if (( has_mark )); then
    if backup_file "$SSHD_MAIN"; then
      remove_marked_lines && ssh_changed=1
    else
      NOTES+=("The SSH Guard lines in $SSHD_MAIN were not removed because the file could not be backed up.")
    fi
  fi
  if (( ssh_changed )); then
    local sshd_err
    if sshd_err=$(sshd -t 2>&1); then
      ssh_reload
    else
      # Instead of reloading sshd with an invalid config, return to the WORKING
      # SSH settings from before the uninstall. sshd is not reloaded; SSH is not affected.
      restore_file "$SSHD_MAIN"
      restore_file "$SSHD_DROPIN"
      [ -n "$sd" ] && restore_file "$sd"
      log "Uninstall: sshd -t error → SSH files restored: $sshd_err"
      NOTES+=("The SSH IPv6 setting was NOT removed. With the SSH Guard lines removed, 'sshd -t' failed:
     $sshd_err
   This error comes from an SSH setting outside SSH Guard. Your SSH settings
   were returned to their working state from before the uninstall and sshd
   was not reloaded; your connection is not affected. Fix the error and run
   --uninstall again.")
    fi
  fi
  detect_f2b
  if (( FB_INSTALLED )); then
    svc_restart
    wait_f2b || warn "fail2ban could not be restarted; check it with 'fail2ban-client -t'."
  fi
  log "Uninstall finished."
  local t="SSH Guard was removed.

Backup : $BACKUP_DIR
The fail2ban package is still installed. To remove it completely,
uninstall the 'fail2ban' package with your package manager."
  for f in "${NOTES[@]}"; do t+=$'\n'"! $f"; done
  ui_msg "Removed" "$t"
}

# =============================================================================
#  Main flow
# =============================================================================
need_root() {
  [ "$(id -u)" -eq 0 ] || die "This requires root:  sudo bash $SCRIPT_NAME $*"
}

main() {
  parse_args "$@"

  # So questions can be read from the keyboard when run as curl | bash
  if (( ! ASSUME_YES )) && [ ! -t 0 ] && [ -r /dev/tty ]; then exec </dev/tty; fi

  if [ "$MODE" = uninstall ]; then
    need_root "--uninstall"
    do_uninstall
    exit $?
  fi
  (( DRY_RUN )) || need_root

  apply_settings || die "$ERR"
  pick_ui
  if [ "$UI" = text ]; then
    printf '\n%s  ╭──────────────────────────────────────────────╮\n' "$C_C"
    printf '  │  SSH Guard · fail2ban setup wizard           │\n'
    printf '  ╰──────────────────────────────────────────────╯%s\n' "$C_0"
  fi
  info "Detecting the system…"
  detect_system

  if (( ! DRY_RUN )); then
    mkdir -p "${LOG_FILE%/*}" && : >>"$LOG_FILE" && LOG=$LOG_FILE
    log "=== SSH Guard v$SG_VERSION install started — $OS_NAME, init=$INIT, pm=${PM:-none}, fail2ban=${FB_VER:-none} ==="
  fi
  if (( ! FB_INSTALLED )) && [ -z "$PM" ]; then
    die "fail2ban is not installed and no supported package manager was found. Install fail2ban manually and run the script again."
  fi

  local quit='ui_msg "Exit" "No changes were made."; exit 1'
  screen_welcome   || eval "$quit"
  screen_settings  || eval "$quit"
  screen_groups    || eval "$quit"
  screen_asn       || eval "$quit"
  screen_extra     || eval "$quit"
  screen_client_ip
  screen_ipv6
  build_ignore
  build_config

  if (( DRY_RUN )); then show_dry_run; exit 0; fi

  screen_summary   || eval "$quit"
  do_install
  screen_done
}

main "$@"
