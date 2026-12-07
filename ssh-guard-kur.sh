#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 snipeTR
# =============================================================================
#  ssh-guard-kur.sh  —  fail2ban ile SSH koruma kurulum sihirbazı  (v1.2.0)
# =============================================================================
#  Hazır kural setleri:
#    SERT (varsayılan) : 1 saat içinde 4 hata → 1 hafta yasak · tekrar → 99 ay · agresif mod
#    YUMUŞAK           : 15 dk içinde 5 hata  → 1 saat yasak  · tekrar → 7 gün · normal mod
#    ÖZEL              : değerleri kendiniz girersiniz
#  Seçilen operatörlerin IP blokları hiçbir zaman yasaklanmaz.
#  İsteğe bağlı: SSH'yi yalnızca IPv4'e indirme (IPv6 girişini kapatma).
#  İsteğe bağlı: başka operatörlerin bloklarını AS numarasıyla RIPE'tan çekme (IPv4 + IPv6).
#
#  Desteklenen dağıtımlar (fail2ban paketi olan hepsi):
#    Debian / Ubuntu / Mint (apt)     RHEL / Alma / Rocky / CentOS / Oracle (dnf/yum + EPEL)
#    Fedora (dnf)                     openSUSE / SLES (zypper)
#    Arch / Manjaro (pacman)          Alpine (apk)
#  Init: systemd (socket activation dahil), OpenRC, SysV
#  Güvenlik duvarı: firewalld, nftables, iptables
#
#  Kullanım:
#    sudo bash ssh-guard-kur.sh                  # etkileşimli sihirbaz
#    sudo bash ssh-guard-kur.sh --dry-run        # hiçbir şeyi değiştirmeden önizle
#    sudo bash ssh-guard-kur.sh -y --preset=yumusak --groups=ttnet,turkcell
#    sudo bash ssh-guard-kur.sh --uninstall
#    bash ssh-guard-kur.sh --help
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
  echo "Bu betik bash ile çalıştırılmalı:  sudo bash $0" >&2
  exit 1
fi
if [ "${BASH_VERSINFO[0]}" -lt 4 ]; then
  echo "Bu betik bash 4 veya üstünü gerektirir (mevcut: $BASH_VERSION)." >&2
  exit 1
fi

set -o pipefail
umask 022
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

SG_VERSION="1.2.0"
SCRIPT_NAME="${0##*/}"
[ "$SCRIPT_NAME" = bash ] && SCRIPT_NAME="ssh-guard-kur.sh"
JAIL_FILE="/etc/fail2ban/jail.d/zz-ssh-guard.local"
F2B_FILE="/etc/fail2ban/fail2ban.d/zz-ssh-guard.local"
SSHD_MAIN="/etc/ssh/sshd_config"
# sshd'de ilk okunan değer geçerlidir → drop-in adı "00-" ile başlar ki diğerlerinden önce okunsun
SSHD_DROPIN="/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf"
SSHD_MARK="# ssh-guard: SSH yalnizca IPv4 (kaldirmak icin: ssh-guard-kur.sh --uninstall)"
# İngilizce sürümün (ssh-guard.sh) yazdığı işaret; kaldırmada o da tanınır
SSHD_MARK_ALT="# ssh-guard: SSH IPv4 only (to remove: ssh-guard.sh --uninstall)"
SOCKET_DROPIN_NAME="zz-ssh-guard-ipv4.conf"
LOG_FILE="/var/log/ssh-guard-kur.log"
BACKUP_ROOT="/var/backups/ssh-guard"
BACKTITLE="SSH Guard · fail2ban kurulum sihirbazı · v$SG_VERSION"
MONTH_S=2629800   # 30.4375 gün

# =============================================================================
#  OPERATÖR IP BLOKLARI
#  Etiketleri ve blokları buradan düzenleyebilirsiniz. Yeni grup eklemek için
#  GROUP_ORDER'a bir kimlik ekleyip G_LABEL / G_CIDRS değerlerini tanımlayın.
# =============================================================================
GROUP_ORDER=(ttnet turkcell vodafone ttmobil)
declare -A G_LABEL G_CIDRS

G_LABEL[ttnet]="Türk Telekom / TTNET (sabit hat)"
G_CIDRS[ttnet]="78.160.0.0/11 81.212.0.0/14 85.96.0.0/12 88.224.0.0/11 95.0.0.0/12
                176.232.0.0/13 195.174.0.0/15 212.156.0.0/16 212.174.0.0/15"

G_LABEL[turkcell]="Turkcell (mobil)"
G_CIDRS[turkcell]="5.24.0.0/14 31.140.0.0/14 85.110.0.0/16 176.236.0.0/14 178.240.0.0/13
                   213.74.0.0/16"

G_LABEL[vodafone]="Vodafone (mobil)"
G_CIDRS[vodafone]="31.223.0.0/16 46.154.0.0/15 149.140.0.0/16 176.54.0.0/15 185.85.184.0/22
                   213.14.0.0/16"

G_LABEL[ttmobil]="Türk Telekom (mobil)"
G_CIDRS[ttmobil]="5.46.0.0/15 31.145.0.0/16 31.206.0.0/16 46.221.0.0/18 176.88.0.0/14
                  188.56.0.0/13 212.15.0.0/19"

# =============================================================================
#  RIPE'TAN ÇEKİLEN OPERATÖRLER (AS numarasıyla)
#  Seçilirse güncel IPv4 + IPv6 blokları kurulum sırasında stat.ripe.net'ten
#  alınır. Listede olmayan operatörler için sihirbazda AS numarası yazılabilir.
# =============================================================================
ASN_ORDER=(superonline turknet vodafonenet)
declare -A A_LABEL A_ASN
A_LABEL[superonline]="Turkcell Superonline (sabit hat)"; A_ASN[superonline]=34984
A_LABEL[turknet]="TurkNet (sabit hat)";                   A_ASN[turknet]=12735
A_LABEL[vodafonenet]="Vodafone Net (sabit hat)";          A_ASN[vodafonenet]=15924

# =============================================================================
#  HAZIR KURAL SETLERİ
# =============================================================================
#                 maxretry findtime bantime repeat mode
PRESET_SERT=(     4        1h       1w      99mo   aggressive )
PRESET_YUMUSAK=(  5        15m      1h      7d     normal     )

apply_preset() {   # İngilizce adları da kabul eder: strict / soft
  local -a p
  local id
  case $1 in
    sert|strict)  p=("${PRESET_SERT[@]}");    id=sert ;;
    yumusak|soft) p=("${PRESET_YUMUSAK[@]}"); id=yumusak ;;
    *)            return 1 ;;
  esac
  MAXRETRY=${p[0]}; FINDTIME=${p[1]}; BANTIME=${p[2]}; REPEAT=${p[3]}; SSH_MODE=${p[4]}
  PRESET=$id
}

preset_desc() {
  local -a p
  case $1 in sert) p=("${PRESET_SERT[@]}") ;; yumusak) p=("${PRESET_YUMUSAK[@]}") ;; esac
  printf '%s içinde %s hata → %s · tekrar → %s · %s' \
    "$(human "$(to_seconds "${p[1]}")")" "${p[0]}" "$(human "$(to_seconds "${p[2]}")")" \
    "$(human "$(to_seconds "${p[3]}")")" "${p[4]}"
}

# =============================================================================
#  Varsayılan ayarlar (komut satırından değiştirilebilir)
# =============================================================================
MODE=install
ASSUME_YES=0
DRY_RUN=0
FORCE_TEXT=0
SEL_GROUPS="__default__"
EXTRA_IGNORE=""
PRESET=sert
apply_preset sert
DISABLE_IPV6=0          # 0 = SSH IPv6'ya dokunma, 1 = kapat (etkileşimli modda sorulur)
IPV6_CLI_SET=0
IPV6_FAILED=0
NO_GAUGE=0
SEL_ASNS=""             # RIPE'tan çekilecek AS numaraları
ASN_CIDRS=""            # RIPE'tan gelen bloklar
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
declare -A FILE_STATE   # dosya → backed | created  (geri alma bunun dışına çıkmaz)

# =============================================================================
#  Yardımcılar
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
# 4>&- : arka plana geçen süreçler ilerleme çubuğunun tanıtıcısını devralmasın
run()  { log "\$ $*"; if [ -n "$LOG" ]; then "$@" >>"$LOG" 2>&1 4>&-; else "$@" >/dev/null 2>&1 4>&-; fi; }

usage() {
  local ids; ids=$(IFS=,; echo "${GROUP_ORDER[*]}")
  cat <<EOF
SSH Guard v$SG_VERSION — fail2ban SSH koruma kurulum sihirbazı

Kullanım: sudo bash $SCRIPT_NAME [seçenekler]

  (seçeneksiz)              Etkileşimli kurulum sihirbazı
  --dry-run                 Hiçbir şeyi değiştirmeden algılamayı ve yapılandırmayı göster
  --uninstall               SSH Guard kuralını (ve IPv6 ayarını) kaldır; fail2ban paketi kalır
  -y, --yes                 Soru sormadan kur (varsayılanlar + verilen seçenekler)

  --preset=sert|yumusak     Hazır kural seti                  (varsayılan: sert)
       sert    : $(preset_desc sert)
       yumusak : $(preset_desc yumusak)
  --maxretry=N              Yasak için hatalı deneme sayısı
  --findtime=SÜRE           Denemelerin sayıldığı süre
  --bantime=SÜRE            İlk yasak süresi
  --repeat=SÜRE             Tekrar eden IP için yasak süresi  (ör. 7d, 1mo, 99mo)
  --repeat-months=N         --repeat=Nmo ile aynı
  --mode=normal|aggressive  sshd filtre modu

  --groups=a,b              Muaf operatörler: $ids, all, none
  --ignore=IP,CIDR          Ek olarak muaf tutulacak IP / bloklar (IPv4 ya da IPv6)
  --asn=N,N                 Bu AS numaralarının güncel bloklarını RIPE'tan çekip muaf tut
                            (ör. 34984 Superonline, 12735 TurkNet, 9121 TTNET IPv6 dahil)

  --ipv6-off                SSH'de IPv6 girişini kapat (yalnızca IPv4)
  --ipv6-keep               SSH IPv6 ayarına dokunma         (-y ile varsayılan)

  --text                    whiptail/dialog yerine düz metin arayüz
  --no-gauge                Kurulumda ilerleme çubuğu yerine düz metin ilerleme
  -h, --help                Bu yardım

SÜRE biçimi: 30m, 1h, 12h, 1d, 7d, 1w, 1mo, 99mo  ya da saniye.
Ayrı verilen değerler (--maxretry vb.) seçilen hazır setin üzerine yazılır.

Örnekler:
  sudo bash $SCRIPT_NAME
  sudo bash $SCRIPT_NAME --dry-run
  sudo bash $SCRIPT_NAME -y --preset=yumusak --groups=ttnet,turkcell --ipv6-off
  curl -fsSL <adres>/$SCRIPT_NAME | sudo bash
EOF
}

# ---- süre ------------------------------------------------------------------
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

human() {
  local s=$1
  if   (( s >= MONTH_S * 12 )); then
    awk -v s="$s" -v m="$MONTH_S" 'BEGIN{ printf "%d ay (~%.1f yıl)", (s+m/2)/m, s/(m*12) }'
  elif (( s >= MONTH_S ));     then printf '%d ay' $(( (s + MONTH_S / 2) / MONTH_S ))
  elif (( s % 604800 == 0 ));  then printf '%d hafta' $((s / 604800))
  elif (( s % 86400 == 0 ));   then printf '%d gün' $((s / 86400))
  elif (( s % 3600 == 0 ));    then printf '%d saat' $((s / 3600))
  elif (( s % 60 == 0 ));      then printf '%d dakika' $((s / 60))
  else printf '%d saniye' "$s"; fi
}

human_count() {
  local n=$1
  if   (( n >= 1000000 )); then awk -v n="$n" 'BEGIN{printf "%.1f milyon", n/1e6}'
  elif (( n >= 1000 ));    then awk -v n="$n" 'BEGIN{printf "%.1f bin", n/1e3}'
  else printf '%d' "$n"; fi
}

ver_ge() {   # ver_ge 1.0.2 0.11  → 0 (doğru)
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
# IPv6 adresini 32 haneli onaltılık dizgeye açar → REPLY  (gömülü IPv4 desteklenmez)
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
is_ip6ish() {   # IPv6 adres ya da blok (2001:db8::/32)
  [[ $1 == *:* ]] || return 1
  local b
  if [[ $1 == */* ]]; then
    b=${1#*/}
    [[ $b =~ ^[0-9]{1,3}$ ]] && (( 10#$b <= 128 )) || return 1
  fi
  ip6_expand "${1%/*}"
}
is_ip_or_cidr() { is_cidr4 "$1" || is_ip6ish "$1"; }

hex_prefix_eq() {   # hex_prefix_eq hexA hexB bit  → ilk "bit" bit aynı mı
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
ip6_prefix64() {   # adresin /64 bloğu → REPLY
  ip6_expand "$1" || return 1
  local x=$REPLY i g out=""
  for i in 0 4 8 12; do printf -v g '%x' "0x${x:i:4}"; out+="$g:"; done
  REPLY="${out}:/64"
}
ip_in_any() {   # IPv4 ya da IPv6 adresin bloğa dahil olup olmadığı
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

# İç içe geçen ve tekrarlanan blokları ayıklar (IPv4 + IPv6) → DEDUPED dizisi.
# Bloklar genişten dara sıralanır; her blok yalnızca tutulanlarla karşılaştırılır.
# Böylece RIPE'tan gelen binlerce blok da hızlı işlenir (n × tutulan).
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

v4_ip_total() {   # loopback hariç IPv4 adres sayısı
  local c b t=0
  for c in "$@"; do
    is_cidr4 "$c" || continue
    [[ $c == 127.* ]] && continue
    if [[ $c == */* ]]; then b=$((10#${c#*/})); else b=32; fi
    t=$(( t + (1 << (32 - b)) ))
  done
  echo "$t"
}

group_of_ip() {   # IP'yi kapsayan grup kimliği
  local ip=$1 g c
  is_ipv4 "$ip" || return 1
  for g in "${GROUP_ORDER[@]}"; do
    for c in ${G_CIDRS[$g]}; do ip_in_cidr "$ip" "$c" && { echo "$g"; return 0; }; done
  done
  return 1
}

# =============================================================================
#  Arayüz katmanı: whiptail → dialog → düz metin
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
    whiptail) whiptail --backtitle "$BACKTITLE" --title "$1" --ok-button "Tamam" --scrolltext \
                       --msgbox "$2" "$UH" "$UW" ;;
    dialog)   dialog --backtitle "$BACKTITLE" --title "$1" --ok-label "Tamam" --msgbox "$2" "$UH" "$UW"; clear ;;
    *)        text_box "$1" "$2"
              (( ASSUME_YES )) || read -rp "  Devam etmek için Enter… " _ ;;
  esac
}

ui_yesno() {   # ui_yesno başlık metin [evet-etiketi] [hayır-etiketi] [no = varsayılan hayır]
  local y=${3:-Evet} n=${4:-Hayır} defno=${5:-} rc a d=1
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
                read -rp "  [1] $y   [2] $n   → seçiminiz ($d): " a || return 1
                case ${a:-$d} in 1) return 0 ;; 2) return 1 ;; esac
              done ;;
  esac
}

ui_input() {   # ui_input başlık metin varsayılan → REPLY
  local out rc
  if (( ASSUME_YES )); then REPLY=$3; return 0; fi
  case $UI in
    whiptail) out=$(whiptail --backtitle "$BACKTITLE" --title "$1" --ok-button "Tamam" \
                     --cancel-button "Vazgeç" --inputbox "$2" "$UH" "$UW" "$3" 3>&1 1>&2 2>&3); rc=$? ;;
    dialog)   out=$(dialog --backtitle "$BACKTITLE" --title "$1" --ok-label "Tamam" \
                     --cancel-label "Vazgeç" --inputbox "$2" "$UH" "$UW" "$3" 3>&1 1>&2 2>&3); rc=$?; clear ;;
    *)        text_box "$1" "$2"
              read -rp "  [${3:-boş}] (temizlemek için -) → " out || return 1
              rc=0; [ -z "$out" ] && out=$3; [ "$out" = "-" ] && out="" ;;
  esac
  REPLY=$out
  return $rc
}

ui_menu() {   # ui_menu başlık metin varsayılan  etiket açıklama ... → REPLY
  local title=$1 text=$2 def=$3; shift 3
  local -a tags=() descs=()
  local i n out rc a d
  for ((i = 1; i <= $#; i += 2)); do tags+=("${!i}"); n=$((i + 1)); descs+=("${!n}"); done
  if (( ASSUME_YES )); then REPLY=$def; return 0; fi
  case $UI in
    whiptail) out=$(whiptail --backtitle "$BACKTITLE" --title "$title" --ok-button "Seç" \
                     --cancel-button "Vazgeç" --default-item "$def" --menu "$text" "$UH" "$UW" \
                     "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$? ;;
    dialog)   out=$(dialog --backtitle "$BACKTITLE" --title "$title" --ok-label "Seç" \
                     --cancel-label "Vazgeç" --default-item "$def" --menu "$text" "$UH" "$UW" \
                     "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?; clear ;;
    *)        text_box "$title" "$text"
              d=1
              for i in "${!tags[@]}"; do
                [ "${tags[i]}" = "$def" ] && d=$((i + 1))
                printf '   %2d) %s\n' $((i + 1)) "${descs[i]}"
              done
              while :; do
                read -rp "  → seçiminiz ($d): " a || return 1
                a=${a:-$d}
                if [[ $a =~ ^[0-9]+$ ]] && (( a >= 1 && a <= ${#tags[@]} )); then out=${tags[a-1]}; rc=0; break; fi
              done ;;
  esac
  REPLY=$out
  return $rc
}

ui_checklist() {   # ui_checklist başlık metin  etiket açıklama ON|OFF ... → PICKED dizisi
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
        out=$(whiptail --backtitle "$BACKTITLE" --title "$title" --separate-output --ok-button "Tamam" \
              --cancel-button "Vazgeç" --checklist "$text" "$UH" "$UW" "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?
      else
        out=$(dialog --backtitle "$BACKTITLE" --title "$title" --separate-output --ok-label "Tamam" \
              --cancel-label "Vazgeç" --checklist "$text" "$UH" "$UW" "${#tags[@]}" "$@" 3>&1 1>&2 2>&3); rc=$?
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
        read -rp "  Değiştirmek için numara(lar) yazın (ör. 1 3), onaylamak için Enter: " ans || return 1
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
    exec 4> >($UI --backtitle "$BACKTITLE" --title "Kurulum" --gauge "Hazırlanıyor…" 9 "$UW" 0)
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
F2B_DONE=0              # fail2ban kuralı yazıldı, test edildi ve çalışıyor
PKG_INSTALLED_NOW=0     # bu çalıştırmada paket kuruldu
on_interrupt() {
  trap '' INT TERM       # geri alma sırasında ikinci Ctrl+C yarıda kesmesin
  gauge_close
  echo
  warn "İşlem kullanıcı tarafından kesildi."
  local did=0
  if (( WROTE_FILES )); then
    # fail2ban dosyaları yazılmış ama kurulum tamamlanmamıştı → geri al
    restore_backup; did=1
    warn "fail2ban ayarları kurulum öncesindeki haline geri alındı."
  elif (( F2B_DONE )); then
    # fail2ban kısmı tamamlanmıştı → bilinçli olarak kurulu bırakılır
    did=1
    warn "fail2ban kuralı kesilmeden ÖNCE tamamlanmıştı ve KURULU KALDI:"
    warn "  $JAIL_FILE"
    warn "  $F2B_FILE"
    warn "Kaldırmak isterseniz:  sudo bash $SCRIPT_NAME --uninstall"
  fi
  if (( IPV6_IN_PROGRESS )); then
    ipv6_files_restore     # yalnızca bu çalıştırmada dokunulan SSH dosyaları
    ssh_reload
    did=1
    warn "SSH IPv6 değişikliği geri alındı; SSH önceki ayarlarıyla çalışıyor."
  fi
  if (( PKG_INSTALLED_NOW )) && (( ! F2B_DONE )); then
    did=1
    warn "Bu çalıştırmada kurulan paketler (fail2ban/nftables) sistemde kaldı; yapılandırılmadılar."
  fi
  (( did )) || warn "Hiçbir değişiklik yapılmadı."
  log "Kullanıcı tarafından kesildi (fail2ban_tamam=$F2B_DONE, ipv6_sürüyordu=$IPV6_IN_PROGRESS, paket_kuruldu=$PKG_INSTALLED_NOW)."
  exit 130
}
trap on_interrupt INT TERM

# =============================================================================
#  Algılama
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
      # OpenSSH ≥ 9.8 kimlik doğrulamayı sshd-session / sshd-auth süreçlerinde yapar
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

# SSH portlarının dinlendiği yerel adresler (ss yoksa netstat)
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
    # IPv6 adresinde en az iki ':' vardır: [::]:22 (ss) ya da :::22 (netstat)
    grep -qE ':.*:' <<<"$addrs" && SSH_V6_LISTEN=1
    grep -qE '^(\*|[0-9.]+):[0-9]+$' <<<"$addrs" && SSH_V4_LISTEN=1
    # "*:22" tek soket olarak hem IPv4 hem IPv6'yı kapsayabilir
    grep -qE '^\*:' <<<"$addrs" && [ "$SSH_V6_LISTEN" = 0 ] && [ "$SSH_AF" != inet ] && SSH_V6_LISTEN=1
  fi
}

detect_system() {
  OS_NAME=$(os_field PRETTY_NAME); [ -z "$OS_NAME" ] && OS_NAME=$(os_field NAME)
  OS_NAME=${OS_NAME:-Bilinmiyor}
  OS_ID=$(os_field ID); OS_LIKE=$(os_field ID_LIKE); OS_VER=$(os_field VERSION_ID)
  HOST=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo sunucu)
  detect_pm; detect_init; detect_ssh_ports; detect_log_source
  detect_firewall; detect_f2b; detect_client_ip; detect_ssh_ipv6
}

# =============================================================================
#  Ayarlar ve yapılandırma üretimi
# =============================================================================
parse_args() {
  local a k
  for a in "$@"; do
    case $a in
      -y|--yes)          ASSUME_YES=1 ;;
      --dry-run)         DRY_RUN=1 ;;
      --uninstall)       MODE=uninstall ;;
      --text)            FORCE_TEXT=1 ;;
      --preset=*)        apply_preset "${a#*=}" || die "Bilinmeyen hazır set: ${a#*=}  (geçerli: sert, yumusak)" ;;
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
      *)                 usage >&2; echo >&2; die "Bilinmeyen seçenek: $a" ;;
    esac
  done
  # Ayrı verilen değerler hazır setin üzerine yazılır
  for k in "${!CLI_OPT[@]}"; do printf -v "$k" '%s' "${CLI_OPT[$k]}"; PRESET=ozel; done
  local g ok
  case $SEL_GROUPS in
    __default__|all) SEL_GROUPS="${GROUP_ORDER[*]}" ;;
    none)            SEL_GROUPS="" ;;
    *) for g in $SEL_GROUPS; do
         ok=0; for a in "${GROUP_ORDER[@]}"; do [ "$a" = "$g" ] && ok=1; done
         (( ok )) || die "Bilinmeyen operatör grubu: $g  (geçerli: ${GROUP_ORDER[*]})"
       done ;;
  esac
  for g in $EXTRA_IGNORE; do is_ip_or_cidr "$g" || die "Geçersiz IP/CIDR: $g"; done
  normalize_asns "$SEL_ASNS" || die "Geçersiz AS numarası:$BAD"
  SEL_ASNS=$REPLY
  return 0
}

normalize_asns() {   # "AS9121, 12735" → REPLY="9121 12735"; geçersiz olanlar BAD'de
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

asn_label() {   # bilinen AS için etiket, bilinmeyen için boş
  local k
  for k in "${ASN_ORDER[@]}"; do [ "${A_ASN[$k]}" = "$1" ] && { printf '%s' "${A_LABEL[$k]}"; return 0; }; done
  return 0
}

http_get() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 30 "$1"
  elif command -v wget >/dev/null 2>&1; then wget -qO- -T 30 "$1"
  else return 1; fi
}

fetch_asn_prefixes() {   # AS numarasının RIPE'ta ilan edilen blokları → REPLY
  local j
  j=$(http_get "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS$1&sourceapp=ssh-guard") || return 1
  REPLY=$(grep -oE '"prefix": *"[^"]+"' <<<"$j" | sed -E 's/.*"([^"]+)"$/\1/' | tr '\n' ' ')
  [ -n "${REPLY// /}" ]
}

fetch_asns() {   # SEL_ASNS → ASN_CIDRS, ASN_INFO; başarısız olanlar → ASN_FAILED
  ASN_CIDRS=""; ASN_INFO=""; ASN_FAILED=""; ASN_NOTOOL=0
  [ -z "$SEL_ASNS" ] && return 0
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    ASN_NOTOOL=1
    ASN_FAILED=" $SEL_ASNS"
    ASN_INFO="   curl ya da wget bulunamadığı için RIPE'tan blok çekilemedi."
    return 1
  fi
  local a p v4 v6 list lbl
  for a in $SEL_ASNS; do
    lbl=$(asn_label "$a")
    info "RIPE'tan AS$a${lbl:+ ($lbl)} blokları çekiliyor…"
    if fetch_asn_prefixes "$a"; then
      v4=0; v6=0; list=""
      for p in $REPLY; do
        if is_cidr4 "$p"; then v4=$((v4 + 1)); list+=" $p"
        elif is_ip6ish "$p"; then v6=$((v6 + 1)); list+=" $p"; fi
      done
      ASN_CIDRS+="$list"
      ASN_INFO+="   AS$a${lbl:+ $lbl}: $v4 IPv4 + $v6 IPv6 blok"$'\n'
      log "AS$a: $v4 IPv4 + $v6 IPv6 blok"
    else
      ASN_INFO+="   AS$a${lbl:+ $lbl}: ÇEKİLEMEDİ (bağlantı ya da RIPE hatası)"$'\n'
      ASN_FAILED+=" $a"
      log "AS$a: RIPE'tan çekilemedi"
    fi
  done
  ASN_INFO=${ASN_INFO%$'\n'}
  [ -z "$ASN_FAILED" ]
}

apply_settings() {   # doğrular, saniye karşılıklarını hesaplar; hata → ERR
  ERR=""
  if ! [[ $MAXRETRY =~ ^[0-9]+$ ]] || (( 10#$MAXRETRY < 1 || 10#$MAXRETRY > 1000 )); then
    ERR="Hatalı deneme sayısı 1 ile 1000 arasında bir tam sayı olmalı: '$MAXRETRY'"; return 1
  fi
  MAXRETRY=$((10#$MAXRETRY))
  FINDTIME_S=$(to_seconds "$FINDTIME") || { ERR="Süre biçimi hatalı (sayım süresi): '$FINDTIME'"; return 1; }
  BANTIME_S=$(to_seconds "$BANTIME")   || { ERR="Süre biçimi hatalı (ilk yasak): '$BANTIME'"; return 1; }
  REPEAT_S=$(to_seconds "$REPEAT")     || { ERR="Süre biçimi hatalı (tekrar yasağı): '$REPEAT'"; return 1; }
  (( FINDTIME_S > 0 && BANTIME_S > 0 )) || { ERR="Süreler sıfırdan büyük olmalı."; return 1; }
  (( REPEAT_S >= BANTIME_S )) || { ERR="Tekrar yasağı ($REPEAT) ilk yasaktan ($BANTIME) kısa olamaz."; return 1; }
  (( REPEAT_S <= 100 * 31557600 )) || { ERR="Tekrar yasağı en fazla 100 yıl olabilir."; return 1; }
  case $SSH_MODE in normal|aggressive) ;; *) ERR="Mod 'normal' ya da 'aggressive' olmalı."; return 1 ;; esac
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
  printf '%s' "${s:-(yok)}"
}

preset_name() {
  case $PRESET in sert) printf 'Sert' ;; yumusak) printf 'Yumuşak' ;; *) printf 'Özel' ;; esac
}

build_config() {
  local now ign
  now=$(date '+%F %T')
  ign=$(format_ignore)
  JAIL_CONTENT="# ======================================================================
# SSH Guard — $SCRIPT_NAME v$SG_VERSION tarafından oluşturuldu
# Tarih : $now    Sunucu: $HOST
# Kural : $(preset_name) — $(human "$FINDTIME_S") içinde $MAXRETRY hata → $(human "$BANTIME_S") yasak
#         Tekrar eden IP → $(human "$REPEAT_REAL_S") yasak
# Muaf  : $(selected_labels)
# Elle düzenlemek yerine betiği yeniden çalıştırın.
# Kaldırmak için: sudo bash $SCRIPT_NAME --uninstall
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
# İlk yasak bantime × 1, sonraki her yasak bantime × $MULT
bantime.increment   = true
bantime.multipliers = 1 $MULT
bantime.maxtime     = $REPEAT_REAL_S"
  fi
  JAIL_CONTENT+=$'\n'"$ign"
  if (( ! USE_INCREMENT )); then
    JAIL_CONTENT+="

# fail2ban < 0.11 artan yasak süresini desteklemez; tekrar edenleri recidive yakalar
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
  F2B_CONTENT="# SSH Guard — yasak geçmişinin saklanma süresi.
# Tekrar eden IP'lerin hatırlanması ve uzun yasakların yeniden başlatmada
# kaybolmaması için varsayılan 1 gün yerine $(human "$DBPURGE_S") tutulur.
# (Sürüme göre ayar [DEFAULT] ya da [Definition] altında okunur; ikisi de yazıldı.)
[DEFAULT]
dbpurgeage = $DBPURGE_S$extra

[Definition]
dbpurgeage = $DBPURGE_S$extra"

  SSHD_IPV6_CONTENT="$SSHD_MARK
AddressFamily inet"
  SOCKET_IPV6_CONTENT="# SSH Guard — SSH soketini yalnızca IPv4'te dinlet
[Socket]
ListenStream="
  local p
  for p in ${SSH_PORTS//,/ }; do SOCKET_IPV6_CONTENT+=$'\n'"ListenStream=0.0.0.0:$p"; done
}

# =============================================================================
#  Ekranlar
# =============================================================================
fb_status_text() {
  if (( FB_INSTALLED )); then printf '%s (kurulu)' "${FB_VER:-?}"
  elif [ -n "$PM" ]; then printf 'kurulu değil → %s ile kurulacak' "$PM"
  else printf 'kurulu değil — paket yöneticisi bulunamadı!'; fi
}
log_status_text() {
  if [ "$BACKEND" = systemd ]; then printf 'systemd journal (%s)' "$SSH_UNIT"
  elif [ -n "$LOGPATH" ]; then printf 'dosya: %s' "$LOGPATH"
  else printf 'bulunamadı — kurulumda denenecek'; fi
}
client_status_text() {
  local g
  if [ -z "$CLIENT_IP" ]; then printf 'algılanamadı'; return; fi
  if g=$(group_of_ip "$CLIENT_IP"); then printf '%s  (%s bloğunda)' "$CLIENT_IP" "${G_LABEL[$g]}"
  else printf '%s' "$CLIENT_IP"; fi
}
ipv6_status_text() {
  if [ "$SSH_AF" = inet ]; then printf 'kapalı (AddressFamily inet)'
  elif [ "$SSH_V6_LISTEN" = 1 ]; then printf 'açık (SSH IPv6 üzerinden de dinliyor)'
  elif [ "$SSH_V6_LISTEN" = 0 ]; then printf 'açık ama sunucuda IPv6 dinlenmiyor'
  else printf 'açık (AddressFamily %s)' "$SSH_AF"; fi
  [ -n "$SSH_SOCKET" ] && printf ' · %s ile' "$SSH_SOCKET"
  return 0
}

screen_welcome() {
  local t
  t="Bu sihirbaz sunucunuzu SSH şifre deneme saldırılarına karşı korur.

NE YAPAR?
  • fail2ban'ı kurar (yoksa) ve SSH için bir koruma kuralı ekler
  • Kural setini siz seçersiniz: Sert, Yumuşak ya da Özel
  • Seçtiğiniz operatörlerin IP blokları hiçbir zaman yasaklanmaz
  • İsterseniz başka operatörlerin bloklarını AS numarasıyla RIPE'tan çeker
  • İsterseniz SSH'yi yalnızca IPv4'e indirir (IPv6 girişini kapatır)
  • Mevcut fail2ban ayarlarınız silinmez; kural ayrı dosyaya yazılır

ALGILANAN SİSTEM
  Sunucu            : $HOST
  İşletim sistemi   : $OS_NAME
  Paket yöneticisi  : ${PM:-bulunamadı}
  Init sistemi      : $INIT
  fail2ban          : $(fb_status_text)
  SSH portu         : $SSH_PORTS
  SSH IPv6          : $(ipv6_status_text)
  Log kaynağı       : $(log_status_text)
  Güvenlik duvarı   : ${FW:-bulunamadı → nftables kurulacak}
  Bağlı olduğunuz IP: $(client_status_text)"
  (( DRY_RUN )) && t+=$'\n\n'"  ** KURU ÇALIŞTIRMA: sistemde hiçbir değişiklik yapılmayacak **"
  ui_yesno "Hoş geldiniz" "$t" "Devam" "Çıkış"
}

screen_settings() {
  (( ASSUME_YES )) && return 0
  local def=$PRESET
  ui_menu "Yasak kuralları" "Hangi kural seti kullanılsın?
Sert: tekrar deneyen saldırganı yıllarca dışarıda tutar.
Yumuşak: yanlışlıkla kilitlenme riskini azaltır." "$def" \
    sert    "Sert    — $(preset_desc sert)" \
    yumusak "Yumuşak — $(preset_desc yumusak)" \
    ozel    "Özel    — değerleri kendim gireceğim" || return 1
  case $REPLY in
    sert|yumusak) apply_preset "$REPLY"; apply_settings; return 0 ;;
  esac
  PRESET=ozel
  while :; do
    ui_input "Hatalı deneme sayısı" "Kaç hatalı denemede yasaklansın? (1-1000)" "$MAXRETRY" || return 1
    MAXRETRY=$REPLY
    ui_input "Sayım süresi" "Hatalı denemeler hangi süre içinde sayılsın?
Örnek: 10m, 15m, 1h, 12h, 1d" "$FINDTIME" || return 1
    FINDTIME=$REPLY
    ui_input "İlk yasak süresi" "İlk yasak ne kadar sürsün?
Örnek: 1h, 1d, 1w, 2w" "$BANTIME" || return 1
    BANTIME=$REPLY
    ui_input "Tekrar yasağı" "Daha önce yasaklanmış bir IP tekrar yakalanırsa ne kadar yasaklansın?
Örnek: 7d, 1mo, 12mo, 99mo  (ilk yasaktan kısa olamaz)" "$REPEAT" || return 1
    REPEAT=$REPLY
    if ui_yesno "Filtre modu" "Agresif mod kullanılsın mı?

Agresif mod şifre denemelerine ek olarak yarıda kesilen bağlantıları ve
geçersiz el sıkışmalarını da hata sayar. Botlar daha hızlı yakalanır." "Agresif" "Normal"; then
      SSH_MODE=aggressive
    else
      SSH_MODE=normal
    fi
    apply_settings && return 0
    ui_msg "Hatalı değer" "$ERR"
  done
}

screen_groups() {
  local -a items=()
  local g st txt
  for g in "${GROUP_ORDER[@]}"; do
    dedupe_cidrs ${G_CIDRS[$g]}
    st=OFF; [[ " $SEL_GROUPS " == *" $g "* ]] && st=ON
    items+=("$g" "$(printf '%-34s %2d blok · %s IP' "${G_LABEL[$g]}" "${#DEDUPED[@]}" \
                     "$(human_count "$(v4_ip_total "${DEDUPED[@]}")")")" "$st")
  done
  txt="Seçilen operatörlerin IP bloklarından gelen bağlantılar HİÇBİR ZAMAN yasaklanmaz.
Kendi bağlandığınız operatörü mutlaka seçin; aksi halde yanlış şifre
denemelerinde kendinizi uzun süre kilitleyebilirsiniz.

Bağlı olduğunuz IP: $(client_status_text)"
  [ "$UI" != text ] && txt+=$'\n'"[Boşluk] seç/kaldır · [Tab] düğmeler · [Enter] onayla"
  ui_checklist "Muaf tutulacak operatörler" "$txt" "${items[@]}" || return 1
  SEL_GROUPS="${PICKED[*]}"
  return 0
}

screen_extra() {
  local bad t
  while :; do
    t="Bu IP veya blokları da muaf tutmak isterseniz yazın (boşluk veya virgülle).
Örnek: 203.0.113.7  198.51.100.0/24  2001:db8::/32

Boş bırakabilirsiniz."
    ui_input "Ek muaf IP / bloklar" "$t" "$EXTRA_IGNORE" || return 1
    EXTRA_IGNORE=${REPLY//,/ }
    bad=""
    for t in $EXTRA_IGNORE; do is_ip_or_cidr "$t" || bad+=" $t"; done
    [ -z "$bad" ] && return 0
    (( ASSUME_YES )) && die "Geçersiz IP/CIDR:$bad"
    ui_msg "Hatalı giriş" "Şunlar geçerli bir IP/CIDR değil:$bad"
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
    ui_checklist "Ek operatörler (RIPE'tan)" "Seçilen operatörlerin güncel IP blokları (IPv4 + IPv6) RIPE NCC'nin
herkese açık veritabanından (stat.ripe.net) çekilip muaf listeye eklenir.
İnternet bağlantısı gerekir; RIPE'a yalnızca AS numarası gönderilir.

İstemiyorsanız hiçbirini seçmeden devam edin." "${items[@]}" || return 1
    for k in "${PICKED[@]}"; do sel+="${sel:+ }${A_ASN[$k]}"; done
    while :; do
      ui_input "Başka AS numaraları" "Listede olmayan operatörler için AS numarası yazabilirsiniz.
Örnek: 9121 → TTNET'in güncel IPv4 + IPv6 blokları
Boşluk ya da virgülle ayırın; boş bırakabilirsiniz." "$custom" || return 1
      normalize_asns "$REPLY" && break
      ui_msg "Hatalı giriş" "Geçerli bir AS numarası değil:$BAD"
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
      msg="Bu sunucuda curl ya da wget yok; RIPE'tan blok çekilemiyor."
    else
      msg="RIPE'a (stat.ripe.net) ulaşılamadı ya da yanıt hatalı geldi.
İnternet bağlantısını ve DNS'i kontrol edin."
    fi
    if (( ASSUME_YES )); then
      warn "AS blokları çekilemedi:${ASN_FAILED}"
      warn "$msg Bu operatörler muaf listeye EKLENMEYECEK."
      break
    fi
    ui_yesno "AS blokları çekilemedi" "Şu operatörlerin blokları RIPE'tan çekilemedi:
$failed_list
$msg

Onlarsız devam ederseniz bu operatörlerden gelen bağlantılar muaf
OLMAZ. Kendi IP'niz bunlardan birindeyse bir sonraki adımda ayrıca
uyarılırsınız ve IP'nizi tek başına muaf listeye ekleyebilirsiniz." \
      "Tekrar dene" "Onlarsız devam" || break
  done
  [ -n "$ASN_FAILED" ] && NOTES+=("Şu AS numaralarının blokları çekilemedi, muaf listeye EKLENMEDİ:${ASN_FAILED}")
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
  q="Bu IP muaf listeye eklensin mi? (Önerilir)"
  if is_ip6ish "$CLIENT_IP" && ip6_prefix64 "$CLIENT_IP"; then
    add=$REPLY
    q="IPv6 adresleri gizlilik uzantıları yüzünden sık değişir. Bu yüzden tek adres
yerine bağlı olduğunuz /64 bloğu muaf listeye eklenecek:
   $add

Eklensin mi? (Önerilir)"
  fi
  if ui_yesno "Dikkat: bağlantı IP'niz muaf değil" \
"Şu an bağlandığınız IP ($CLIENT_IP) seçtiğiniz muaf bloklardan hiçbirinde değil.

Bu IP'den $MAXRETRY kez yanlış şifre girerseniz $(human "$BANTIME_S"), tekrarında
$(human "$REPEAT_REAL_S") boyunca sunucuya bağlanamazsınız.

$q" "Ekle" "Ekleme"; then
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
      NOTES+=("IPv6 ile bağlı olduğunuz için --ipv6-off uygulanmadı.")
    fi
    return 0
  fi
  if [ "$SSH_AF" = inet ]; then
    DISABLE_IPV6=0
    ui_msg "SSH IPv6" "SSH zaten yalnızca IPv4 kullanıyor (AddressFamily inet). Yapılacak bir şey yok."
    return 0
  fi

  t="SSH IPv6 durumu: $(ipv6_status_text)

IPv6 üzerinden SSH girişi kapatılsın mı?

  • sshd'ye 'AddressFamily inet' yazılır, SSH yalnızca IPv4'te dinler"
  [ -n "$SSH_SOCKET" ] && t+="
  • $SSH_SOCKET de yalnızca IPv4 dinleyecek şekilde ayarlanır"
  t+="
  • Önce 'sshd -t' ile test edilir, hata varsa hiç uygulanmaz
  • Uygulandıktan sonra SSH'nin IPv4'te dinlediği doğrulanır;
    dinlemiyorsa değişiklik otomatik geri alınır
  • Açık oturumlar etkilenmez, yalnızca yeni bağlantılar etkilenir

Neden? Operatör muafiyetleri yalnızca IPv4 bloklarıdır. IPv6'yı
kullanmıyorsanız kapatmak saldırı yüzeyini daraltır."
  [ "$SSH_V6_LISTEN" = 0 ] && t+=$'\n\n'"Not: Sunucuda SSH şu an IPv6'da dinlemiyor; kapatmanın pratik etkisi olmaz."
  if (( client_v6 )); then
    t+="

!!! ŞU AN IPv6 İLE BAĞLISINIZ ($CLIENT_IP).
    Kapatırsanız yeni bağlantıları IPv4 adresiyle yapmanız gerekir."
  fi
  if ui_yesno "SSH IPv6 girişi" "$t" "IPv6'yı kapat" "Dokunma" no; then
    DISABLE_IPV6=1
  else
    DISABLE_IPV6=0
  fi
  return 0
}

summary_text() {
  local g mark cl="" act t v6 asn_txt=""
  [ -n "$SEL_ASNS" ] && asn_txt=$'\n'"EK OPERATÖRLER (RIPE'tan)"$'\n'"$ASN_INFO"$'\n'
  for g in "${GROUP_ORDER[@]}"; do
    if [[ " $SEL_GROUPS " == *" $g "* ]]; then mark="[x]"; else mark="[ ]"; fi
    cl+="   $mark ${G_LABEL[$g]}"$'\n'
  done
  case $CLIENT_COVERED in
    yes)   act="muaf ✔" ;;
    added) act="muaf listeye eklendi ✔" ;;
    no)    act="MUAF DEĞİL ✘" ;;
    *)     act="" ;;
  esac
  if (( DISABLE_IPV6 )); then v6="KAPATILACAK (yalnızca IPv4)"
  else v6="dokunulmayacak — $(ipv6_status_text)"; fi
  t="MUAF OPERATÖRLER
$cl
   Ek muaf IP/bloklar : ${EXTRA_IGNORE:-yok}
   Bağlı olduğunuz IP : ${CLIENT_IP:-algılanamadı} ${act}
   Toplam muafiyet    : $IGNORE_BLOCKS blok · $(human_count "$IGNORE_IPS") IPv4 adresi · $IGNORE_V6 IPv6 bloğu
$asn_txt
KURAL ($(preset_name))
   $(human "$FINDTIME_S") içinde $MAXRETRY hatalı deneme → $(human "$BANTIME_S") yasak
   Aynı IP tekrar yasaklanırsa → $(human "$REPEAT_REAL_S") yasak (×$MULT)
   Filtre modu: $SSH_MODE · SSH portu: $SSH_PORTS · Kaynak: $(log_status_text)

SSH IPv6 GİRİŞİ
   $v6

YAPILACAKLAR
"
  if (( FB_INSTALLED )); then t+="   • fail2ban ${FB_VER:-?} zaten kurulu, paket kurulmayacak"$'\n'
  else t+="   • fail2ban $PM ile kurulacak"$'\n'; fi
  [ -z "$BANACTION" ] && t+="   • Güvenlik duvarı aracı yok → nftables kurulacak"$'\n'
  t+="   • $JAIL_FILE yazılacak
   • $F2B_FILE yazılacak
   • fail2ban yeniden başlatılacak"
  if (( DISABLE_IPV6 )); then
    if (( SSHD_HAS_INCLUDE )); then t+=$'\n'"   • $SSHD_DROPIN yazılacak"
    else t+=$'\n'"   • $SSHD_MAIN başına 'AddressFamily inet' eklenecek"; fi
    [ -n "$SSH_SOCKET" ] && t+=$'\n'"   • /etc/systemd/system/$SSH_SOCKET.d/$SOCKET_DROPIN_NAME yazılacak"
    t+=$'\n'"   • SSH servisi yeniden yüklenecek (açık oturumlar kapanmaz)"
  fi
  t+=$'\n'"   • Değişen dosyaların eski halleri $BACKUP_ROOT/ altına yedeklenecek"
  if grep -qs '^\[sshd\]' /etc/fail2ban/jail.local; then
    t+=$'\n\n'"   ! /etc/fail2ban/jail.local içindeki [sshd] ayarları bu dosya tarafından
     geçersiz kılınacak (dosyanın kendisi değiştirilmez)."
  fi
  (( ! USE_INCREMENT )) && t+=$'\n\n'"   ! fail2ban $FB_VER artan yasak süresini desteklemiyor; tekrar edenler
     'recidive' jail'i ile yakalanacak."
  printf '%s' "$t"
}

screen_summary() {
  ui_yesno "Özet — kuruluma hazır" "$(summary_text)

Kurulum başlasın mı?" "Kur" "Vazgeç"
}

# =============================================================================
#  Kurulum adımları — fail2ban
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

is_rhel_like() {   # EPEL gerektiren dağıtımlar (Fedora hariç)
  [ "$OS_ID" = fedora ] && return 1
  case " $OS_ID $OS_LIKE " in *" rhel "*|*" centos "*|*" ol "*|*" rocky "*|*" almalinux "*) return 0 ;; esac
  return 1
}

install_fail2ban() {
  [ -n "$PM" ] || return 1
  pkg_install fail2ban && return 0
  if [[ $PM == dnf || $PM == yum ]] && is_rhel_like; then
    progress 18 "fail2ban için EPEL deposu etkinleştiriliyor…"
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

# Betiğin değiştireceği her dosyanın durumu FILE_STATE'te tutulur:
#   backed  : dosya vardı, yedeği alındı ve içeriği doğrulandı → geri alırken yedekten yazılır
#   created : dosya yoktu, betik oluşturacak                   → geri alırken silinir
#   (boş)   : betik bu dosyaya dokunmadı                       → geri alırken HİÇBİR ŞEY yapılmaz
# Yedek alınamazsa backup_file 1 döner ve çağıran o dosyayı DEĞİŞTİRMEZ.
backup_file() {
  local f=$1 b
  [ -n "${FILE_STATE[$f]:-}" ] && return 0
  if [ -e "$f" ]; then
    mkdir -p "$BACKUP_DIR" || { log "Yedek klasörü oluşturulamadı: $BACKUP_DIR"; return 1; }
    b="$BACKUP_DIR/$(bk_name "$f")"
    if cp -p "$f" "$b" && [ "$(cksum <"$f")" = "$(cksum <"$b")" ]; then
      FILE_STATE[$f]=backed
    else
      log "Yedek alınamadı ya da doğrulanamadı: $f"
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
      else log "UYARI: $f için yedek bulunamadı, dosyaya dokunulmadı."; fi ;;
    created)
      # Ana sshd_config hiçbir koşulda silinmez
      [ "$f" = "$SSHD_MAIN" ] || rm -f "$f" ;;
  esac
  return 0
}

restore_backup() {
  (( WROTE_FILES )) || return 0
  restore_file "$JAIL_FILE"
  restore_file "$F2B_FILE"
  WROTE_FILES=0
  log "fail2ban yedeği geri yüklendi."
  fail2ban-client ping >/dev/null 2>&1 && svc_restart
  return 0
}

fail() {
  gauge_close
  log "HATA: $1"
  restore_backup
  ui_msg "Kurulum başarısız" "$1

Önceki fail2ban ayarlarınız geri yüklendi.
Ayrıntılı günlük: $LOG_FILE

Son satırlar:
$(tail -n 12 "$LOG_FILE" 2>/dev/null)"
  exit 1
}

# =============================================================================
#  Kurulum adımları — SSH IPv6
# =============================================================================
socket_dropin_path() { echo "/etc/systemd/system/$SSH_SOCKET.d/$SOCKET_DROPIN_NAME"; }

ssh_reload() {
  case $INIT in
    systemd)
      if [ -n "$SSH_SOCKET" ]; then
        # Socket activation: soket ayarı systemd'de; servis yeniden başlatılmalı.
        # ssh.service KillMode=process olduğundan açık oturumlar kapanmaz.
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

ipv6_files_restore() {   # yalnızca bu çalıştırmada yedeklenen/oluşturulan dosyalar geri alınır
  restore_file "$SSHD_MAIN"
  restore_file "$SSHD_DROPIN"
  [ -n "$SSH_SOCKET" ] && restore_file "$(socket_dropin_path)"
  return 0
}

ipv6_fail() {   # ipv6_fail neden yeniden_yüklendi_mi
  ipv6_files_restore
  [ "$2" = 1 ] && ssh_reload
  IPV6_FAILED=1
  IPV6_RESULT="kapatılamadı, değişiklik geri alındı — $1"
  log "IPv6: $IPV6_RESULT"
  return 1
}

# Yeniden yüklemeden sonra SSH'nin dinleme durumunu en fazla 15 sn izler.
# Dönüş: 0 = yalnızca IPv4'te dinliyor (başarılı)
#        1 = IPv4'te dinlemiyor             (geri alınmalı)
#        2 = IPv4 çalışıyor, IPv6 dinleyicisi hâlâ açık
#        3 = ss/netstat yok, doğrulanamadı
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
  if [ "$SSH_AF" = inet ]; then IPV6_RESULT="zaten kapalıydı"; return 0; fi
  [ -f "$SSHD_MAIN" ] || { IPV6_FAILED=1; IPV6_RESULT="atlandı — $SSHD_MAIN bulunamadı"; return 1; }
  command -v sshd >/dev/null 2>&1 || { IPV6_FAILED=1; IPV6_RESULT="atlandı — sshd komutu bulunamadı"; return 1; }

  # Önce TÜM yedekler alınır; biri bile alınamazsa hiçbir dosyaya dokunulmaz
  local sd=""
  [ -n "$SSH_SOCKET" ] && sd=$(socket_dropin_path)
  if ! backup_file "$SSHD_MAIN" \
     || { (( SSHD_HAS_INCLUDE )) && ! backup_file "$SSHD_DROPIN"; } \
     || { [ -n "$sd" ] && ! backup_file "$sd"; }; then
    IPV6_FAILED=1
    IPV6_RESULT="atlandı — SSH dosyaları yedeklenemedi, hiçbir şey değiştirilmedi"
    log "IPv6: $IPV6_RESULT"
    return 1
  fi

  if (( SSHD_HAS_INCLUDE )); then
    mkdir -p "${SSHD_DROPIN%/*}"
    printf '%s\n' "$SSHD_IPV6_CONTENT" >"$SSHD_DROPIN" && chmod 644 "$SSHD_DROPIN"
  else
    # Include yok: ilk değer geçerli olduğu için ana dosyanın en başına ekle
    { printf '%s\n' "$SSHD_IPV6_CONTENT"; cat "$BACKUP_DIR/$(bk_name "$SSHD_MAIN")"; } >"$SSHD_MAIN.ssh-guard.tmp" \
      && cat "$SSHD_MAIN.ssh-guard.tmp" >"$SSHD_MAIN"
    rm -f "$SSHD_MAIN.ssh-guard.tmp"
  fi
  if [ -n "$sd" ]; then
    mkdir -p "${sd%/*}"
    printf '%s\n' "$SOCKET_IPV6_CONTENT" >"$sd" && chmod 644 "$sd"
  fi
  log "---- IPv6 ----"$'\n'"$SSHD_IPV6_CONTENT"

  run sshd -t || { ipv6_fail "sshd -t yapılandırmayı reddetti" 0; return 1; }
  local af
  af=$(sshd -T 2>/dev/null | awk '$1=="addressfamily"{print $2}')
  [ "$af" = inet ] || { ipv6_fail "sshd_config'te önce okunan başka bir AddressFamily satırı var (etkin: ${af:-?})" 0; return 1; }

  ssh_reload
  local st
  wait_ssh_state; st=$?
  case $st in
    0) IPV6_RESULT="kapatıldı — SSH yalnızca IPv4'te dinliyor" ;;
    1) ipv6_fail "15 saniye içinde SSH IPv4'te dinlemeye başlamadı" 1
       return 1 ;;
    2) # Kilitlenme riski yok (IPv4 çalışıyor); geri alma kararı çağırana bırakılır
       IPV6_RESULT="ayar yazıldı, ancak SSH 15 saniye sonra hâlâ IPv6'da dinliyor"
       log "IPv6: $IPV6_RESULT"
       return 2 ;;
    3) IPV6_RESULT="kapatıldı (ss/netstat olmadığı için dinleme doğrulanamadı)"
       NOTES+=("SSH IPv6: ss/netstat bulunamadığından SSH'nin dinlediği adresler doğrulanamadı. Yeni bir oturumla bağlanmayı deneyin, eski oturumu kapatmayın.") ;;
  esac
  log "IPv6: $IPV6_RESULT"
  return 0
}

# =============================================================================
#  Kurulum akışı
# =============================================================================
do_install() {
  BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
  gauge_open

  progress 5 "fail2ban denetleniyor…"
  if (( ! FB_INSTALLED )); then
    progress 10 "fail2ban kuruluyor ($PM)… Bu işlem birkaç dakika sürebilir."
    install_fail2ban || fail "fail2ban paketi kurulamadı ($PM)."
    PKG_INSTALLED_NOW=1
    detect_f2b
    (( FB_INSTALLED )) || fail "Paket kuruldu ama fail2ban-client bulunamadı."
  fi

  progress 30 "Güvenlik duvarı arka ucu denetleniyor…"
  if [ -z "$BANACTION" ]; then
    pkg_install nftables || fail "Güvenlik duvarı aracı bulunamadı ve nftables kurulamadı."
    PKG_INSTALLED_NOW=1
    detect_firewall
    [ -n "$BANACTION" ] || fail "nftables kuruldu ama 'nft' komutu bulunamadı."
  fi

  progress 40 "SSH günlük kaynağı denetleniyor…"
  if [ "$BACKEND" = systemd ] && ! has_py_systemd; then
    progress 42 "fail2ban için Python systemd modülü kuruluyor…"
    install_py_systemd
    if ! has_py_systemd; then
      if [ -n "$LOGPATH" ]; then
        BACKEND=auto
        NOTES+=("Python systemd modülü kurulamadı; journal yerine $LOGPATH izleniyor.")
      else
        fail "fail2ban journal okuyamıyor (python systemd modülü yok) ve SSH günlük dosyası bulunamadı."
      fi
    fi
  fi
  if [ "$BACKEND" != systemd ] && [ -z "$LOGPATH" ]; then
    if [ "$INIT" = openrc ]; then
      progress 45 "syslog servisi başlatılıyor…"
      run rc-update add syslog boot; run rc-service syslog start; sleep 1
      detect_log_source
    fi
    [ -n "$LOGPATH" ] || fail "SSH günlük dosyası bulunamadı (/var/log/auth.log, /var/log/secure,
/var/log/messages). Bir syslog servisinin (rsyslog, syslog-ng, busybox syslogd)
çalıştığından emin olun."
  fi

  progress 50 "Yapılandırma hazırlanıyor…"
  apply_settings || fail "$ERR"
  build_ignore
  build_config

  progress 55 "Mevcut dosyalar yedekleniyor…"
  mkdir -p "$BACKUP_DIR" /etc/fail2ban/jail.d /etc/fail2ban/fail2ban.d || fail "Klasörler oluşturulamadı."
  backup_file "$JAIL_FILE" && backup_file "$F2B_FILE" \
    || fail "Mevcut fail2ban dosyaları yedeklenemedi (disk dolu olabilir); hiçbir dosya değiştirilmedi."

  progress 60 "fail2ban yapılandırması yazılıyor…"
  WROTE_FILES=1
  { printf '%s\n' "$JAIL_CONTENT" >"$JAIL_FILE" && printf '%s\n' "$F2B_CONTENT" >"$F2B_FILE"; } \
    || fail "Yapılandırma dosyaları yazılamadı."
  chmod 644 "$JAIL_FILE" "$F2B_FILE"
  log "---- $JAIL_FILE ----"$'\n'"$JAIL_CONTENT"
  log "---- $F2B_FILE ----"$'\n'"$F2B_CONTENT"

  progress 66 "fail2ban yapılandırması test ediliyor…"
  f2b_test || fail "fail2ban yapılandırma testi başarısız oldu."

  progress 74 "fail2ban yeniden başlatılıyor…"
  svc_restart
  wait_f2b || fail "fail2ban servisi başlatılamadı."

  progress 82 "SSH jail'i denetleniyor…"
  sleep 2
  JAIL_STATUS=$(fail2ban-client status sshd 2>&1) || fail "sshd jail'i etkin değil:
$JAIL_STATUS"
  # fail2ban kısmı tamam. Bundan sonraki hatalar ya da Ctrl+C onu geri ALMAZ;
  # kullanıcıya bu durum on_interrupt ve IPv6 uyarı ekranında açıkça söylenir.
  WROTE_FILES=0
  F2B_DONE=1

  local rc=0
  if (( DISABLE_IPV6 )); then
    progress 88 "SSH IPv6 girişi kapatılıyor (test edilerek, en fazla 15 sn)…"
    IPV6_IN_PROGRESS=1
    apply_ipv6_off; rc=$?
    IPV6_IN_PROGRESS=0
  fi

  progress 100 "Tamamlandı."
  sleep 0.5
  gauge_close

  if (( rc == 2 )); then
    # -y modunda ui_yesno "evet" döner → güvenli seçenek olan geri alma uygulanır
    if ui_yesno "SSH hâlâ IPv6'da dinliyor" "IPv6 kapatma ayarı yazıldı ve SSH IPv4'te sorunsuz çalışıyor,
ancak 15 saniye sonra IPv6 dinleyicisi hâlâ açık.

Bu genellikle SSH servisinin dinleme soketini yeniden oluşturmadığı
anlamına gelir; sunucu yeniden başlatılınca ayar etkinleşebilir.

  Geri al : SSH ayarları değişiklik öncesine döner (önerilir)
  Bırak   : ayar yerinde kalır, yeniden başlatmada etkinleşir" "Geri al" "Bırak"; then
      ipv6_fail "15 saniye sonra hâlâ IPv6'da dinliyordu" 1
    else
      IPV6_RESULT="ayar yazıldı; SSH hâlâ IPv6'da dinliyor, yeniden başlatmada etkinleşir"
      NOTES+=("SSH IPv6: $IPV6_RESULT")
      log "IPv6: $IPV6_RESULT (kullanıcı bırakmayı seçti)"
    fi
  fi

  if (( IPV6_FAILED )); then
    ui_msg "Uyarı: SSH IPv6 adımı tamamlanamadı" "fail2ban kuralı KURULDU ve çalışıyor.

SSH IPv6 girişi ise kapatılamadı:
   $IPV6_RESULT

SSH ayarlarınız bu adımdan önceki haline döndürüldü; SSH eskisi gibi
çalışıyor ve bağlantınız etkilenmedi. fail2ban kuralı bu adımdan
bağımsız olduğu için geri alınmadı.

Ayrıntılı günlük: $LOG_FILE"
  fi

  rmdir "$BACKUP_DIR" 2>/dev/null && BACKUP_DIR=""
  log "Kurulum tamamlandı."
}

screen_done() {
  local banned n t
  banned=$(printf '%s\n' "$JAIL_STATUS" | grep -o 'Currently banned:[[:space:]]*[0-9]*' | grep -o '[0-9]*$')
  t="SSH Guard kuruldu ve çalışıyor.

DURUM
   fail2ban           : ${FB_VER:-?}
   sshd jail'i        : etkin · şu an yasaklı ${banned:-0} IP
   Günlük kaynağı     : $(log_status_text)
   Güvenlik duvarı    : $BANACTION
   Kural ($(preset_name))     : $MAXRETRY hata / $(human "$FINDTIME_S") → $(human "$BANTIME_S"), tekrar → $(human "$REPEAT_REAL_S")
   Muafiyet           : $IGNORE_BLOCKS blok · $(human_count "$IGNORE_IPS") IPv4 adresi · $IGNORE_V6 IPv6 bloğu"
  if (( DISABLE_IPV6 )); then t+=$'\n'"   SSH IPv6           : $IPV6_RESULT"
  else t+=$'\n'"   SSH IPv6           : dokunulmadı"; fi
  for n in "${NOTES[@]}"; do t+=$'\n'"   ! $n"; done
  t+="

FAYDALI KOMUTLAR
   fail2ban-client status sshd                  # durum ve yasaklı IP'ler"
  ver_ge "${FB_VER:-0}" 0.11 && t+="
   fail2ban-client get sshd banip --with-time   # yasakların bitiş tarihleri"
  t+="
   fail2ban-client set sshd unbanip <IP>        # bir IP'nin yasağını kaldır
   sudo bash $SCRIPT_NAME --uninstall           # bu kuralı kaldır

DOSYALAR
   $JAIL_FILE
   $F2B_FILE"
  if (( DISABLE_IPV6 )) && [[ $IPV6_RESULT == kapatıldı* || $IPV6_RESULT == ayar* ]]; then
    if (( SSHD_HAS_INCLUDE )); then t+=$'\n'"   $SSHD_DROPIN"; else t+=$'\n'"   $SSHD_MAIN (en üstteki 2 satır)"; fi
    [ -n "$SSH_SOCKET" ] && t+=$'\n'"   $(socket_dropin_path)"
  fi
  t+=$'\n'"   Günlük: $LOG_FILE"
  [ -n "$BACKUP_DIR" ] && t+=$'\n'"   Yedek : $BACKUP_DIR"
  t+="

Kendinizi kilitlerseniz sağlayıcınızın web konsolundan (VNC/KVM) girip
'fail2ban-client set sshd unbanip <IP>' komutunu çalıştırın."
  ui_msg "Kurulum tamamlandı ✔" "$t"
  [ "$UI" != text ] && printf '\n%s✔ SSH Guard kuruldu.%s Ayrıntılar: %s\n' "$C_G" "$C_0" "$LOG_FILE"
  return 0
}

show_dry_run() {
  [ "$UI" != text ] && clear
  text_box "KURU ÇALIŞTIRMA — sistemde hiçbir değişiklik yapılmadı" "$(summary_text)"
  printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$JAIL_FILE" "$C_0" "$JAIL_CONTENT"
  printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$F2B_FILE" "$C_0" "$F2B_CONTENT"
  if (( DISABLE_IPV6 )); then
    if (( SSHD_HAS_INCLUDE )); then printf '\n%s# ---- %s ----%s\n' "$C_B" "$SSHD_DROPIN" "$C_0"
    else printf '\n%s# ---- %s (dosyanın en başına) ----%s\n' "$C_B" "$SSHD_MAIN" "$C_0"; fi
    printf '%s\n' "$SSHD_IPV6_CONTENT"
    [ -n "$SSH_SOCKET" ] && printf '\n%s# ---- %s ----%s\n%s\n' "$C_B" "$(socket_dropin_path)" "$C_0" "$SOCKET_IPV6_CONTENT"
  fi
  if [ -z "$FB_VER" ]; then
    printf '\n%sNot:%s fail2ban kurulu olmadığı için sürümü bilinmiyor; 0.11+ varsayıldı.\n' "$C_Y" "$C_0"
  fi
}

# =============================================================================
#  Kaldırma
# =============================================================================
remove_marked_lines() {   # ana sshd_config'ten betiğin eklediği 2 satırı çıkarır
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
    ui_msg "Kaldırma" "SSH Guard bu sunucuda bulunamadı. Yapılacak bir şey yok."
    return 0
  fi
  local list=""
  for f in "${files[@]}"; do list+="   $f"$'\n'; done
  (( has_mark )) && list+="   $SSHD_MAIN içindeki SSH Guard satırları"$'\n'
  ui_yesno "SSH Guard kaldırılsın mı?" "Şunlar kaldırılacak:
$list
fail2ban paketi ve diğer fail2ban ayarlarınız olduğu gibi kalır.
SSH IPv6 ayarı yapıldıysa eski haline döner (açık oturumlar etkilenmez).
Kaldırılan dosyaların kopyası $BACKUP_ROOT/ altına alınır." "Kaldır" "Vazgeç" || return 1

  LOG=$LOG_FILE; log "=== Kaldırma başladı ==="
  BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)-uninstall"
  mkdir -p "$BACKUP_DIR"
  for f in "${files[@]}"; do
    if backup_file "$f"; then
      rm -f "$f"
      [[ $f == "$SSHD_DROPIN" || $f == "$sd" ]] && ssh_changed=1
    else
      NOTES+=("$f yedeklenemediği için silinmedi.")
    fi
  done
  if (( has_mark )); then
    if backup_file "$SSHD_MAIN"; then
      remove_marked_lines && ssh_changed=1
    else
      NOTES+=("$SSHD_MAIN yedeklenemediği için içindeki SSH Guard satırları silinmedi.")
    fi
  fi
  if (( ssh_changed )); then
    local sshd_err
    if sshd_err=$(sshd -t 2>&1); then
      ssh_reload
    else
      # Geçersiz ayarla sshd'yi yeniden yüklemek yerine, kaldırma öncesindeki
      # ÇALIŞAN SSH ayarlarına dönülür. sshd yeniden yüklenmez, SSH etkilenmez.
      restore_file "$SSHD_MAIN"
      restore_file "$SSHD_DROPIN"
      [ -n "$sd" ] && restore_file "$sd"
      log "Kaldırma: sshd -t hatası → SSH dosyaları geri yüklendi: $sshd_err"
      NOTES+=("SSH IPv6 ayarı KALDIRILMADI. SSH Guard satırları çıkarılınca 'sshd -t' hata verdi:
     $sshd_err
   Bu hata SSH Guard dışındaki bir SSH ayarından kaynaklanıyor. SSH ayarlarınız
   kaldırma öncesindeki çalışan haline döndürüldü ve sshd yeniden yüklenmedi;
   bağlantınız etkilenmez. Hatayı düzeltip --uninstall'u yeniden çalıştırın.")
    fi
  fi
  detect_f2b
  if (( FB_INSTALLED )); then
    svc_restart
    wait_f2b || warn "fail2ban yeniden başlatılamadı; 'fail2ban-client -t' ile denetleyin."
  fi
  log "Kaldırma tamamlandı."
  local t="SSH Guard kaldırıldı.

Yedek : $BACKUP_DIR
fail2ban paketi kurulu kalmaya devam ediyor. Tamamen kaldırmak isterseniz
paket yöneticinizle 'fail2ban' paketini kaldırın."
  for f in "${NOTES[@]}"; do t+=$'\n'"! $f"; done
  ui_msg "Kaldırıldı" "$t"
}

# =============================================================================
#  Ana akış
# =============================================================================
need_root() {
  [ "$(id -u)" -eq 0 ] || die "Bu işlem root yetkisi gerektirir:  sudo bash $SCRIPT_NAME $*"
}

main() {
  parse_args "$@"

  # curl | bash ile çalıştırıldığında soruların klavyeden okunabilmesi için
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
    printf '  │  SSH Guard · fail2ban kurulum sihirbazı      │\n'
    printf '  ╰──────────────────────────────────────────────╯%s\n' "$C_0"
  fi
  info "Sistem algılanıyor…"
  detect_system

  if (( ! DRY_RUN )); then
    mkdir -p "${LOG_FILE%/*}" && : >>"$LOG_FILE" && LOG=$LOG_FILE
    log "=== SSH Guard v$SG_VERSION kurulumu başladı — $OS_NAME, init=$INIT, pm=${PM:-yok}, fail2ban=${FB_VER:-yok} ==="
  fi
  if (( ! FB_INSTALLED )) && [ -z "$PM" ]; then
    die "fail2ban kurulu değil ve desteklenen bir paket yöneticisi bulunamadı. fail2ban'ı elle kurup betiği yeniden çalıştırın."
  fi

  local quit='ui_msg "Çıkış" "Hiçbir değişiklik yapılmadı."; exit 1'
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
