#!/usr/bin/env bash
# harden.sh - conservative host hardening for Debian, Ubuntu and the RHEL family (AlmaLinux, Rocky, RHEL).
#
#   sudo ./harden.sh                       # AUDIT: show status, change nothing (default)
#   sudo ./harden.sh --apply               # apply the safe modules
#   sudo ./harden.sh --apply --only ssh,sysctl --ssh-allow-users "alice bob"
#   sudo ./harden.sh --list                # list the modules
#
# Safe by design:
#   * audit is the default; --apply is required to change anything
#   * every file it replaces is copied to /var/backups/hardening/<timestamp>/ first
#   * SSH: password logins are only disabled if a working key is found for the account(s) you will use,
#     the config is validated with "sshd -t" before reloading, and the running session is never dropped
#   * it never enables a firewall, never changes SELinux/AppArmor modes, never restarts Docker, never reboots
#   * re-running is harmless (idempotent)
#
# Modules (apply): updates ssh sysctl auditd docker
# Modules (audit only, always shown): ports accounts mac time
set -euo pipefail

HARDEN_VERSION="1.0"
ROOT="${HARDEN_ROOT:-}"        # for tests only: prefix for all paths; commands are not run when set
MODE=audit
ONLY=""
SKIP=""
ALLOW_USERS=""
TS="$(date +%Y%m%d-%H%M%S)"
BACKUP="$ROOT/var/backups/hardening/$TS"
N_OK=0; N_WARN=0; N_CHG=0; N_SKIP=0; WRITTEN=0

C0=""; C1=""; C2=""; C3=""
if [ -t 1 ]; then C0=$'\033[0m'; C1=$'\033[32m'; C2=$'\033[33m'; C3=$'\033[36m'; fi
ok()   { N_OK=$((N_OK+1));     printf '%s[ ok ]%s %s\n' "$C1" "$C0" "$*"; }
warn() { N_WARN=$((N_WARN+1)); printf '%s[warn]%s %s\n' "$C2" "$C0" "$*"; }
chg()  { N_CHG=$((N_CHG+1));   printf '%s[ chg]%s %s\n' "$C3" "$C0" "$*"; }
skip() { N_SKIP=$((N_SKIP+1)); printf '[skip] %s\n' "$*"; }
info() { printf '       %s\n' "$*"; }
head1(){ printf '\n== %s ==\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) MODE=apply ;;
    --audit) MODE=audit ;;
    --only) ONLY="$2"; shift ;;
    --skip) SKIP="$2"; shift ;;
    --ssh-allow-users) ALLOW_USERS="$2"; shift ;;
    --list) echo "updates ssh sysctl auditd docker ports accounts mac time"; exit 0 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 2 ;;
  esac
  shift
done

[ -z "$ROOT" ] && [ "$(id -u)" -ne 0 ] && die "run as root (sudo)"

# ---------------------------------------------------------------- OS detection
[ -r "$ROOT/etc/os-release" ] || die "no /etc/os-release"
# shellcheck disable=SC1091
. "$ROOT/etc/os-release"
case " ${ID:-} ${ID_LIKE:-} " in
  *" debian "*|*" ubuntu "*) FAMILY=debian ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" almalinux "*|*" rocky "*) FAMILY=rhel ;;
  *) die "unsupported OS: ${PRETTY_NAME:-unknown} (Debian, Ubuntu, RHEL/Alma/Rocky only)" ;;
esac
printf 'harden.sh %s  host: %s  family: %s  mode: %s\n' "$HARDEN_VERSION" "${PRETTY_NAME:-?}" "$FAMILY" "$MODE"
[ -n "$ROOT" ] && echo "(test mode: paths under $ROOT, no commands are run)"

# ---------------------------------------------------------------- helpers
selected() {  # is module $1 selected?
  if [ -n "$ONLY" ]; then case ",$ONLY," in *",$1,"*) return 0 ;; *) return 1 ;; esac; fi
  case ",$SKIP," in *",$1,"*) return 1 ;; esac
  return 0
}
applying() { [ "$MODE" = apply ]; }
have() { command -v "$1" >/dev/null 2>&1; }

# run a command: audit prints it, apply runs it (not in test mode)
doit() {
  if ! applying; then info "would run: $*"; return 0; fi
  if [ -n "$ROOT" ]; then info "[test] would run: $*"; return 0; fi
  "$@"
}

backup() {  # copy an existing file before replacing it
  local f="$1"
  [ -e "$f" ] || return 0
  mkdir -p "$BACKUP$(dirname "${f#"$ROOT"}")"
  cp -a "$f" "$BACKUP${f#"$ROOT"}"
}

# write_file PATH MODE <<< content ; audit compares, apply writes (with backup). returns 0 if file now matches
write_file() {
  local path="$ROOT$1" mode="$2" want cur=""
  WRITTEN=0
  want="$(cat)"
  [ -f "$path" ] && cur="$(cat "$path")"
  if [ "$cur" = "$want" ] && [ -f "$path" ]; then ok "$1 already as intended"; return 0; fi
  if ! applying; then warn "$1 would be $([ -f "$path" ] && echo updated || echo created)"; return 1; fi
  backup "$path"
  mkdir -p "$(dirname "$path")"
  printf '%s\n' "$want" > "$path.tmp.$$"
  chmod "$mode" "$path.tmp.$$"
  mv "$path.tmp.$$" "$path"
  chg "$1 written"
  WRITTEN=1
  return 0
}

pkg_installed() {
  [ -n "$ROOT" ] && return 1
  if [ "$FAMILY" = debian ]; then dpkg -s "$1" >/dev/null 2>&1; else rpm -q "$1" >/dev/null 2>&1; fi
}
pkg_install() {  # names...
  local missing=() p
  for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
  [ "${#missing[@]}" -eq 0 ] && { ok "packages present: $*"; return 0; }
  if ! applying; then warn "packages missing: ${missing[*]}"; info "would run: install ${missing[*]}"; return 1; fi
  if [ "$FAMILY" = debian ]; then doit env DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}"
  else doit dnf install -y "${missing[@]}"; fi
  chg "installed: ${missing[*]}"
}
unit_enabled() { [ -n "$ROOT" ] && return 1; systemctl is-enabled "$1" >/dev/null 2>&1; }
enable_unit() {
  if unit_enabled "$1"; then ok "$1 enabled"; return 0; fi
  if ! applying; then warn "$1 not enabled"; return 1; fi
  doit systemctl enable --now "$1"; chg "$1 enabled"
}
home_of() { getent passwd "$1" 2>/dev/null | cut -d: -f6; }
has_key() {  # does user $1 have at least one authorized key?
  local h; h="$(home_of "$1")"; [ -n "$h" ] || return 1
  [ -n "$ROOT" ] && h="$ROOT$h"
  [ -f "$h/.ssh/authorized_keys" ] && grep -Eqv '^\s*(#|$)' "$h/.ssh/authorized_keys"
}

# ================================================================ MODULE: updates
mod_updates() {
  head1 "updates (automatic security updates)"
  if [ "$FAMILY" = debian ]; then
    pkg_install unattended-upgrades needrestart || true
    write_file /etc/apt/apt.conf.d/20auto-upgrades 644 <<'EOF' || true
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    info "Debian/Ubuntu ship with the security origin enabled in 50unattended-upgrades; no automatic reboot is configured."
    info "After kernel or libc updates run: needrestart (or reboot when convenient)."
  else
    pkg_install dnf-automatic || true
    local conf="$ROOT/etc/dnf/automatic.conf"
    if [ -f "$conf" ] && grep -Eq '^\s*upgrade_type\s*=\s*security' "$conf" && grep -Eq '^\s*apply_updates\s*=\s*yes' "$conf"; then
      ok "dnf-automatic: security updates, apply_updates = yes"
    elif applying && [ -f "$conf" ]; then
      backup "$conf"
      sed -i -E 's/^\s*upgrade_type\s*=.*/upgrade_type = security/; s/^\s*apply_updates\s*=.*/apply_updates = yes/' "$conf"
      chg "/etc/dnf/automatic.conf: security only, apply_updates = yes"
    else
      warn "dnf-automatic is not set to apply security updates"
    fi
    enable_unit dnf-automatic-install.timer || true
    info "Reboot check: dnf needs-restarting -r (package dnf-utils)."
  fi
}

# ================================================================ MODULE: ssh
mod_ssh() {
  head1 "ssh (key-only logins)"
  local cfg="$ROOT/etc/ssh/sshd_config" dropin=/etc/ssh/sshd_config.d/00-hardening.conf
  if [ ! -f "$cfg" ]; then skip "no /etc/ssh/sshd_config (OpenSSH server not installed)"; return 0; fi
  if ! grep -Eq '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' "$cfg"; then
    warn "sshd_config has no 'Include /etc/ssh/sshd_config.d/*.conf'; not touching the main file"
    info "add that line at the TOP of /etc/ssh/sshd_config, then re-run"
    return 0
  fi
  # who must keep working?
  local targets="$ALLOW_USERS" u have_key=0 keyed=""
  [ -z "$targets" ] && targets="${SUDO_USER:-root}"
  [ -z "$ALLOW_USERS" ] && [ "${SUDO_USER:-root}" != root ] && targets="$targets root"
  for u in $targets; do
    if has_key "$u"; then have_key=1; keyed="$keyed $u"; else info "no authorized key found for '$u'"; fi
  done
  local pwauth=no
  if [ "$have_key" -eq 0 ]; then
    pwauth=yes
    warn "no SSH key found for: $targets -> password logins would NOT be disabled (lockout protection)"
    info "install your key first (ssh-copy-id), then re-run; or pass --ssh-allow-users <user-with-key>"
  else
    ok "SSH key present for:$keyed"
  fi
  local tmp; tmp="$(mktemp)"
  {
    echo "# Managed by harden.sh. Named 00- so it wins over cloud-init's 50-cloud-init.conf (first value wins)."
    echo "PasswordAuthentication $pwauth"
    echo "KbdInteractiveAuthentication no"
    echo "PubkeyAuthentication yes"
    echo "PermitRootLogin prohibit-password"
    echo "PermitEmptyPasswords no"
    echo "MaxAuthTries 3"
    echo "LoginGraceTime 30"
    echo "X11Forwarding no"
    echo "ClientAliveInterval 300"
    echo "ClientAliveCountMax 2"
    [ -n "$ALLOW_USERS" ] && echo "AllowUsers $ALLOW_USERS"
  } > "$tmp"
  write_file "$dropin" 644 < "$tmp" || true
  rm -f "$tmp"
  if applying && [ -z "$ROOT" ]; then
    local sshd; sshd="$(command -v sshd || echo /usr/sbin/sshd)"
    if ! "$sshd" -t 2>/dev/null; then
      warn "sshd -t rejected the configuration; restoring"
      rm -f "$dropin"; [ -f "$BACKUP$dropin" ] && cp -a "$BACKUP$dropin" "$dropin"
      return 0
    fi
    if [ "$WRITTEN" = 1 ]; then
      local unit=sshd; systemctl cat ssh.service >/dev/null 2>&1 && unit=ssh
      systemctl reload "$unit" && chg "$unit reloaded (existing sessions stay connected)"
    fi
    if "$sshd" -T 2>/dev/null | grep -qx "passwordauthentication $pwauth"; then ok "effective sshd setting: passwordauthentication $pwauth"
    else warn "effective passwordauthentication is not '$pwauth' (another file overrides it?): sshd -T | grep -i passwordauth"; fi
    info "Test a NEW login in a second terminal before closing this one."
  fi
}

# ================================================================ MODULE: sysctl
mod_sysctl() {
  head1 "sysctl (kernel and network hardening)"
  info "ip_forward is deliberately untouched (Docker needs it)."
  write_file /etc/sysctl.d/90-hardening.conf 644 <<'EOF' || true
# Managed by harden.sh
# network
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
# kernel
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.sysrq = 0
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
  if [ "$WRITTEN" = 1 ]; then
    doit sysctl -e -p /etc/sysctl.d/90-hardening.conf >/dev/null && chg "sysctl values loaded (unknown keys on older kernels are ignored)"
  fi
  info "rp_filter is 'loose' (2) on purpose: strict (1) breaks multi-homed hosts and some WireGuard setups."
}

# ================================================================ MODULE: auditd
mod_auditd() {
  head1 "auditd (record changes to accounts, sudo, SSH, Docker config)"
  if [ "$FAMILY" = debian ]; then pkg_install auditd || true; else pkg_install audit || true; fi
  write_file /etc/audit/rules.d/90-hardening.rules 640 <<'EOF' || true
# Managed by harden.sh. View: ausearch -k identity | aureport -f
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudo
-w /etc/sudoers.d/ -p wa -k sudo
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /root/.ssh/ -p wa -k ssh_keys
-w /etc/docker/ -p wa -k docker
-w /etc/crowdsec/ -p wa -k crowdsec
EOF
  if [ "$WRITTEN" = 1 ]; then
    { have augenrules && doit augenrules --load >/dev/null 2>&1; } || true
    chg "audit rules loaded"
  fi
  enable_unit auditd || true
  info "Ship /var/log/audit/audit.log (or the journal) off the host so an intruder cannot erase it."
}

# ================================================================ MODULE: docker
mod_docker() {
  head1 "docker"
  if ! have docker && [ -z "$ROOT" ]; then skip "docker not installed"; return 0; fi
  local dj=/etc/docker/daemon.json want='{"no-new-privileges": true, "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}'
  local path="$ROOT$dj"
  if [ -f "$path" ] && have python3 && python3 - "$path" "$want" <<'PY'
import json,sys
cur=json.load(open(sys.argv[1])); want=json.loads(sys.argv[2])
sys.exit(0 if all(cur.get(k)==v for k,v in want.items()) else 1)
PY
  then ok "/etc/docker/daemon.json: no-new-privileges and log rotation set"
  elif ! have python3; then warn "python3 missing: cannot merge daemon.json; set no-new-privileges and log-opts yourself"
  elif ! applying; then warn "/etc/docker/daemon.json would get: no-new-privileges, json-file log rotation (10m x 3)"
  else
    backup "$path"; mkdir -p "$(dirname "$path")"
    python3 - "$path" "$want" <<'PY'
import json,os,sys
p=sys.argv[1]; want=json.loads(sys.argv[2])
cur=json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else {}
cur.update(want)
json.dump(cur,open(p+".tmp","w"),indent=2); os.replace(p+".tmp",p)
PY
    chg "/etc/docker/daemon.json merged (your other keys kept)"
    warn "Docker was NOT restarted. These take effect after 'systemctl restart docker' (restarts containers unless live-restore is on)."
  fi
  # read-only runtime checks
  [ -n "$ROOT" ] && return 0
  if docker info >/dev/null 2>&1; then
    local n; n="$(docker ps -q | wc -l)"
    info "$n running container(s)"
    local priv sock
    priv="$(docker ps -q | xargs -r docker inspect -f '{{.Name}} {{.HostConfig.Privileged}}' | awk '$2=="true"{print $1}' | tr '\n' ' ')"
    sock="$(docker ps -q | xargs -r docker inspect -f '{{.Name}} {{range .Mounts}}{{.Source}} {{end}}' | awk '/docker.sock/{print $1}' | tr '\n' ' ')"
    [ -z "$priv" ] && ok "no privileged containers" || warn "privileged containers: $priv"
    [ -z "$sock" ] && ok "no container mounts the Docker socket" || warn "containers with docker.sock (root-equivalent): $sock"
  fi
  if have ss && ss -H -ltn 2>/dev/null | grep -Eq ':(2375|2376)\s'; then warn "Docker API listening on TCP 2375/2376: close it or protect it with mTLS"; fi
}

# ================================================================ audit-only modules
mod_ports() {
  head1 "ports (what listens on a public address)"
  if ! have ss; then skip "ss not available"; return 0; fi
  [ -n "$ROOT" ] && { skip "test mode"; return 0; }
  local out; out="$(ss -H -tulnp 2>/dev/null | awk '{split($5,a,":"); addr=$5; if (addr !~ /^(127\.|\[::1\]|::1)/) print $1, addr, $7}' | sort -u)"
  if [ -z "$out" ]; then ok "nothing listens on a non-loopback address"; else
    warn "listening on non-loopback addresses (review each; honeypot ports and Docker-published ports are expected):"
    printf '%s\n' "$out" | sed 's/^/         /'
  fi
  if have firewall-cmd && systemctl is-active firewalld >/dev/null 2>&1; then ok "firewalld active"
  elif have ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then ok "ufw active"
  elif have nft && nft list ruleset 2>/dev/null | grep -q 'hook input'; then ok "nftables input rules present"
  elif have iptables && iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT (DROP|REJECT)'; then ok "iptables INPUT default policy drops"
  else warn "no host firewall with a default-deny inbound policy detected (this script does not enable one: it could cut you off)"; fi
  info "Docker published ports bypass ufw/firewalld rules: filter them in the DOCKER-USER chain."
}

mod_accounts() {
  head1 "accounts"
  [ -r "$ROOT/etc/shadow" ] || { skip "cannot read /etc/shadow"; return 0; }
  local e z
  e="$(awk -F: '($2==""){print $1}' "$ROOT/etc/shadow" | tr '\n' ' ')"
  [ -z "$e" ] && ok "no accounts with an empty password" || warn "empty password: $e"
  z="$(awk -F: '($3==0 && $1!="root"){print $1}' "$ROOT/etc/passwd" | tr '\n' ' ')"
  [ -z "$z" ] && ok "only root has UID 0" || warn "extra UID 0 accounts: $z"
  if grep -rqsE '^[^#]*NOPASSWD' "$ROOT/etc/sudoers" "$ROOT/etc/sudoers.d" 2>/dev/null; then warn "sudo NOPASSWD rules exist (check they are needed): grep -r NOPASSWD /etc/sudoers /etc/sudoers.d"; else ok "no sudo NOPASSWD rules"; fi
}

mod_mac() {
  head1 "mandatory access control"
  [ -n "$ROOT" ] && { skip "test mode"; return 0; }
  if [ "$FAMILY" = rhel ]; then
    if have getenforce; then
      [ "$(getenforce)" = Enforcing ] && ok "SELinux enforcing" || warn "SELinux is $(getenforce); set SELINUX=enforcing in /etc/selinux/config (test first)"
    else warn "SELinux tools not installed"; fi
  else
    if have aa-status && aa-status --enabled 2>/dev/null; then ok "AppArmor enabled"; else warn "AppArmor not active: apt install apparmor apparmor-utils"; fi
  fi
}

mod_time() {
  head1 "time sync (log correlation, TLS validity)"
  [ -n "$ROOT" ] && { skip "test mode"; return 0; }
  have timedatectl || { skip "timedatectl missing"; return 0; }
  [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] && ok "clock synchronised" || warn "clock not synchronised (enable chrony or systemd-timesyncd)"
}

# ---------------------------------------------------------------- run
for m in updates ssh sysctl auditd docker ports accounts mac time; do
  if selected "$m"; then "mod_$m" || true; fi
done

head1 "summary"
printf 'ok: %d   warnings: %d   changed: %d   skipped: %d\n' "$N_OK" "$N_WARN" "$N_CHG" "$N_SKIP"
if applying; then
  [ -d "$BACKUP" ] && echo "Backups of replaced files: $BACKUP"
  echo "Not done on purpose: firewall policy, SELinux/AppArmor mode, Docker restart, reboot."
else
  echo "Audit only: nothing was changed. Re-run with --apply to make the changes marked 'would'."
fi
