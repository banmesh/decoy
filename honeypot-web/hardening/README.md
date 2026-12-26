# Host hardening (Debian, Ubuntu, AlmaLinux / Rocky / RHEL)

`harden.sh` audits a server and, only when you pass `--apply`, makes a small set of conservative changes.
It is meant for the VPS or host that runs this stack, but has nothing to do with Docker Compose.

    sudo ./harden.sh                         # audit: shows what is fine and what would change, changes nothing
    sudo ./harden.sh --apply                 # apply the safe modules
    sudo ./harden.sh --apply --only ssh --ssh-allow-users "alice"
    sudo ./harden.sh --apply --skip docker,auditd

## What it changes (`--apply`)

| Module | Debian / Ubuntu | AlmaLinux / Rocky / RHEL |
|---|---|---|
| `updates` | `unattended-upgrades` + `needrestart`, daily security updates, **no automatic reboot** | `dnf-automatic` set to security updates, `dnf-automatic-install.timer` enabled |
| `ssh` | drop-in `/etc/ssh/sshd_config.d/00-hardening.conf`: key-only logins, `PermitRootLogin prohibit-password`, `MaxAuthTries 3`, no X11 forwarding (and `AllowUsers` if you pass `--ssh-allow-users`) | same |
| `sysctl` | `/etc/sysctl.d/90-hardening.conf`: no ICMP/IP redirects or source routing, SYN cookies, `kptr_restrict`, `dmesg_restrict`, protected links/fifos, BPF hardening. `ip_forward` is not touched (Docker needs it) | same |
| `auditd` | installs auditd; rules watch accounts, sudoers, sshd config, root's `.ssh`, `/etc/docker`, `/etc/crowdsec` | same (package `audit`) |
| `docker` | merges `no-new-privileges` and log rotation (10 MB x 3) into `daemon.json`, keeping your other keys. **Docker is not restarted.** | same |

Always shown, never changed: `ports` (what listens publicly, whether a default-deny firewall exists), `accounts`
(empty passwords, extra UID 0, sudo NOPASSWD), `mac` (AppArmor / SELinux state), `time` (clock sync).

## Safety rules built in

* Audit is the default. Every replaced file is copied to `/var/backups/hardening/<timestamp>/` first.
* **SSH lockout protection:** password logins are only disabled if an `authorized_keys` entry exists for the account you
  are using (`$SUDO_USER` and root) or for the users in `--ssh-allow-users`. Otherwise it keeps them on and tells you.
  If your keys come from a cloud agent or `AuthorizedKeysCommand` the script cannot see them and will stay on the safe side.
* The drop-in is named `00-` so it wins over cloud-init's `50-cloud-init.conf` (OpenSSH uses the first value it sees).
  After `--apply` it checks the effective value with `sshd -T`. It validates with `sshd -t` and only **reloads**
  sshd, so your current session stays connected. **Test a new login in a second terminal before closing the first.**
* If `sshd_config` has no `Include /etc/ssh/sshd_config.d/*.conf` line the script does not edit the main file; it tells you what to add.

## What it deliberately does not do

* **Firewall policy.** Enabling ufw/firewalld on a host that already runs CrowdSec's firewall bouncer, nftables/iptables honeyports
  or Docker can cut you off or fight those rules. The audit tells you whether a default-deny exists. Docker published ports bypass
  ufw/firewalld: filter them in the `DOCKER-USER` chain.
* SELinux/AppArmor mode, rebooting, restarting Docker, removing packages, changing users or passwords.

## Other things worth doing by hand

* Put management interfaces (Proxmox, Portainer, Traefik dashboard, Banmesh) behind a VPN or SSO.
* Ship logs off the host. Keep offline or immutable backups and test a restore.
* Registrar lock + 2FA, DNSSEC, CAA records, and the Certificate Transparency watch for your domains.
* `lynis audit system` (read-only) gives a scored list of what is still missing.
