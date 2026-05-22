# Linux Security Command Cheat Sheet
**Tutor:** Remigiusz Ungeheuer

---

## Network Reconnaissance
```bash
nmap -sV -O target_ip           # Service & OS detection
nmap -sC -sV -p- target_ip      # Full port scan with default scripts
netstat -tulnp                  # Show listening ports
ss -tulnp                       # Modern alternative to netstat
```

## File & Permission Security
```bash
find / -perm -4000 2>/dev/null  # Find SUID binaries (privesc vectors)
ls -la /etc/shadow              # Check shadow file permissions
chmod 600 ~/.ssh/id_rsa         # Fix SSH key permissions
audit2allow -a                  # SELinux policy helper
```

## User & Process Auditing
```bash
who                             # Currently logged-in users
w                               # Extended who with CPU usage
last                            # Login history
ps aux --forest                 # Process tree
lsof -i :80                     # What process is on port 80?
```

## Log Locations
```bash
/var/log/auth.log       # SSH & sudo events (Debian/Ubuntu)
/var/log/secure         # SSH & sudo events (RHEL/CentOS)
/var/log/apache2/       # Web server access & error logs
/var/log/syslog         # System-wide events
journalctl -u ssh -f    # Live SSH log stream (systemd)
```

## Hash & Crypto
```bash
sha256sum file.txt              # SHA-256 checksum
md5sum file.txt                 # MD5 (integrity only — not security)
openssl enc -aes-256-cbc -in plain.txt -out enc.bin
openssl genrsa -out key.pem 4096
openssl req -new -x509 -key key.pem -out cert.pem -days 365
```

## Firewall (iptables / ufw)
```bash
ufw status verbose
ufw allow 22/tcp
ufw deny 23/tcp
iptables -L -n -v               # Show all rules
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
```
