# Integration suite

Attacks a running HoneyOS with the tools a real intruder would use, then asks
the HoneyOS API whether each attack was recorded. Unit tests can't catch a
container that won't start, or a client that disconnects before sending its
password. This suite does.

| Check | Tool | Passes when |
|---|---|---|
| `ssh_login_exec` | `ssh` (askpass answers every prompt on one connection) | the password and an `ssh host cmd` command are both recorded |
| `ssh_hydra`, `ftp_hydra` | `hydra` | the brute-force attempts are recorded |
| `ftp_login_list` | `ftplib` (USER/PASS repeated on one connection) | the FTP login is captured and a PASV listing works |
| `ftp_bounce_refused` | `ftplib` | `PORT` to another host gets a 5xx reply and an `ftp_bounce_attempt` event |
| `telnet_crlf_login` | socket, CR LF line endings, retries at the login prompt | the exact password and the next command are recorded |
| `mysql_client_login` | `mariadb` client | the login is recorded |
| `postgresql_client_login` | `psql` | the username and cleartext password are recorded |
| `smb_smbclient`, `smb_impacket` | `smbclient`, impacket | a NetNTLM hash in hashcat format is recorded |
| `rdp_default`, `rdp_tls`, `rdp_standard_security` | `xfreerdp` | the plaintext RDP password is recorded |
| `rdp_nla` | `xfreerdp /sec:nla` | a NetNTLMv2 hash is recorded via CredSSP (a second attempt is allowed: with `RDP_NLA_MODE=fallback` the first is offered TLS) |
| `dns_*` | `dig`, raw UDP | A queries are answered; AXFR over UDP is empty and truncated; AXFR over TCP works; ANY over UDP gets a single answer |
| `http_methods`, `https_methods` | `curl` | GET, POST, HEAD and OPTIONS are all answered and logged |
| `nmap_no_honeyos_fingerprint` | `nmap -sV`, `ssl-cert`, `banner` | no banner or certificate names HoneyOS |
| `nmap_parallel_not_blocked` | default parallel `nmap -sV`, then a rescan | no port shows `tcpwrapped`, and the scanner is not blocked |

The honeypot runs with its default login policy (SSH, Telnet and FTP accept
the 2nd to 4th attempt on a connection), so the login checks keep trying on
the same connection, as a brute-forcer does.

Each run uses its own usernames (`it<random>…`), so a check only ever matches
the events it caused. The noisy checks (hydra, nmap) run last.

## Against a real install

```bash
make integration TARGET=192.0.2.10 ADMIN_PASSWORD='your admin password'
# on a fresh install, use the setup token instead (this creates the admin password):
make integration TARGET=192.0.2.10 SETUP_TOKEN=...
```

The attacks are stored as real events on that install, and nmap or hydra may
get the machine you test from throttled for an hour. Run only the checks you
want with `ONLY=ssh_login_exec,dns_query`.

## As CI runs it

```bash
make integration-local
```

This builds the image and starts a throwaway copy with `docker-compose.yml`'s
hardening and `integration/compose.ci.yml`. That copy has its own container
name, its own env file and data directory under `/tmp/honeyos-ci`, and the
dashboard on loopback only. It then runs the smoke checks (`ci.sh check`),
attacks the copy from its compose network on the internal ports
(`PORT_MODE=internal`), and tears it down. `.github/workflows/container.yml`
does the same on amd64 and arm64 for every pull request and every push to
`main`.
