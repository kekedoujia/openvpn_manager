# OpenVPN Manager

A web GUI for an OpenVPN server installed with the Nyr/angristan
`openvpn-install.sh` script. Single Go binary, password-protected, runs as a
systemd service, binds to an IP you choose at deploy time.

## Features

- **Dashboard** — service status and live connected clients (real address,
  VPN IP, bytes in/out, connected since).
- **Clients** — create (issues a 10-year, no-password cert), download the
  ready-to-use inline `.ovpn`, revoke (regenerates the CRL; no restart needed).
- **Fixed IP per client** — assign/clear a static VPN IP via
  `client-config-dir`; applies on the client's next connection.
- **Per-client current IP** — see each connected client's live VPN IP.
- **Routes & network** — edit pushed routes, server-side routes, and pushed DNS
  in `server.conf` (timestamped backup; apply with a restart button).
- **Setup** — drives the bundled `openvpn-install.sh` to install on a fresh host
  or uninstall (danger zone, type-to-confirm).

It operates directly on the standard layout: `/etc/openvpn/server` (server.conf,
easy-rsa PKI, crl.pem, tc.key, client-common.txt), the
`client-config-dir`, and the `status` log — all auto-detected from `server.conf`.

## Configuration (env)

| Variable | Default | Description |
|----------|---------|-------------|
| `ADMIN_PASSWORD` | (required) | Web UI password |
| `LISTEN_ADDR` | `:8080` | Bind address, e.g. `10.8.0.1:8080` |
| `OVPN_DIR` | `/etc/openvpn/server` | OpenVPN server directory |
| `INSTALL_SH` | `/usr/local/share/openvpnmgr/openvpn-install.sh` | Bundled installer for the Setup page |

## Build & deploy

```bash
make build
sudo ./deploy/install.sh ./openvpnmgr   # asks for bind IP, port, password
sudo systemctl start openvpnmgr
journalctl -u openvpnmgr -f
```

Then open `http://<bind-ip>:<port>/`.

## Notes

- Runs as **root** — it needs easy-rsa/PKI access and `systemctl` control of
  `openvpn-server@server`. Bind it to a trusted IP (e.g. the VPN-internal
  `10.8.0.1`) and set a strong password.
- **Revocation** takes effect on the next client connection (the running server
  re-reads `crl.pem` per connection); no restart, so online clients are not
  dropped. To force-disconnect an already-connected revoked client immediately,
  restart the service.
- **Route/DNS changes** require a service restart to take effect — the UI saves
  to `server.conf` and offers a restart button (a restart briefly drops all
  online clients).

## Layout

| File | Description |
|------|-------------|
| `main.go`    | env, HTTP server, graceful shutdown |
| `ovpn.go`    | install detection, index.txt/status parsing, easyrsa create/revoke, .ovpn build, CCD static IP, service control |
| `routes.go`  | server.conf route/push/DNS read & write (with backup) |
| `install.go` | drives the bundled openvpn-install.sh (install/uninstall) |
| `auth.go`    | password login + signed session cookie |
| `admin.go` + `templates/` | web handlers and pages (embedded) |
| `deploy/`    | systemd unit, env example, installer |
| `openvpn-install.sh` | bundled Nyr installer |
