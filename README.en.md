# VPN Manager

[![CI](https://github.com/jl-segurayuste/vpn-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/jl-segurayuste/vpn-manager/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jl-segurayuste/vpn-manager)](https://github.com/jl-segurayuste/vpn-manager/releases)
[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

[Español](README.md) · **English**

A web panel to **run an OpenVPN and WireGuard server** without the command line. It is designed so that
**someone without a technical background** can manage who has access to the network: add devices,
download their configuration and revoke their access.

The interface and the detailed documentation are in Spanish.

## Try it in a minute

```bash
docker run --rm -p 127.0.0.1:8200:8200 ghcr.io/jl-segurayuste/vpn-manager
```

Open http://127.0.0.1:8200 and sign in with **admin / admin**. This is the demo (sandbox): it works on
sample data inside the container and never touches a real VPN.

## Screenshots

Taken in sandbox mode with fictitious names and addresses.

![Devices with access (OpenVPN)](docs/img/clientes.png)

<table>
<tr>
<td width="50%"><img src="docs/img/resumen.png" alt="Overview"><br><sub><b>Overview</b>: service status and totals</sub></td>
<td width="50%"><img src="docs/img/conexiones.png" alt="Connections"><br><sub><b>Connections</b>: who is connected and their traffic</sub></td>
</tr>
<tr>
<td><img src="docs/img/alta-dispositivo.png" alt="Adding a device"><br><sub><b>Adding a device</b> in one step</sub></td>
<td><img src="docs/img/servidor.png" alt="Settings"><br><sub><b>Server settings</b>, editable</sub></td>
</tr>
<tr>
<td><img src="docs/img/wireguard-clientes.png" alt="WireGuard devices"><br><sub><b>WireGuard</b>: devices, with a QR code for phones</sub></td>
<td><img src="docs/img/actividad.png" alt="Activity"><br><sub><b>Activity</b>: searchable audit log</sub></td>
</tr>
</table>

There are more in the [Spanish README](README.md#capturas).

## Features

- **Access management**: create, download, renew and revoke clients. Revoking publishes the CRL where the
  server reads it and, with the OpenVPN management interface available, drops the open session.
- **Complete `.ovpn` files**: CA, certificate, key and whichever control-channel key the server uses
  (`tls-crypt-v2`, `tls-crypt` or `tls-auth`). WireGuard clients also get a QR code.
- **Server settings**: endpoint, port, protocol, address ranges, ciphers, DNS and routes, with validation.
- **Service control and live view**: start, stop, restart and reload, current connections and logs.
- **Users and roles**: administrator, operator and read-only, enforced in the backend, with two-factor
  authentication (TOTP) and an audit log.
- **High-availability bundle**: if a client exists in both backends, it builds a ZIP with OpenVPN as the
  primary, WireGuard as the backup and a watchdog script that switches over only when the primary really
  stops responding, keeping split DNS working.
- **Installation and removal**: only the packages, on apt, dnf, yum, pacman or zypper, or a turnkey server
  based on [angristan](https://github.com/angristan)'s installers, pinned to a commit and verified with
  SHA-256 before running. Both are off by default.

## Security

- **Sign-in is mandatory.** Passwords use PBKDF2-SHA256 with 600,000 iterations and constant-time
  comparison. Sessions use a signed `HttpOnly`, `SameSite=Strict` cookie. Only `/login`, `/health`,
  `/metrics` (no client data) and static assets are public.
- **Safe by default.** In production the app refuses to start without an administrator password. In
  development it points at `./sandbox/`, never at a real server.
- **Brute-force protection** with temporary lockouts.
- **No shell.** Client names are strictly validated and `easy-rsa` runs through `subprocess` with
  argument lists. OpenVPN directives that can run commands cannot be added from the panel unless you
  allow it explicitly.
- The server's own certificate is protected: it cannot be created or revoked from the panel.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Running from source

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m vpn_manager           # http://127.0.0.1:8200
```

For production, copy `.env.example` to `.env`, generate your password hash with
`python -m vpn_manager.hashpw` and set `VPNM_SECRET_KEY`. The full steps are in the
[installation guide](docs/INSTALACION.md) (Spanish).

```bash
pytest -q                              # unit and integration tests
ruff check .
pip install -e ".[e2e]" && pytest e2e/ # browser tests (Playwright)
```

## API

Everything in the panel is also available over HTTP: `/api/openvpn/*` and `/api/wireguard/*` for clients,
connections, server settings and service control, `/api/users` and `/api/audit` for administration, and
`/metrics` in Prometheus format. The complete table is in the [Spanish README](README.md#api).

## Status

OpenVPN, WireGuard and the audit log are complete. What is still missing is validating the panel live
against a real WireGuard server. Details are in the [specification](docs/ESPECIFICACION.md) (Spanish).

## License

MIT. See [LICENSE](LICENSE).
