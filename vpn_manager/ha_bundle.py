"""Paquete de alta disponibilidad: combina el acceso OpenVPN (primario) de un
cliente con su par WireGuard (respaldo) en un único ZIP descargable, con
failover automático y DNS correcto en la conmutación.

Por qué existe este módulo: un failover manual bien probado durante semanas
seguía rompiendo la resolución de nombres internos en cuanto conmutaba al
respaldo, porque el dominio DNS de "solo esto por el túnel" nunca se replicó
en el perfil de respaldo — la red funcionaba, pero nada resoluble por nombre.
Este módulo genera ambas cosas juntas desde el primer día, para que ese fallo
no pueda repetirse: el respaldo WireGuard lleva el DNS correcto en su propio
fichero (`PostUp`/`PostDown`), no depende de la app ni de NetworkManager.
"""
from __future__ import annotations

import io
import ipaddress
import re
import shlex
import zipfile
from dataclasses import dataclass, field

# Linux no admite nombres de interfaz de más de 15 caracteres y wg-quick toma el nombre del fichero.
_IFNAME_MAX = 15
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,252})$")
_DOMAIN_RE = re.compile(r"^~?(?:\.|[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*\.?)$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!%+,=-]+$")


class BundleError(ValueError):
    """Parámetro del paquete no válido."""


@dataclass
class FailoverConfig:
    """Parámetros del paquete de alta disponibilidad para un cliente concreto."""

    name: str
    # Objetivo(s) de comprobación de salud: algo que SOLO se alcanza a través
    # de la VPN primaria (p. ej. la IP de la LAN remota o del propio servidor
    # de gestión) — comprobar "¿hay Internet?" no dice nada sobre si el túnel
    # primario en concreto funciona.
    health_check_hosts: list[str]
    health_check_port: int = 443
    split_dns_domain: str = ""  # p.ej. "~miempresa.local" (vacío = sin split-DNS)
    dns_servers: list[str] = field(default_factory=list)
    notify_webhook: str = ""  # URL genérica (ntfy, Discord, etc.); vacío = sin avisos
    check_interval_seconds: int = 60


def backup_iface(name: str) -> str:
    """Nombre de la interfaz (y del .conf) de respaldo: «<nombre>-backup», recortando el nombre
    para no pasar de 15 caracteres; con uno más largo, wg-quick no levantaba el respaldo."""
    suffix = "-backup"
    return name[: _IFNAME_MAX - len(suffix)] + suffix


def validate(cfg: FailoverConfig) -> None:
    """Rechaza valores que no sean lo que dicen ser. Todos acaban en un script y en el PostUp del
    WireGuard, que se ejecutan como root en el equipo del cliente: sin esto, un valor con comillas
    o «$(...)» inyectaba órdenes."""
    if not cfg.health_check_hosts:
        raise BundleError("Indica al menos un host de comprobación.")
    for host in cfg.health_check_hosts:
        if not _HOST_RE.fullmatch(host or ""):
            raise BundleError(f"Host de comprobación no válido: «{host}».")
    for server in cfg.dns_servers:
        try:
            ip = ipaddress.ip_address(server)
            # «fe80::1%zona» también es una IPv6 válida, y la zona admite cualquier texto («%x; orden»):
            # acababa sin comillas en el PostUp, que se ejecuta como root.
            if getattr(ip, "scope_id", None):
                raise ValueError("zona no permitida")
        except ValueError:
            raise BundleError(f"Servidor DNS no válido (debe ser una IP): «{server}».") from None
    if cfg.split_dns_domain and not _DOMAIN_RE.fullmatch(cfg.split_dns_domain):
        raise BundleError(f"Dominio de split-DNS no válido: «{cfg.split_dns_domain}».")
    if cfg.notify_webhook and not _URL_RE.fullmatch(cfg.notify_webhook):
        raise BundleError("La URL de aviso debe ser http(s):// y sin espacios ni comillas.")


def render_wireguard_conf_with_dns(base_conf: str, cfg: FailoverConfig) -> str:
    """Sustituye la línea `DNS =` plana de la plantilla por PostUp/PostDown de
    split-DNS, si se pidió. Sin esto, el respaldo funciona a nivel de red pero
    deja de resolver los dominios internos en cuanto se activa.
    """
    if not cfg.split_dns_domain or not cfg.dns_servers:
        return base_conf

    servers = " ".join(cfg.dns_servers)
    post_up = (
        f'PostUp = resolvectl dns %i {servers}; '
        f'resolvectl domain %i {shlex.quote(cfg.split_dns_domain)}'
    )
    post_down = "PostDown = resolvectl revert %i"

    lines = [ln for ln in base_conf.splitlines() if not ln.strip().startswith("DNS =")]
    out: list[str] = []
    inserted = False
    for line in lines:
        out.append(line)
        if not inserted and line.strip().startswith("PrivateKey"):
            out.append(post_up)
            out.append(post_down)
            inserted = True
    if not inserted:  # plantilla sin PrivateKey real (placeholder) -- añadir al principio
        out = [post_up, post_down, *out]
    return "\n".join(out) + "\n"


def render_failover_script(cfg: FailoverConfig) -> str:
    """Genera el script de vigilancia + failover (bash, portable).

    Se apoya solo en `wg-quick` + `ip`/`resolvectl` + `curl` — funciona en
    cualquier Linux con wireguard-tools instalado, con o sin NetworkManager.
    Idempotente frente al fallo real encontrado en producción: si la
    interfaz de respaldo ya existe de un intento anterior sin limpiar,
    `wg-quick up` falla con "already exists" — aquí se limpia antes.
    """
    hosts = " ".join(shlex.quote(h) for h in cfg.health_check_hosts)
    iface = backup_iface(cfg.name)
    return f'''#!/usr/bin/env bash
# Generado por vpn-manager -- vigila la VPN primaria de "{cfg.name}" y, si
# deja de responder de verdad (dos comprobaciones seguidas), activa el
# respaldo WireGuard ("{iface}.conf"). No vuelve a la primaria en
# automático al recuperarse -- eso se hace a mano, para evitar oscilar.
#
# Requiere: wireguard-tools (wg-quick), curl. Pensado para ejecutarse vía
# cron o un systemd timer cada {cfg.check_interval_seconds}s.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
WG_IFACE={shlex.quote(iface)}
# Donde dice el README (/etc/wireguard) o, si no está ahí, junto al script.
WG_CONF="/etc/wireguard/${{WG_IFACE}}.conf"
[ -f "$WG_CONF" ] || WG_CONF="${{SCRIPT_DIR}}/${{WG_IFACE}}.conf"
HEALTH_HOSTS=({hosts})
HEALTH_PORT={cfg.health_check_port}
NOTIFY_URL={shlex.quote(cfg.notify_webhook) if cfg.notify_webhook else '""'}

notify() {{
  local msg="$1"
  [ -n "$NOTIFY_URL" ] || return 0
  curl -fsS -m 8 -d "$msg" "$NOTIFY_URL" >/dev/null 2>&1 || true
}}

healthy() {{
  local host
  for host in "${{HEALTH_HOSTS[@]}}"; do
    timeout 5 bash -c "echo > /dev/tcp/${{host}}/${{HEALTH_PORT}}" 2>/dev/null && return 0
  done
  return 1
}}

# Ya estamos en el respaldo y todo bien -- nada que hacer.
if ip link show "$WG_IFACE" >/dev/null 2>&1 && healthy; then
  exit 0
fi

healthy && exit 0

# Primer fallo -- puede ser un hipo puntual, confirmar con un segundo intento.
sleep 8
healthy && exit 0

notify "VPN primaria caída, activando respaldo WireGuard ({cfg.name})"

# Idempotente: si la interfaz ya existe de un intento anterior sin limpiar,
# tirarla primero (evita el "already exists" de wg-quick).
if ip link show "$WG_IFACE" >/dev/null 2>&1; then
  wg-quick down "$WG_CONF" >/dev/null 2>&1 || ip link delete dev "$WG_IFACE" 2>/dev/null || true
fi

if wg-quick up "$WG_CONF"; then
  sleep 3
  if healthy; then
    notify "Respaldo WireGuard activo, conectividad restaurada ({cfg.name})"
  else
    notify "ALERTA: el respaldo WireGuard tampoco recuperó conectividad ({cfg.name}) -- revisar a mano"
  fi
else
  notify "ALERTA: wg-quick up falló para el respaldo ({cfg.name}) -- revisar a mano"
fi
'''


def _cron_expression(seconds: int) -> str | None:
    """Expresión de cron que se ejecuta exactamente cada `seconds`, o None si cron no puede
    (menos de un minuto, o minutos que no dividen la hora: con `*/7` habría un hueco de 4)."""
    minutes, rest = divmod(seconds, 60)
    if rest or minutes == 0:
        return None
    if minutes == 1:
        return "* * * * *"
    if minutes == 60:
        return "0 * * * *"
    return f"*/{minutes} * * * *" if 60 % minutes == 0 else None


def _schedule_instructions(cfg: FailoverConfig) -> str:
    """Cómo programar el script cada `check_interval_seconds`. Necesita root (wg-quick, ip link)."""
    script = f"{cfg.name}-failover.sh"
    cron = _cron_expression(cfg.check_interval_seconds)
    if cron is not None:
        return f'''Dale permiso de ejecución y prográmalo en el cron de root:

  ```
  chmod +x {script}
  sudo crontab -e
  # añadir: {cron} /ruta/a/{script}
  ```'''
    unit = f"{cfg.name}-failover"
    return f'''Cron no puede ejecutarlo
  exactamente cada {cfg.check_interval_seconds} segundos: usa un temporizador de systemd.
  Dale permiso de ejecución y crea estos dos ficheros como root:

  ```
  # /etc/systemd/system/{unit}.service
  [Unit]
  Description=Failover VPN de {cfg.name}

  [Service]
  Type=oneshot
  ExecStart=/ruta/a/{script}
  ```

  ```
  # /etc/systemd/system/{unit}.timer
  [Unit]
  Description=Comprueba la VPN de {cfg.name} cada {cfg.check_interval_seconds} s

  [Timer]
  OnBootSec={cfg.check_interval_seconds}s
  OnUnitActiveSec={cfg.check_interval_seconds}s
  AccuracySec=1s

  [Install]
  WantedBy=timers.target
  ```

  ```
  chmod +x {script}
  sudo systemctl daemon-reload
  sudo systemctl enable --now {unit}.timer
  ```'''


def render_readme(cfg: FailoverConfig) -> str:
    iface = backup_iface(cfg.name)
    return f'''# Paquete de alta disponibilidad — {cfg.name}

- `{cfg.name}.ovpn` — conexión primaria (OpenVPN). Impórtala normalmente.
- `{iface}.conf` — respaldo WireGuard. Colócalo en
  `/etc/wireguard/{iface}.conf` (permisos 600, `chmod 600`).
- `{cfg.name}-failover.sh` — vigila la primaria cada {cfg.check_interval_seconds} segundos
  y activa el respaldo si hace falta. {_schedule_instructions(cfg)}

No vuelve a la VPN primaria en automático al recuperarse — eso se hace a
mano (`wg-quick down /etc/wireguard/{iface}.conf`) una vez
confirmado que la primaria ya funciona, para evitar oscilar entre las dos.
'''


def build_bundle_zip(*, openvpn_conf: str, wireguard_conf: str, cfg: FailoverConfig) -> bytes:
    """Empaqueta ambas configs + el script de failover + un README en un ZIP."""
    validate(cfg)
    wg_conf_with_dns = render_wireguard_conf_with_dns(wireguard_conf, cfg)
    script = render_failover_script(cfg)
    readme = render_readme(cfg)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{cfg.name}.ovpn", openvpn_conf)
        zf.writestr(f"{backup_iface(cfg.name)}.conf", wg_conf_with_dns)
        zf.writestr(f"{cfg.name}-failover.sh", script)
        zf.writestr("README.md", readme)
    return buf.getvalue()
