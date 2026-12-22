# VPN Manager

![CI](https://github.com/jl-segurayuste/vpn-manager/actions/workflows/ci.yml/badge.svg)

**Español** · [English](README.en.md)

Panel web para **administrar un servidor VPN** (OpenVPN y WireGuard) desde una interfaz
sencilla, en lugar de por línea de comandos. Pensado para que **alguien sin conocimientos
técnicos** pueda gestionar quién tiene acceso a la red: dar de alta dispositivos, descargar
su configuración y retirarles el acceso.

## Capturas

Tomadas en modo sandbox, con los datos ficticios de `sandbox/` (nombres e IPs de ejemplo).
Se regeneran con `python e2e/capturas.py` (necesita Playwright y Chrome).

![Dispositivos con acceso (OpenVPN)](docs/img/clientes.png)

<table>
<tr>
<td width="50%"><img src="docs/img/resumen.png" alt="Resumen"><br><sub><b>Resumen</b>: estado del servicio y totales</sub></td>
<td width="50%"><img src="docs/img/conexiones.png" alt="Conexiones"><br><sub><b>Conexiones</b>: quién está conectado ahora y su tráfico</sub></td>
</tr>
<tr>
<td><img src="docs/img/alta-dispositivo.png" alt="Alta de dispositivo"><br><sub><b>Alta de un dispositivo</b> en un paso</sub></td>
<td><img src="docs/img/servidor.png" alt="Configuración"><br><sub><b>Configuración</b> del servidor, editable</sub></td>
</tr>
<tr>
<td><img src="docs/img/servicio.png" alt="Servicio"><br><sub><b>Servicio</b>: recargar, reiniciar y parar</sub></td>
<td><img src="docs/img/registros.png" alt="Registros"><br><sub><b>Registros</b> del servidor, con los errores resaltados</sub></td>
</tr>
<tr>
<td><img src="docs/img/sistema.png" alt="Sistema"><br><sub><b>Sistema</b>: paquetes instalados y comprobaciones de seguridad</sub></td>
<td><img src="docs/img/usuarios.png" alt="Usuarios"><br><sub><b>Usuarios</b> del panel y sus roles</sub></td>
</tr>
<tr>
<td><img src="docs/img/actividad.png" alt="Actividad"><br><sub><b>Actividad</b>: registro de auditoría con búsqueda</sub></td>
<td><img src="docs/img/cuenta.png" alt="Mi cuenta"><br><sub><b>Mi cuenta</b>: verificación en dos pasos (2FA)</sub></td>
</tr>
</table>

<details>
<summary><b>WireGuard</b> (el mismo panel; se cambia de servidor abajo a la izquierda)</summary>

<table>
<tr>
<td width="50%"><img src="docs/img/wireguard-clientes.png" alt="WireGuard: dispositivos"><br><sub>Dispositivos, con código QR para el móvil</sub></td>
<td width="50%"><img src="docs/img/wireguard-conexiones.png" alt="WireGuard: conexiones"><br><sub>Conexiones</sub></td>
</tr>
<tr>
<td><img src="docs/img/wireguard-servidor.png" alt="WireGuard: configuración"><br><sub>Configuración</sub></td>
<td><img src="docs/img/login.png" alt="Inicio de sesión"><br><sub>Inicio de sesión</sub></td>
</tr>
</table>
</details>

<details>
<summary><b>Móvil</b></summary>

<p><img src="docs/img/movil.png" alt="Resumen en el móvil" width="260"> <img src="docs/img/movil-dispositivos.png" alt="Dispositivos en el móvil" width="260"></p>
</details>

## Características

- **Resumen**: totales de accesos activos, conectados y caducados/retirados.
- **Personas con acceso**: lista de certificados/clientes con su estado en lenguaje
  llano (*acceso activo*, *retirado*, *caducado*) y fecha de caducidad.
- **Alta de acceso**: crea un nuevo cliente y genera su fichero de configuración.
- **Descarga de configuración** (`.ovpn`) de cada acceso activo, completa: CA, certificado, clave y
  la clave del canal de control que use el servidor (`tls-crypt-v2`, `tls-crypt` o `tls-auth`), sobre
  la plantilla `client-template.txt` del servidor si existe.
- **Retirar acceso**: revoca el certificado, publica la CRL donde la lee el servidor (`crl-verify`)
  y, si hay interfaz de *management*, corta la sesión abierta.
- **Renovar acceso**: reemite el certificado de un dispositivo caducado.
- **Configuración del servidor**: endpoint público, puerto, protocolo, **rango de
  IPs**, **cifrados**, autenticación, DNS y rutas empujadas, CRL… y todas las
  directivas del `server.conf`.
- **Control del servicio**: arrancar, parar, reiniciar y recargar el servidor.
- **Desconectar** una sesión activa (en producción, por la interfaz de *management* de OpenVPN).
- **Registros**: últimas líneas del log del servidor VPN.
- **Conexiones en tiempo real**: quién está conectado, desde cuándo y su tráfico.
- **Interfaz de escritorio** (no móvil) con barra lateral, y **marca por protocolo**:
  emblema y color según la VPN activa (OpenVPN en naranja, WireGuard en granate).
- **Usuarios y roles** (administrador, operador, solo lectura) con permisos exigidos en el backend,
  **verificación en dos pasos** (TOTP) y registro de **actividad**.
- **Paquete de alta disponibilidad** (`POST /api/ha/clients/{name}/bundle`): si un
  mismo cliente existe en ambos backends, empaqueta en un único ZIP su acceso
  primario (OpenVPN) + un respaldo WireGuard + un script de vigilancia que
  conmuta solo si el primario deja de responder de verdad. Genera también el
  DNS de conmutación correcto (split-DNS vía `PostUp`/`PostDown`) para que los
  nombres internos sigan resolviendo tras el failover — ver
  [`vpn_manager/ha_bundle.py`](vpn_manager/ha_bundle.py).
- **Instalación y desinstalación, en dos niveles**, ambos con el mismo modelo de
  seguridad (sandbox por defecto, `VPNM_ALLOW_INSTALL=true` explícito, root
  requerido):
  - **Solo paquetes** (`vpn_manager/installer.py`): detecta la distro/gestor
    (apt/dnf/yum/pacman/zypper) e instala o quita únicamente los paquetes del
    sistema (`apt purge` opcional para limpiar también su configuración).
  - **Llave en mano** (`vpn_manager/bootstrap.py`): reutiliza los instaladores
    de referencia de [angristan](https://github.com/angristan) (descargados de
    una URL fijada a un commit concreto y verificados por SHA-256 antes de
    ejecutarse), que configuran o retiran el servidor entero (PKI,
    `server.conf`, firewall/NAT, primer cliente) de una sola vez.

## Seguridad

- **Autenticación obligatoria.** Login con contraseña (**PBKDF2-SHA256**, 600k
  iteraciones, comparación en tiempo constante) y sesión en **cookie firmada**
  (`HttpOnly`, `SameSite=Strict`, `Secure` configurable). Todo el panel y la API
  requieren sesión; solo son públicos `/login`, `/health`, `/metrics` (métricas Prometheus, sin
  datos de clientes) y los ficheros estáticos de `/assets`.
- **Seguro por defecto.** En producción sin `VPNM_ADMIN_PASSWORD_HASH`, la app
  **se niega a arrancar**. En sandbox usa la credencial de desarrollo `admin/admin`
  mostrando un aviso.
- **Anti–fuerza bruta**: bloqueo temporal por IP tras varios intentos fallidos.
- **Sandbox por defecto.** En desarrollo apunta a `./sandbox/`, **nunca** a un
  servidor VPN real. Apuntar a producción es una decisión explícita por
  configuración (`VPNM_SANDBOX=false` + rutas reales).
- **Validación estricta de nombres** (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`) para
  evitar inyección de comandos y *path traversal*.
- El certificado del **servidor** está protegido (no se puede crear ni revocar).
- Las operaciones reales delegan en `easy-rsa` mediante `subprocess` **sin shell**.
- El material criptográfico real está excluido del repositorio (ver `.gitignore`).

## Documentación

- [Manual de instalación](docs/INSTALACION.md) — dev (sandbox) y producción.
- [Manual de uso](docs/MANUAL-DE-USO.md) — el día a día del panel.
- [Especificación y hoja de ruta](docs/ESPECIFICACION.md) · [Auditoría de seguridad](docs/AUDITORIA-SEGURIDAD.md)

## Puesta en marcha

### Probarlo en un minuto con Docker

```bash
docker run --rm -p 127.0.0.1:8200:8200 ghcr.io/jl-segurayuste/vpn-manager
```

Abre http://127.0.0.1:8200 y entra con **admin / admin**. Es la demo (sandbox): trabaja con datos
de ejemplo dentro del contenedor y no toca ninguna VPN real. Para instalarlo de verdad, sigue
[docs/INSTALACION.md](docs/INSTALACION.md).

### Desde el código

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m vpn_manager           # http://127.0.0.1:8200
```

En desarrollo (sandbox) entra con **admin / admin**. Para producción, copia
`.env.example` a `.env`, genera tu contraseña con `python -m vpn_manager.hashpw`
y fija `VPNM_SECRET_KEY`.

## Tests

```bash
pytest -q                              # pruebas unitarias/integración (parsers, API, auth, roles…)
ruff check .
pip install -e ".[e2e]" && pytest e2e/ # e2e de la interfaz en navegador (Playwright)
```

## API

| Método | Ruta | Descripción |
|--------|------|-------------|
| `GET`  | `/` | Panel web (requiere sesión) |
| `GET`/`POST` | `/login` | Página y envío de login |
| `POST` | `/logout` | Cierra la sesión (la cookie deja de valer también en el servidor) |
| `POST` | `/api/me/password` | Cambia la contraseña propia `{"current": "...", "new": "..."}` |
| `GET`  | `/health` | Estado del servicio y modo sandbox (público) |
| `GET`  | `/api/openvpn/status` | Estado del servidor OpenVPN |
| `GET`  | `/api/openvpn/clients` | Lista de clientes/certificados |
| `GET`  | `/api/openvpn/connections` | Conexiones activas |
| `POST` | `/api/openvpn/clients` | Alta de cliente `{"name": "..."}` |
| `POST` | `/api/openvpn/clients/{name}/revoke` | Retira el acceso |
| `POST` | `/api/openvpn/clients/{name}/renew` | Renueva (reemite) el certificado |
| `GET`  | `/api/openvpn/clients/{name}/config` | Descarga el `.ovpn` |
| `POST` | `/api/openvpn/clients/{name}/save` | Guarda la config en una ruta del servidor |
| `POST` | `/api/openvpn/clients/{name}/email` | Envía la config por correo |
| `*`    | `/api/wireguard/*` | Equivalente para WireGuard (+ `/clients/{name}/qr`) |
| `POST` | `/api/openvpn/connections/{name}/disconnect` | Corta la conexión activa |
| `GET`  | `/api/openvpn/server` | Configuración del servidor (rangos, cifrados, DNS…) |
| `GET`  | `/api/openvpn/logs` | Últimas líneas del registro (`?lines=80`) |
| `POST` | `/api/openvpn/service/{action}` | `start`/`stop`/`restart`/`reload` |
| `PUT`  | `/api/openvpn/server` | Edita el `server.conf` (validado; rol administrador) |
| `GET`  | `/api/me` · `POST /api/me/2fa/{setup,enable,disable}` | Usuario actual y verificación en dos pasos |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/users[/{username}]` | Gestión de usuarios (administrador) |
| `GET`  | `/api/audit` | Registro de actividad (administrador) |
| `GET`  | `/api/preflight` | Comprobaciones de la configuración (administrador) |
| `GET`/`POST` | `/api/system/...` | Sistema, instalación y desinstalación (`.../plan` para verlo sin ejecutar) |
| `GET`  | `/metrics` | Métricas en formato Prometheus (público) |
| `POST` | `/api/ha/clients/{name}/bundle` | ZIP de alta disponibilidad (requiere el cliente ya creado en ambos backends) |

## Configuración

Variables de entorno con prefijo `VPNM_` (ver `vpn_manager/config.py`):
`VPNM_SANDBOX`, `VPNM_OPENVPN_PKI_INDEX`, `VPNM_OPENVPN_STATUS_FILE`,
`VPNM_OPENVPN_SERVICE`, etc.

## Hoja de ruta

- [x] **Fase 1** — OpenVPN, solo lectura (estado, clientes, conexiones).
- [x] **Fase 2** — OpenVPN, escritura (alta, revocación, descarga de config).
- [x] **Fase 3** — WireGuard (peers, claves, `wg show`, QR, configuración editable).
- [x] **Fase 4** — Historial y auditoría (página «Actividad», registro persistente).
- [ ] **Fase 5** — Despliegue interno. *(Autenticación, 2FA, hardening y HTTPS-ready ya hechos; falta desplegarlo y validarlo en vivo contra un servidor WireGuard real.)*

Detalle completo en [`docs/ESPECIFICACION.md`](docs/ESPECIFICACION.md).

## Licencia

MIT — ver [`LICENSE`](LICENSE).
