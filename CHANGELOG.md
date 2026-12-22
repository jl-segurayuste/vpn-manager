# Cambios

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versiones según
[SemVer](https://semver.org/lang/es/). Cada versión publicada tiene su etiqueta `vX.Y.Z` y su
release en GitHub. Las versiones anteriores a la 0.3.5 no tienen etiqueta: se publicaron solo en
la rama principal.

## [Sin publicar]

### Seguridad
- Paquete de alta disponibilidad: un servidor DNS con zona IPv6 (`fe80::1%x; orden`) pasaba la
  validación y su texto acababa en el `PostUp` del WireGuard, que se ejecuta como root en el equipo
  del cliente. Las zonas ya no se admiten.
- Configuración del servidor OpenVPN: `tls-crypt-v2-verify`, `client-crresponse`, `dns-updown`,
  `iproute`, `engine`, `providers`, `setenv`, y las que escriben ficheros o abren la consola de
  management (`log`, `status`, `writepid`, `management`…), tampoco se pueden añadir ni cambiar desde
  el panel sin `VPNM_ALLOW_COMMAND_DIRECTIVES=true`. Las que ya existen se conservan.
- «Salir» cierra la sesión también en el servidor: una copia de la cookie seguía valiendo hasta
  caducar. Tras actualizar hay que volver a iniciar sesión una vez.
- Activar o quitar el 2FA tiene límite de intentos, y el paso del código caduca a los 5 minutos.
- `/docs`, `/redoc` y `/openapi.json` ya no se publican: enseñaban la API sin iniciar sesión.

### Añadido
- «Mi cuenta»: cada usuario puede cambiar su contraseña (antes solo un administrador).

### Corregido
- Varias altas a la vez: se perdían accesos de OpenVPN y se repetían IP de WireGuard. Las
  escrituras van ahora de una en una.
- Un código 2FA o una contraseña con caracteres no válidos daba error 500.

## [0.3.8] — 2026-12-18

### Añadido
- Imagen de Docker de la demo (sandbox) en `ghcr.io/jl-segurayuste/vpn-manager`, para amd64 y
  arm64, publicada con cada versión. Basta `docker run --rm -p 127.0.0.1:8200:8200
  ghcr.io/jl-segurayuste/vpn-manager` para probar el panel sin instalar nada.

## [0.3.7] — 2026-12-11

### Corregido
- Paquete de alta disponibilidad: las instrucciones programan el script de failover con el
  intervalo elegido. Antes ponían siempre un cron de cada minuto (con 300 s se comprobaba cada
  minuto); ahora usan un cron exacto (`*/5 * * * *`) o, si cron no puede (menos de un minuto o
  minutos que no dividen la hora), un temporizador de systemd. El cron es el de root
  (`sudo crontab -e`): el script usa `wg-quick` e `ip link`.
- Tildes en los avisos que manda el script de failover.

## [0.3.6] — 2026-12-10

### Seguridad
- Login: el texto se escapa con `html.escape` y el mensaje de error se inserta después de procesar
  la plantilla (señalado por CodeQL).
- Si los registros de OpenVPN no se pueden leer, el detalle del error va al log del panel y no a
  la respuesta de la API.
- En modo desarrollo, el aviso de arranque ya no escribe la contraseña en el log.
- Política de seguridad: los avisos de vulnerabilidades se envían de forma privada desde la
  pestaña *Security* de GitHub, con respuesta en 7 días.

### Cambiado
- Metadatos del paquete completos: licencia en formato SPDX, README y enlaces del proyecto
  (incluido este registro de cambios).

### Interno
- CI con Python 3.15 y permisos mínimos del token.

## [0.3.5] — 2026-11-30

### Añadido
- Capturas del panel en el README (OpenVPN, WireGuard y vista móvil).

### Corregido
- La vista móvil no tenía diseño adaptable y era difícil de usar.
- Los tests escribían en `sandbox/data/`; ahora usan un directorio temporal.
- Documentación: invocación real del instalador de OpenVPN.

## 0.3.4 — 2026-11-04

### Seguridad
- Añadir o cambiar desde el panel directivas que ejecutan órdenes como root (`up`,
  `script-security`, `plugin`, `client-connect` o `PostUp`) exige
  `VPNM_ALLOW_COMMAND_DIRECTIVES=true`; las que ya existen se conservan.

### Añadido
- Comprobaciones previas: avisos sobre `crl-verify`, la interfaz de management y las directivas
  que ejecutan órdenes.

### Corregido
- La instalación llave en mano de OpenVPN no instalaba: el script fijado necesita el subcomando
  `install` (sin él mostraba la ayuda, salía con 0 y el panel daba OpenVPN por instalado). Ahora
  se comprueba que exista la configuración del servidor.
- `apt` se ejecuta sin interacción (`DEBIAN_FRONTEND`, stdin cerrado).

## 0.3.3 — 2026-11-04

### Seguridad
- Retirar un acceso OpenVPN lo retira de verdad: la CRL se regeneraba en la PKI, pero el servidor
  lee la copia indicada en `crl-verify`, así que el acceso retirado seguía conectando. Ahora se
  publica donde indica `crl-verify`.
- El certificado del propio servidor ya no se puede revocar desde el panel.

### Añadido
- Desconexión de clientes por la interfaz de management (unix o tcp, con contraseña); al retirar
  un acceso se corta su sesión.

### Corregido
- El `.ovpn` en producción no llevaba CA, certificado, clave ni clave TLS: ahora se genera
  completo sobre `client-template.txt`, con `tls-crypt-v2` por cliente, `tls-crypt` o `tls-auth`.
- Tras renovar se tomaba la entrada antigua de `index.txt`; un nombre retirado se puede volver a
  crear.
- WireGuard: formato `### Client nombre` del instalador; sin clave guardada, error claro en vez de
  una configuración inservible.
- `docker compose`: el sandbox va en un volumen (antes daba 500 al crear clientes); los errores de
  E/S devuelven 503 con mensaje.
- Documentación corregida frente al código (rutas, permisos de root, endpoints públicos, API).

## 0.3.2 — 2026-11-04

### Seguridad
- Paquete de alta disponibilidad: los hosts, el DNS, el dominio y la URL de aviso se validan y se
  pasan entre comillas de shell (había inyección de órdenes en el script de failover, que se
  ejecuta como root).
- Configuraciones de cliente, `users.json`, configuraciones guardadas en el servidor y `wg0.conf`
  se escriben de forma atómica y con permisos 0600.
- Si `users.json` no se puede leer, el panel no arranca en vez de volver a crear el administrador.
- Guardar o enviar una configuración exige el permiso `clients:config`, como descargarla.

### Corregido
- El nombre de la interfaz de respaldo se recorta a 15 caracteres (límite del kernel).

### Interno
- CI: `pip-audit` bloqueante, Python 3.13 y 3.14 y ejecución semanal.

## 0.3.1 — 2026-10-21

### Seguridad
- El rol «Solo lectura» podía descargar las configuraciones de los clientes (OpenVPN, WireGuard,
  QR y paquete de alta disponibilidad), que llevan su clave privada. Nuevo permiso
  `clients:config` para administrador y operador; la interfaz oculta esas acciones a quien no lo
  tiene.
- `POST /api/me/2fa/setup` desactivaba el 2FA sin pedir código; con el 2FA activo ahora devuelve
  409.
- Cambiar la contraseña o el 2FA invalida las demás sesiones del usuario.
- El escape de la interfaz incluye las comillas.

## 0.3.0 — 2026-08-09

Desarrollo inicial (del 28/06 al 09/08 de 2026), con la versión 0.3.0 en el código.

### Añadido
- Panel web para OpenVPN: consulta del servidor y gestión de accesos (crear, renovar, retirar,
  desconectar y descargar la configuración completa).
- WireGuard con códigos QR y selector OpenVPN/WireGuard en el panel.
- Autenticación con sesión, varios usuarios con roles y permisos, y verificación en dos pasos
  (TOTP).
- Configuración del servidor editable con validación, para OpenVPN y WireGuard.
- Entrega de configuraciones guardándolas en el servidor o enviándolas por correo.
- Instalación y desinstalación de OpenVPN y WireGuard en varias distribuciones, incluida la
  instalación llave en mano con los instaladores de angristan fijados y verificados con SHA-256.
- Paquete de alta disponibilidad: OpenVPN como principal y WireGuard como respaldo, con el DNS
  correcto al conmutar.
- Historial de auditoría persistente con filtros y búsqueda, incluidas las descargas de
  configuración.
- Control del servicio y registros desde la interfaz.
- Endpoint `/metrics` en formato Prometheus.
- Imagen Docker multi-stage sin root y `docker-compose.yml` endurecido; cabecera HSTS tras HTTPS.
- Manuales de uso e instalación, CI (ruff, pytest y pip-audit) y tests de la interfaz en
  navegador con Playwright.

### Seguridad
- Un código TOTP ya usado no se acepta otra vez.

[Sin publicar]: https://github.com/jl-segurayuste/vpn-manager/compare/v0.3.8...HEAD
[0.3.8]: https://github.com/jl-segurayuste/vpn-manager/releases/tag/v0.3.8
[0.3.7]: https://github.com/jl-segurayuste/vpn-manager/releases/tag/v0.3.7
[0.3.6]: https://github.com/jl-segurayuste/vpn-manager/releases/tag/v0.3.6
[0.3.5]: https://github.com/jl-segurayuste/vpn-manager/releases/tag/v0.3.5
