# Contribuir

Gracias por el interés. Las incidencias y propuestas se abren como issue; los fallos de
seguridad, **nunca** como issue público: ver [SECURITY.md](SECURITY.md).

## Entorno de desarrollo

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m vpn_manager           # http://127.0.0.1:8200 (sandbox: admin / admin)
```

El modo sandbox trabaja con datos de `sandbox/` y no toca ningún servidor VPN real. Para probar el
modo real, usa una máquina virtual desechable: el panel ejecuta `easy-rsa`, `wg` y `systemctl`
como root.

## Antes de mandar un PR

```bash
ruff check .
pytest -q
pip install -e ".[e2e]" && python -m playwright install chromium   # si tocas la interfaz
pytest e2e/ -q
```

Es lo mismo que ejecuta el CI, junto con `pip-audit` sobre las dependencias.

- Todo cambio de comportamiento lleva su test. Si corriges un fallo, añade primero un test que
  falle con el código anterior.
- Las órdenes externas se lanzan con `subprocess` **sin shell** y con los argumentos validados.
- Los ficheros con claves privadas o usuarios se escriben con `fsutil.write_private` (0600 y
  escritura atómica).
- Una acción nueva de la API necesita su permiso en el modelo de roles y su prueba de que un rol
  sin ese permiso recibe 403.
- Nada de datos reales en tests, ejemplos ni capturas: ni IPs, ni nombres, ni dominios.
- Añade el cambio a la sección «Sin publicar» de [CHANGELOG.md](CHANGELOG.md).

## Estilo

`ruff check .` sin avisos. Comentarios y documentación en español; los comentarios explican el
porqué, no el qué.
