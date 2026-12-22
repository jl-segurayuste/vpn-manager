"""Regresiones de la revisión de seguridad de diciembre de 2026."""
import re
import threading

import pytest
from fastapi.testclient import TestClient

from vpn_manager import auth, ha_bundle, totp
from vpn_manager.api import app as api
from vpn_manager.backends.base import OPENVPN_COMMAND_DIRECTIVES, check_command_directives
from vpn_manager.backends.openvpn import OpenVpnBackend
from vpn_manager.backends.wireguard import WireGuardBackend
from vpn_manager.users import UserStore

PW = "clave-larga-1"


@pytest.fixture
def panel(tmp_path, monkeypatch):
    """Panel con sus propios usuarios, límites y sesiones cerradas."""
    store = UserStore(tmp_path / "users.json", "admin", auth.hash_password(PW, 1000))
    monkeypatch.setattr(api, "_users", store)
    monkeypatch.setattr(api, "_throttle", auth.LoginThrottle())
    monkeypatch.setattr(api, "_revoked", auth.RevokedSessions(tmp_path / "revoked.json", 3600))
    return store


def _client(user="admin", password=PW):
    c = TestClient(api.app, raise_server_exceptions=False, follow_redirects=False)
    c.post("/login", data={"username": user, "password": password})
    return c


@pytest.mark.parametrize("server", ["fe80::1%x; touch /tmp/x #", "fe80::1%$(id)", "fe80::1%x\nPostUp = id", "fe80::1%eth0"])
def test_dns_con_zona_ipv6_no_llega_al_postup(server):
    cfg = ha_bundle.FailoverConfig(name="a", health_check_hosts=["10.0.0.1"], split_dns_domain="~x.local", dns_servers=[server])
    with pytest.raises(ha_bundle.BundleError):
        ha_bundle.validate(cfg)


@pytest.mark.parametrize("field,value", [("health_check_hosts", ["a\n"]), ("split_dns_domain", "x.local\n"), ("notify_webhook", "https://a/\n")])
def test_paquete_ha_rechaza_saltos_de_linea_finales(field, value):
    cfg = ha_bundle.FailoverConfig(**{"name": "a", "health_check_hosts": ["10.0.0.1"], field: value})
    with pytest.raises(ha_bundle.BundleError):
        ha_bundle.validate(cfg)


@pytest.mark.parametrize("key", ["tls-crypt-v2-verify", "client-crresponse", "dns-updown", "iproute", "engine", "providers", "setenv", "log", "status", "writepid", "management", "cd"])
def test_directivas_peligrosas_no_se_anaden_pero_se_conservan(key):
    assert check_command_directives([(key, "/x")], set(), OPENVPN_COMMAND_DIRECTIVES, False)
    assert check_command_directives([(key, "/x")], {(key, "/x")}, OPENVPN_COMMAND_DIRECTIVES, False) is None


def _run_all(fn, n=20):
    errors = []

    def one(i):
        try:
            fn(i)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_altas_simultaneas_openvpn(tmp_path):
    index = tmp_path / "pki" / "index.txt"
    # Un backend por petición, como hace la API
    _run_all(lambda i: OpenVpnBackend(index, tmp_path / "st", "s", sandbox=True).create_client(f"c{i}"))
    clients = OpenVpnBackend(index, tmp_path / "st", "s", sandbox=True).clients()
    assert len(clients) == 20 and len({c.serial for c in clients}) == 20


def test_altas_simultaneas_wireguard_sin_ip_repetidas(tmp_path):
    conf = tmp_path / "wg0.conf"
    conf.write_text("[Interface]\nPrivateKey = x\n")
    _run_all(lambda i: WireGuardBackend(conf, tmp_path / "s", "s", sandbox=True).create_client(f"c{i}"))
    ips = re.findall(r"AllowedIPs = (\S+)", conf.read_text())
    assert len(ips) == len(set(ips)) == 20
    assert "10.9.0.1/32" not in ips   # la del servidor, aunque falte Address


def test_salir_invalida_la_cookie_en_el_servidor(panel, tmp_path):
    c = _client()
    stolen = dict(c.cookies)
    assert c.get("/api/me").status_code == 200
    c.post("/logout")
    thief = TestClient(api.app)
    thief.cookies.update(stolen)
    assert thief.get("/api/me").status_code == 401
    # y sigue cerrada tras reiniciar el panel
    sid = next(iter(api._revoked._until))
    assert sid in auth.RevokedSessions(tmp_path / "revoked.json", 3600)


def test_quitar_2fa_tiene_limite_de_intentos(panel):
    c = _client()
    secret = c.post("/api/me/2fa/setup").json()["secret"]
    assert c.post("/api/me/2fa/enable", json={"code": totp.now_code(secret)}).status_code == 200
    codes = [c.post("/api/me/2fa/disable", json={"code": f"{i:06d}"}).status_code for i in range(8)]
    assert codes[:5] == [422] * 5 and codes[-1] == 429
    assert panel.totp_enabled("admin")


def test_codigo_2fa_no_ascii_no_da_error_500(panel):
    c = _client()
    c.post("/api/me/2fa/setup")
    assert c.post("/api/me/2fa/enable", json={"code": "１２３４５６"}).status_code == 422
    assert totp.find_matching_step(totp.generate_secret(), "ñandu1") is None


def test_un_codigo_2fa_solo_vale_una_vez_aunque_llegue_a_la_vez(panel):
    secret = totp.generate_secret()
    panel.set_totp_secret("admin", secret)
    code, results = totp.now_code(secret), []
    _run_all(lambda i: results.append(panel.verify_totp("admin", code)))
    assert results.count(True) == 1


def test_el_paso_del_codigo_caduca(panel, monkeypatch):
    panel.set_totp_secret("admin", totp.generate_secret())
    panel.enable_totp("admin")
    c = _client()
    assert 'name="code"' in c.get("/login").text
    monkeypatch.setattr(api, "_PENDING_2FA_SECONDS", -1)
    assert 'name="code"' not in c.get("/login").text


def test_contrasena_con_caracteres_no_validos(panel):
    r = _client().post("/api/users", content='{"username":"zz","password":"\\ud800aaaaaaaaa","role":"viewer"}',
                       headers={"content-type": "application/json"})
    assert r.status_code < 500


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_la_documentacion_de_la_api_no_es_publica(path):
    assert TestClient(api.app).get(path).status_code == 404


def test_cada_usuario_cambia_su_contrasena(panel):
    panel.add("vis", PW, "viewer")
    c, other = _client("vis"), _client("vis")
    assert c.post("/api/me/password", json={"current": "mala", "new": "otra-clave-2"}).status_code == 422
    assert c.post("/api/me/password", json={"current": PW, "new": "corta"}).status_code == 422
    assert c.post("/api/me/password", json={"current": PW, "new": "otra-clave-2"}).status_code == 200
    assert c.get("/api/me").status_code == 200          # esta sesión sigue
    assert other.get("/api/me").status_code == 401      # las demás se cierran
    assert _client("vis", "otra-clave-2").get("/api/me").status_code == 200


def test_usuario_con_salto_de_linea_rechazado(panel):
    assert _client().post("/api/users", json={"username": "abc\n", "password": PW, "role": "viewer"}).status_code == 422
