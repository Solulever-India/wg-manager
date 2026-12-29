from __future__ import annotations

import concurrent.futures

from conftest import ADMIN, login, pub, token_from_mail


def create(env, csrf, name="Jane Doe", email="jane@example.com", server="main", **kw):
    return env["client"].post(f"/api/servers/{server}/invites", json={"name": name, "email": email, **kw},
                              headers={"x-csrf-token": csrf})


def test_admin_routes_need_login(env):
    c = env["client"]
    assert c.get("/api/servers").status_code == 401
    assert c.post("/auth/dev", data={"email": "intruder@example.com"}).status_code == 403
    assert c.post("/auth/dev", data={"email": "admin@other.com"}).status_code == 403


def test_csrf_required(env):
    login(env["client"])
    r = env["client"].post("/api/servers/main/invites", json={"name": "A", "email": "a@example.com"})
    assert r.status_code == 400


def test_full_flow(env):
    c, mailer, svc = env["client"], env["mailer"], env["svc"]
    csrf = login(c)
    r = create(env, csrf)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["invite"]["ip"] == "10.8.0.3"
    assert body["invite"]["peer_id"] == "jane-doe"
    assert "token_sha256" not in body["invite"]
    assert len(mailer.outbox) == 1 and mailer.outbox[0]["to"] == ["jane@example.com"]
    token = token_from_mail(mailer.outbox[0])
    assert token not in str(env["app"].state.db.q("SELECT * FROM invites"))

    anon = env["client"].__class__(env["app"])
    info = anon.post("/api/invite/inspect", json={"token": token})
    assert info.status_code == 200 and info.json()["name"] == "Jane Doe"
    red = anon.post("/api/invite/redeem", json={"token": token, "public_key": pub(7)})
    assert red.status_code == 200, red.text
    cfg = red.json()
    assert cfg["address"] == "10.8.0.3/32" and cfg["endpoint"] == "vpn.example.com:51820"
    assert "private" not in str(cfg).lower()

    s = env["servers"]["main"]
    assert s.store.peers["jane-doe"] == pub(7)
    assert any(e["id"] == "jane-doe" for e in s.registry.entries)
    assert anon.post("/api/invite/redeem", json={"token": token, "public_key": pub(8)}).status_code == 404

    peers = {p["id"]: p for p in c.get("/api/servers/main/peers").json()}
    assert peers["jane-doe"]["state"] == "waiting-for-apply"
    assert s.applier.calls == []

    r = c.post("/api/servers/main/apply", headers={"x-csrf-token": csrf})
    assert r.json()["activated"] == ["jane-doe"]
    active = mailer.outbox[-1]
    assert active["to"] == ["jane@example.com"] and ADMIN in active["cc"]
    after = {p["id"]: p for p in c.get("/api/servers/main/peers").json()}["jane-doe"]
    assert after["state"] == "active" and after["email"] == "jane@example.com"


def test_revoke_peer_is_immediate(env):
    c = env["client"]
    csrf = login(c)
    r = c.post("/api/servers/main/peers/existing/revoke", headers={"x-csrf-token": csrf})
    assert r.status_code == 200, r.text
    s = env["servers"]["main"]
    assert "existing" not in s.store.peers and s.registry.entries[0]["enabled"] is False
    assert s.applier.calls == ["check", "apply"]
    peer = c.get("/api/servers/main/peers").json()[0]
    assert peer["state"] == "revoked" and peer["updated_at"]
    assert c.post("/api/servers/main/peers/existing/enable", headers={"x-csrf-token": csrf}).status_code == 409
    assert env["servers"]["lab"].store.peers.get("existing")


def test_revoke_pending_invite(env):
    c = env["client"]
    csrf = login(c)
    iid = create(env, csrf).json()["invite"]["id"]
    token = token_from_mail(env["mailer"].outbox[0])
    assert c.post(f"/api/servers/main/invites/{iid}/revoke", headers={"x-csrf-token": csrf}).status_code == 200
    assert c.post("/api/invite/inspect", json={"token": token}).status_code == 404


def test_expiry_and_resend(env):
    c = env["client"]
    csrf = login(c)
    iid = create(env, csrf).json()["invite"]["id"]
    old = token_from_mail(env["mailer"].outbox[0])
    env["clock"].t += 24 * 3600 + 1
    assert c.post("/api/invite/inspect", json={"token": old}).status_code == 404
    assert c.post(f"/api/servers/main/invites/{iid}/resend", headers={"x-csrf-token": csrf}).status_code == 200
    new = token_from_mail(env["mailer"].outbox[-1])
    assert new != old
    assert c.post("/api/invite/inspect", json={"token": old}).status_code == 404
    assert c.post("/api/invite/inspect", json={"token": new}).status_code == 200


def test_duplicate_ids_ips_and_keys(env):
    c = env["client"]
    csrf = login(c)
    assert create(env, csrf, name="Existing").status_code == 409
    assert create(env, csrf, name="Other", ip="10.8.0.2").status_code == 409
    assert create(env, csrf, name="Out", ip="10.9.0.9").status_code == 400
    create(env, csrf, name="Dup Key")
    token = token_from_mail(env["mailer"].outbox[-1])
    r = c.post("/api/invite/redeem", json={"token": token, "public_key": pub(1)})
    assert r.status_code == 409
    assert c.post("/api/invite/redeem", json={"token": token, "public_key": pub(9)}).status_code == 200


def test_bad_public_keys(env):
    c = env["client"]
    csrf = login(c)
    create(env, csrf)
    token = token_from_mail(env["mailer"].outbox[-1])
    for bad in ["", "abc", "A" * 44, base64_zero(), "!" * 43 + "="]:
        assert c.post("/api/invite/redeem", json={"token": token, "public_key": bad}).status_code == 400
    assert c.post("/api/invite/inspect", json={"token": token}).status_code == 200


def base64_zero():
    import base64
    return base64.b64encode(bytes(32)).decode()


def test_pool_exhaustion(env):
    c = env["client"]
    csrf = login(c)
    for i in range(4):
        assert create(env, csrf, name=f"user {i}").status_code == 200
    assert create(env, csrf, name="one too many").status_code == 409


def test_registry_failure_rolls_back(env):
    c = env["client"]
    csrf = login(c)
    create(env, csrf)
    token = token_from_mail(env["mailer"].outbox[-1])
    s = env["servers"]["main"]
    s.registry.fail_next = True
    r = c.post("/api/invite/redeem", json={"token": token, "public_key": pub(5)})
    assert r.status_code == 503
    assert "jane-doe" not in s.store.peers
    assert c.post("/api/invite/redeem", json={"token": token, "public_key": pub(5)}).status_code == 200


def test_double_redeem_race(env):
    c = env["client"]
    csrf = login(c)
    create(env, csrf)
    token = token_from_mail(env["mailer"].outbox[-1])
    app = env["app"]

    def go(n):
        cl = c.__class__(app)
        return cl.post("/api/invite/redeem", json={"token": token, "public_key": pub(50 + n)}).status_code

    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        codes = list(ex.map(go, range(8)))
    assert codes.count(200) == 1
    assert len(env["servers"]["main"].store.peers) == 2


def test_mail_failure_keeps_invite_and_returns_link(env):
    c = env["client"]
    csrf = login(c)
    env["mailer"].fail_next = True
    r = create(env, csrf).json()
    assert r["mail_error"] and r["link"].startswith("https://vpn.example.com/invite/#")


def test_public_listener_only_invite_api(env):
    c = env["client"]
    login(c)
    h = {"x-wgm-public": "1"}
    assert c.get("/api/servers", headers=h).status_code == 404
    assert c.get("/auth/login", headers=h).status_code == 404
    assert c.get("/api/invite/branding", headers=h).status_code == 200


def test_rate_limit(env):
    c = env["client"]
    codes = [c.post("/api/invite/inspect", json={"token": "x" * 43}).status_code for _ in range(25)]
    assert 429 in codes


def test_servers_are_separate(env):
    c = env["client"]
    csrf = login(c)
    assert create(env, csrf, server="lab").status_code == 200
    assert not any(e["id"] == "jane-doe" for e in env["servers"]["main"].registry.entries)
    assert len(c.get("/api/servers").json()) == 2
    assert c.get("/api/servers/nope/peers").status_code == 404


def test_branding(env):
    c = env["client"]
    csrf = login(c)
    png = b"\x89PNG\r\n\x1a\n" + b"0" * 100
    r = c.put("/api/settings/branding", data={"org_name": "Acme"}, files={"logo": ("l.png", png, "image/png")},
              headers={"x-csrf-token": csrf})
    assert r.status_code == 200 and r.json()["logo"]
    assert c.get("/api/branding/logo").content == png
    assert c.get("/api/invite/logo").content == png
    bad = c.put("/api/settings/branding", data={"org_name": "Acme"},
                files={"logo": ("x.svg", b"<svg/>", "image/svg+xml")}, headers={"x-csrf-token": csrf})
    assert bad.status_code == 400


def test_audit_has_no_tokens(env):
    c = env["client"]
    csrf = login(c)
    create(env, csrf)
    token = token_from_mail(env["mailer"].outbox[-1])
    c.post("/api/invite/redeem", json={"token": token, "public_key": pub(3)})
    rows = c.get("/api/audit").json()
    assert rows and token not in str(rows) and pub(3) not in str(rows)


def test_ip_check_and_subnet_owner(env):
    c = env["client"]
    csrf = login(c)
    s = env["servers"]["main"]
    s.registry.entries.append({"id": "router", "name": "Router", "allowed_ips": "10.8.0.6/32,10.8.0.4/31", "keepalive": "30"})
    s.store.peers["router"] = pub(60)
    r = c.get("/api/servers/main/ip-check", params={"ip": "10.8.0.5"}).json()
    assert not r["ok"] and "router" in r["reason"]
    assert c.get("/api/servers/main/ip-check", params={"ip": "10.8.0.2"}).json()["reason"].startswith("already used by peer existing")
    assert c.get("/api/servers/main/ip-check", params={"ip": "10.9.9.9"}).json()["reason"] == "not in this server's pool"
    assert c.get("/api/servers/main/ip-check", params={"ip": "nope"}).json()["ok"] is False
    assert c.get("/api/servers/main/ip-check").json()["next_free"] == "10.8.0.3"
    r = create(env, csrf, name="Clash", ip="10.8.0.5")
    assert r.status_code == 409 and "router" in r.json()["detail"]
    assert create(env, csrf, name="Auto").json()["invite"]["ip"] == "10.8.0.3"
    assert create(env, csrf, name="Auto two").status_code == 409


def test_apply_refuses_inconsistent_state(env):
    c = env["client"]
    csrf = login(c)
    s = env["servers"]["main"]
    s.registry.entries.append({"id": "dup", "name": "Dup", "allowed_ips": "10.8.0.2/32", "keepalive": "30"})
    s.store.peers["dup"] = pub(1)
    r = c.post("/api/servers/main/apply", headers={"x-csrf-token": csrf}).json()
    assert r["rc"] != 0 and "overlap" in r["output"] and "same public key" in r["output"]
    assert s.applier.calls == []


def test_apply_stops_when_check_fails(env):
    c = env["client"]
    csrf = login(c)
    s = env["servers"]["main"]
    s.applier.rc = 2
    r = c.post("/api/servers/main/apply", headers={"x-csrf-token": csrf}).json()
    assert r["rc"] == 2 and r["output"].startswith("Check failed")
    assert s.applier.calls == ["check"]


def test_mail_settings_ui(env, monkeypatch):
    from wgm.adapters import mail as mail_mod
    sent = []
    monkeypatch.setattr(mail_mod.SmtpRouter, "_deliver", lambda self, r, msg, rcpts: sent.append((r, msg, rcpts)))
    c = env["client"]
    csrf = login(c)
    h = {"x-csrf-token": csrf}
    assert c.get("/api/settings/mail").json()["source"] == "config"
    body = {"from": "VPN <vpn@example.com>", "product_name": "Acme VPN", "admin_cc": ["admin@example.com"],
            "routes": [{"domains": "example.com", "host": "relay.example.com", "port": 25, "security": "starttls"},
                       {"domains": ["*"], "host": "smtp.mailer.test", "port": 587, "security": "starttls",
                        "username": "AKIAEXAMPLE", "password": "p@ss-word"}]}
    r = c.put("/api/settings/mail", json=body, headers=h)
    assert r.status_code == 200, r.text
    pub_view = r.json()
    assert pub_view["source"] == "ui" and pub_view["routes"][1]["password_set"] is True
    assert "p@ss-word" not in r.text and "p@ss-word" not in str(env["app"].state.db.q("SELECT * FROM settings"))
    body["routes"][1].pop("password")
    assert c.put("/api/settings/mail", json=body, headers=h).json()["routes"][1]["password_set"] is True
    body["routes"][1]["username"] = "OTHERUSER"
    assert c.put("/api/settings/mail", json=body, headers=h).status_code == 400
    body["routes"][1]["username"] = "AKIAEXAMPLE"
    for bad in [{"from": "nope"}, {"routes": []}, {"routes": [{"domains": "bad domain!", "host": "h", "port": 25, "security": "starttls"}]},
                {"routes": [{"domains": "*", "host": "h\nx", "port": 25, "security": "starttls"}]},
                {"routes": [{"domains": "*", "host": "h", "port": 70000, "security": "starttls"}]},
                {"routes": [{"domains": "*", "host": "h", "port": 25, "security": "plain"}]}]:
        assert c.put("/api/settings/mail", json={**body, **bad}, headers=h).status_code == 400
    assert c.post("/api/settings/mail/test", json={"to": "someone@gmail.com"}, headers=h).status_code == 200
    route, msg, rcpts = sent[-1]
    assert route["host"] == "smtp.mailer.test" and route["password"] == "p@ss-word" and rcpts == ["someone@gmail.com"]
    assert msg["From"] == "VPN <vpn@example.com>"
    create(env, csrf, name="Mail Via Ui", email="m@example.com")
    assert sent[-1][0]["host"] == "relay.example.com" and "Acme VPN" in sent[-1][1]["Subject"]
    assert c.post("/api/settings/mail/reset", headers=h).json()["source"] == "config"
    assert "p@ss-word" not in str(c.get("/api/audit").json())
