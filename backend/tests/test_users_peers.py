from __future__ import annotations

from conftest import ADMIN, login

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
ICO = b"\x00\x00\x01\x00" + b"\x00" * 32


def h(csrf):
    return {"x-csrf-token": csrf}


def test_users_and_roles(env):
    c = env["client"]
    csrf = login(c)
    assert c.get("/api/me").json()["role"] == "admin"
    r = c.post("/api/users", json={"email": "Ops@example.com", "role": "operator"}, headers=h(csrf))
    assert r.status_code == 200, r.text
    assert c.post("/api/users", json={"email": "ops@example.com", "role": "viewer"}, headers=h(csrf)).status_code == 409
    assert c.post("/api/users", json={"email": "x@other.com", "role": "viewer"}, headers=h(csrf)).status_code == 400
    assert c.post("/api/users", json={"email": "v@example.com", "role": "root"}, headers=h(csrf)).status_code == 400
    assert c.post("/api/users", json={"email": "v@example.com", "role": "viewer"}, headers=h(csrf)).status_code == 200
    assert c.put(f"/api/users/{ADMIN}", json={"role": "viewer"}, headers=h(csrf)).status_code == 400
    assert c.delete(f"/api/users/{ADMIN}", headers=h(csrf)).status_code == 400
    users = {u["email"]: u for u in c.get("/api/users").json()["users"]}
    assert users[ADMIN]["fixed"] and users["ops@example.com"]["role"] == "operator"

    v = env["client"].__class__(env["app"])
    vcsrf = login(v, "v@example.com")
    assert v.get("/api/me").json()["role"] == "viewer"
    assert v.get("/api/servers/main/peers").status_code == 200
    assert v.post("/api/servers/main/invites", json={"name": "A", "email": "a@example.com"}, headers=h(vcsrf)).status_code == 403
    assert v.post("/api/servers/main/apply", headers=h(vcsrf)).status_code == 403
    assert v.get("/api/users").status_code == 403

    o = env["client"].__class__(env["app"])
    ocsrf = login(o, "ops@example.com")
    assert o.post("/api/servers/main/invites", json={"name": "A", "email": "a@example.com"}, headers=h(ocsrf)).status_code == 200
    assert o.post("/api/servers/main/peers/existing/revoke", headers=h(ocsrf)).status_code == 403
    assert o.put("/api/settings/branding", data={"org_name": "x"}, headers=h(ocsrf)).status_code == 403

    assert c.put("/api/users/ops@example.com", json={"role": "viewer"}, headers=h(csrf)).status_code == 200
    assert o.post("/api/servers/main/check", headers=h(ocsrf)).status_code == 403
    assert c.delete("/api/users/ops@example.com", headers=h(csrf)).status_code == 200
    assert o.get("/api/servers/main/peers").status_code == 401
    assert o.post("/auth/dev", data={"email": "ops@example.com"}).status_code == 403
    actions = [a["action"] for a in c.get("/api/audit").json()]
    assert {"user.add", "user.role", "user.remove"} <= set(actions)


def test_owner_last_login(env):
    c, db = env["client"], env["svc"].db
    login(c)
    db.run("UPDATE audit SET at=1000 WHERE action='login'")
    db.audit("second@example.com", "-", "login", "10.0.0.1", "denied")

    def seen():
        return {u["email"]: u["last_login"] for u in c.get("/api/users").json()["users"]}

    assert seen() == {ADMIN: 1000, "second@example.com": None}
    login(c)
    assert seen()[ADMIN] > 1000


def test_disable_enable_edit_delete(env):
    c = env["client"]
    csrf = login(c)
    s = env["servers"]["main"]
    r = c.post("/api/servers/main/peers/existing/disable", headers=h(csrf))
    assert r.status_code == 200 and r.json()["apply"]["rc"] == 0, r.text
    p = c.get("/api/servers/main/peers").json()[0]
    assert p["state"] == "disabled" and "existing" in s.store.peers
    assert c.post("/api/servers/main/peers/existing/disable", headers=h(csrf)).status_code == 409
    assert c.get("/api/servers/main/ip-check", params={"ip": "10.8.0.2"}).json()["ok"] is False
    assert c.post("/api/servers/main/peers/existing/enable", headers=h(csrf)).status_code == 200
    assert c.get("/api/servers/main/peers").json()[0]["state"] == "active"

    r = c.put("/api/servers/main/peers/existing", json={"name": "Renamed Person", "email": "R@example.com"}, headers=h(csrf))
    assert r.status_code == 200, r.text
    p = c.get("/api/servers/main/peers").json()[0]
    assert p["name"] == "Renamed Person" and p["email"] == "r@example.com" and p["updated_by"] == ADMIN
    assert c.put("/api/servers/main/peers/existing", json={"name": "a\nb"}, headers=h(csrf)).status_code == 400
    assert c.put("/api/servers/main/peers/existing", json={"email": "nope"}, headers=h(csrf)).status_code == 400

    assert c.delete("/api/servers/main/peers/existing", headers=h(csrf)).status_code == 200
    assert not s.registry.entries and "existing" not in s.store.peers
    assert c.get("/api/servers/main/ip-check", params={"ip": "10.8.0.2"}).json()["ok"] is True
    assert c.delete("/api/servers/main/peers/existing", headers=h(csrf)).status_code == 404


def test_registry_text_enabled_roundtrip():
    from wgm.adapters.registry import entries_from_text, replace_in_text

    text = 'wg_peers:\n  - { id: "a", name: "A", allowed_ips: "10.8.0.2/32", keepalive: "30" }\n'
    new, changed = replace_in_text(text, "wg_peers", "a", {"enabled": False})
    assert changed and "enabled: false" in new
    assert entries_from_text(new, "wg_peers")[0]["enabled"] is False
    back, _ = replace_in_text(new, "wg_peers", "a", {"enabled": True})
    assert back == text
    assert replace_in_text(text, "wg_peers", "zz", {"enabled": False}) == (text, False)


def test_branding_fields_and_favicon(env, monkeypatch):
    c = env["client"]
    csrf = login(c)
    data = {"org_name": "Acme", "console_title": "Acme VPN Console", "product_name": "Acme VPN", "accent": "#123abc",
            "support_email": "Help@example.com", "sender_name": "Acme VPN", "sender_email": "vpn@example.com",
            "invite_note": "Call IT on 123"}
    r = c.put("/api/settings/branding", data=data, files={"logo": ("l.png", PNG, "image/png"),
                                                          "favicon": ("f.ico", ICO, "image/x-icon")}, headers=h(csrf))
    assert r.status_code == 200, r.text
    b = c.get("/api/me").json()["branding"]
    assert b["console_title"] == "Acme VPN Console" and b["support_email"] == "help@example.com" and b["accent"] == "#123abc"
    assert c.get(b["favicon"]).content == ICO
    anon = env["client"].__class__(env["app"])
    inv = anon.get("/api/invite/branding").json()
    assert inv["invite_note"] == "Call IT on 123" and "sender_email" not in inv
    assert anon.get(inv["favicon"]).content == ICO
    assert c.get("/api/settings/branding").json()["sender_email"] == "vpn@example.com"
    assert c.put("/api/settings/branding", data={"accent": "red"}, headers=h(csrf)).status_code == 400
    assert c.put("/api/settings/branding", data={"sender_email": "bad"}, headers=h(csrf)).status_code == 400
    assert c.put("/api/settings/branding", data={"sender_name": "a<b>"}, headers=h(csrf)).status_code == 400
    assert c.put("/api/settings/branding", files={"favicon": ("f.jpg", b"\xff\xd8\xff" + b"0" * 8, "image/jpeg")},
                 headers=h(csrf)).status_code == 400
    assert c.put("/api/settings/branding", data={"org_name": "Acme 2"}, headers=h(csrf)).status_code == 200
    b = c.get("/api/me").json()["branding"]
    assert b["org_name"] == "Acme 2" and b["console_title"] == "Acme VPN Console" and b["favicon"]
    assert c.put("/api/settings/branding", data={"remove_favicon": "true", "clear": "console_title"}, headers=h(csrf)).status_code == 200
    b = c.get("/api/me").json()["branding"]
    assert b["favicon"] is None and b["console_title"] is None and b["logo"]

    sent = []
    from wgm.adapters.mail import SmtpRouter
    monkeypatch.setattr(SmtpRouter, "_deliver", lambda self, r, msg, rcpts: sent.append(msg["From"]))
    r = c.put("/api/settings/mail", json={"admin_cc": [ADMIN], "routes": [{"domains": "*", "host": "smtp.example.com",
                                      "port": 587, "security": "starttls"}]}, headers=h(csrf))
    assert r.status_code == 200, r.text
    assert c.post("/api/settings/mail/test", json={"to": ADMIN}, headers=h(csrf)).status_code == 200
    assert sent and sent[-1] == "Acme VPN <vpn@example.com>"


def _redeem(env, csrf, name, email, key):
    from conftest import pub, token_from_mail
    c = env["client"]
    r = c.post("/api/servers/main/invites", json={"name": name, "email": email}, headers=h(csrf))
    assert r.status_code == 200, r.text
    token = token_from_mail(env["mailer"].outbox[-1])
    anon = c.__class__(env["app"])
    assert anon.post("/api/invite/redeem", json={"token": token, "public_key": pub(key)}).status_code == 200


def test_redeem_mails_admins_auto_apply_off(env):
    c = env["client"]
    csrf = login(c)
    env["svc"].spawn = lambda fn: fn()
    assert c.get("/api/servers").json()[0]["auto_apply"] is False
    _redeem(env, csrf, "Jane Doe", "jane@example.com", 21)
    m = env["mailer"].outbox[-1]
    assert ADMIN in m["to"] and "created their key" in m["subject"] and "waiting for apply" in m["text"]
    assert env["servers"]["main"].applier.calls == []


def test_auto_apply_on(env):
    c = env["client"]
    csrf = login(c)
    env["svc"].spawn = lambda fn: fn()
    v = c.__class__(env["app"])
    c.post("/api/users", json={"email": "op@example.com", "role": "operator"}, headers=h(csrf))
    vcsrf = login(v, "op@example.com")
    assert v.put("/api/servers/main/auto-apply", json={"enabled": True}, headers=h(vcsrf)).status_code == 403
    assert c.put("/api/servers/main/auto-apply", json={"enabled": "yes"}, headers=h(csrf)).status_code == 400
    assert c.put("/api/servers/main/auto-apply", json={"enabled": True}, headers=h(csrf)).status_code == 200
    assert {x["id"]: x["auto_apply"] for x in c.get("/api/servers").json()} == {"main": True, "lab": False}
    _redeem(env, csrf, "Jane Doe", "jane@example.com", 22)
    s = env["servers"]["main"]
    assert s.applier.calls == ["check", "apply"]
    subjects = [m["subject"] for m in env["mailer"].outbox]
    assert any("created their key" in x for x in subjects) and any("access is active" in x for x in subjects)
    peers = {p["id"]: p for p in c.get("/api/servers/main/peers").json()}
    assert peers["jane-doe"]["state"] == "active"
    assert any(a["actor"] == "auto-apply" for a in c.get("/api/audit").json())


def test_auto_apply_failure_alerts_admins(env):
    c = env["client"]
    csrf = login(c)
    env["svc"].spawn = lambda fn: fn()
    c.put("/api/servers/main/auto-apply", json={"enabled": True}, headers=h(csrf))
    s = env["servers"]["main"]
    s.applier.rc = 2
    _redeem(env, csrf, "Jane Doe", "jane@example.com", 23)
    assert s.applier.calls == ["check"]
    alert = env["mailer"].outbox[-1]
    assert "Auto-apply FAILED" in alert["subject"] and ADMIN in alert["to"] and "noop check" in alert["text"]
    peers = {p["id"]: p for p in c.get("/api/servers/main/peers").json()}
    assert peers["jane-doe"]["state"] == "waiting-for-apply"
