"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  const state = { csrf: "", server: "", servers: [], peers: [], tab: "peers" };

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k !== null && k !== undefined) n.append(k instanceof Node ? k : String(k));
    return n;
  }

  function fmt(t) {
    if (!t) return "";
    const d = new Date(Number(t) * 1000);
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function toast(text, kind = "ok") {
    const m = el("div", { class: `msg ${kind}` }, text);
    $("#toast").append(m);
    setTimeout(() => m.remove(), kind === "err" ? 8000 : 4000);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (opts.method && opts.method !== "GET") headers["x-csrf-token"] = state.csrf;
    if (opts.json !== undefined) {
      headers["content-type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
    }
    const r = await fetch(path, { credentials: "same-origin", ...opts, headers });
    if (r.status === 401) { showLogin(); throw new Error("not signed in"); }
    const body = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
    if (!r.ok) throw new Error((body && body.detail) || `HTTP ${r.status}`);
    return body;
  }

  const guard = (fn) => async (...a) => {
    try { await fn(...a); } catch (e) { toast(e.message, "err"); }
  };

  function badge(stateName) {
    const map = {
      active: "ok", applied: "ok", redeemed: "warn", "waiting-for-apply": "warn", pending: "warn",
      "missing-key": "bad", "missing-in-registry": "bad", expired: "dim", revoked: "dim", redeeming: "warn",
    };
    return el("span", { class: `badge ${map[stateName] || "dim"}` }, stateName);
  }

  function setBranding(b) {
    const logo = $("#brand-logo");
    logo.replaceChildren(b.logo ? el("img", { src: b.logo, alt: "" }) : el("span", { class: "mark" }, "WG"));
    $("#brand-name").textContent = b.org_name || "";
    document.title = (b.org_name ? b.org_name + " - " : "") + "WireGuard Manager";
  }

  function showLogin(me) {
    $("#app").classList.add("hidden");
    $("#login").classList.remove("hidden");
    if (!me) return;
    if (me.branding.logo) {
      $("#login-logo").replaceChildren(el("img", { src: me.branding.logo, alt: "" }));
      $("#login-mark").classList.add("hidden");
    }
    if (me.branding.org_name) $("#login-title").textContent = `${me.branding.org_name} WireGuard Manager`;
    $("#google-login").classList.toggle("hidden", me.dev_login);
    $("#dev-login").classList.toggle("hidden", !me.dev_login);
    const err = new URLSearchParams(location.hash.split("?")[1] || "").get("e");
    if (err) {
      $("#login-error").textContent = err === "denied" ? "This account has no access." : "Sign-in failed. Try again.";
      $("#login-error").classList.remove("hidden");
    }
  }

  async function boot() {
    const me = await (await fetch("/api/me", { credentials: "same-origin" })).json();
    $("#version").textContent = me.version;
    if (!me.user) return showLogin(me);
    state.csrf = me.csrf;
    $("#user").textContent = me.user;
    setBranding(me.branding);
    state.servers = await api("/api/servers");
    const sel = $("#server");
    sel.replaceChildren(...state.servers.map((s) => el("option", { value: s.id }, s.label)));
    const saved = localStorage.getItem("wgm.server");
    state.server = state.servers.some((s) => s.id === saved) ? saved : (state.servers[0] || {}).id;
    sel.value = state.server;
    sel.classList.toggle("hidden", state.servers.length < 2);
    $("#login").classList.add("hidden");
    $("#app").classList.remove("hidden");
    if (location.hash) history.replaceState(null, "", location.pathname);
    await show(state.tab);
  }

  const loaders = {
    peers: loadPeers, invites: loadInvites, apply: async () => {}, audit: loadAudit, settings: loadSettings,
  };

  async function show(tab) {
    state.tab = tab;
    for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === tab);
    for (const s of document.querySelectorAll("main > section")) s.classList.toggle("hidden", s.id !== `tab-${tab}`);
    const s = state.servers.find((x) => x.id === state.server);
    $("#server-info").textContent = s ? `${s.endpoint} - pool ${s.pool}` : "";
    await loaders[tab]();
  }

  const sid = () => encodeURIComponent(state.server);

  async function loadPeers() {
    state.peers = await api(`/api/servers/${sid()}/peers`);
    renderPeers();
  }

  function renderPeers() {
    const q = $("#peer-filter").value.trim().toLowerCase();
    const rows = state.peers.filter((p) =>
      !q || [p.id, p.name, p.allowed_ips, p.email].some((v) => (v || "").toLowerCase().includes(q)));
    $("#peers").replaceChildren(...rows.map((p) => el("tr", {},
      el("td", { class: "mono" }, p.id),
      el("td", {}, p.name),
      el("td", { class: "mono" }, p.allowed_ips),
      el("td", {}, badge(p.state)),
      el("td", {}, p.email || ""),
      el("td", { class: "actions" }, el("button", { class: "danger sm", onclick: guard(() => revokePeer(p)) }, "Revoke")),
    )));
    if (!rows.length) $("#peers").append(el("tr", {}, el("td", { colspan: 6, class: "muted" }, "No peers.")));
  }

  async function revokePeer(p) {
    const typed = prompt(`Revoke ${p.id} (${p.name}) on ${state.server}?\nThis removes the peer and applies to the server now.\n\nType the peer ID to confirm:`);
    if (typed === null) return;
    if (typed.trim() !== p.id) return toast("Peer ID did not match - nothing changed.", "warn");
    const r = await api(`/api/servers/${sid()}/peers/${encodeURIComponent(p.id)}/revoke`, { method: "POST" });
    if (r.apply && r.apply.rc !== 0) toast(`Removed from registry, but apply failed (rc ${r.apply.rc}). Run Apply.`, "err");
    else toast(`${p.id} revoked.`);
    await loadPeers();
  }

  async function loadInvites() {
    const rows = await api(`/api/servers/${sid()}/invites`);
    $("#invites").replaceChildren(...rows.map((i) => {
      const open = i.status === "pending" || i.status === "expired";
      return el("tr", {},
        el("td", {}, el("div", { class: "mono" }, i.peer_id), el("div", { class: "muted small" }, i.name)),
        el("td", {}, i.email),
        el("td", { class: "mono" }, i.ip),
        el("td", {}, badge(i.status)),
        el("td", { class: "small" }, fmt(i.created_at), el("div", { class: "muted" }, i.created_by)),
        el("td", { class: "small" }, i.status === "pending" ? fmt(i.expires_at) : ""),
        el("td", { class: "actions" },
          open ? el("button", { class: "ghost sm", onclick: guard(() => resend(i)) }, "Resend") : null, " ",
          open ? el("button", { class: "danger sm", onclick: guard(() => revokeInvite(i)) }, "Revoke") : null),
      );
    }));
    if (!rows.length) $("#invites").append(el("tr", {}, el("td", { colspan: 7, class: "muted" }, "No invites yet.")));
  }

  function inviteResult(r, verb) {
    const box = $("#invite-result");
    const copy = el("button", { class: "ghost sm", onclick: guard(async () => {
      await navigator.clipboard.writeText(r.link); toast("Link copied.");
    }) }, "Copy link");
    box.replaceChildren(
      r.mail_error
        ? el("div", { class: "msg warn" }, `Invite ${verb}, but the email failed: ${r.mail_error}. Send the link yourself over a trusted channel. `, copy)
        : el("div", { class: "msg ok" }, `Invite ${verb} and emailed to ${r.invite.email} (IP ${r.invite.ip}). `, copy),
    );
  }

  async function resend(i) {
    if (!confirm(`Send a new link to ${i.email}? The old link stops working.`)) return;
    inviteResult(await api(`/api/servers/${sid()}/invites/${i.id}/resend`, { method: "POST" }), "renewed");
    await loadInvites();
  }

  async function revokeInvite(i) {
    if (!confirm(`Revoke the invite for ${i.peer_id}?`)) return;
    await api(`/api/servers/${sid()}/invites/${i.id}/revoke`, { method: "POST" });
    toast("Invite revoked.");
    await loadInvites();
  }

  async function runApply(kind) {
    if (kind === "apply" && !confirm(`Apply peers to ${state.server} now?`)) return;
    const btns = [$("#check"), $("#apply")];
    btns.forEach((b) => (b.disabled = true));
    $("#apply-result").replaceChildren(el("p", { class: "muted" }, "Running..."));
    try {
      const r = await api(`/api/servers/${sid()}/${kind}`, { method: "POST" });
      const parts = [el("div", { class: `msg ${r.rc === 0 ? "ok" : "err"}` },
        `${kind === "check" ? "Check" : "Apply"} finished with rc ${r.rc}.`,
        r.activated && r.activated.length ? ` Activated: ${r.activated.join(", ")}.` : "")];
      parts.push(el("pre", {}, r.output || "(no output)"));
      $("#apply-result").replaceChildren(...parts);
    } catch (e) {
      $("#apply-result").replaceChildren(el("div", { class: "msg err" }, e.message));
    } finally {
      btns.forEach((b) => (b.disabled = false));
    }
  }

  async function loadAudit() {
    const rows = await api(`/api/audit?server=${sid()}&limit=300`);
    $("#audit").replaceChildren(...rows.map((a) => el("tr", {},
      el("td", { class: "small" }, fmt(a.at)), el("td", {}, a.actor), el("td", {}, a.server_id),
      el("td", { class: "mono" }, a.action), el("td", { class: "mono" }, a.target), el("td", { class: "small" }, a.result))));
  }

  async function loadSettings() {
    const b = await api("/api/settings/branding");
    const f = $("#branding-form");
    f.org_name.value = b.org_name || "";
    f.logo.value = "";
    f.remove_logo.checked = false;
    $("#branding-preview").replaceChildren(b.logo ? el("img", { src: b.logo, alt: "logo", class: "preview" }) : el("span", { class: "muted" }, "No logo"));
    $("#branding-meta").textContent = b.updated_at ? `Last changed ${fmt(b.updated_at)} by ${b.updated_by}` : "";
  }

  $("#branding-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    if (!ev.target.logo.files.length) fd.delete("logo");
    if (!ev.target.remove_logo.checked) fd.delete("remove_logo");
    const b = await api("/api/settings/branding", { method: "PUT", body: fd });
    setBranding(b);
    toast("Branding saved.");
    await loadSettings();
  }));

  $("#invite-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const btn = f.querySelector("button");
    btn.disabled = true;
    try {
      const r = await api(`/api/servers/${sid()}/invites`, { method: "POST", json: {
        name: f.name.value.trim(), email: f.email.value.trim(),
        peer_id: f.peer_id.value.trim() || null, ip: f.ip.value.trim() || null,
      } });
      inviteResult(r, "created");
      f.reset();
      await loadInvites();
    } finally {
      btn.disabled = false;
    }
  }));

  $("#dev-login").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const r = await fetch("/auth/dev", { method: "POST", body: new FormData(ev.target), credentials: "same-origin" });
    if (!r.ok) throw new Error("Sign-in refused.");
    await boot();
  }));

  $("#logout").addEventListener("click", guard(async () => {
    await api("/auth/logout", { method: "POST" });
    location.reload();
  }));

  $("#tabs").addEventListener("click", guard(async (ev) => {
    if (ev.target.dataset.tab) await show(ev.target.dataset.tab);
  }));
  $("#server").addEventListener("change", guard(async (ev) => {
    state.server = ev.target.value;
    localStorage.setItem("wgm.server", state.server);
    $("#invite-result").replaceChildren();
    $("#apply-result").replaceChildren();
    await show(state.tab);
  }));
  $("#peer-filter").addEventListener("input", renderPeers);
  $("#check").addEventListener("click", () => runApply("check"));
  $("#apply").addEventListener("click", () => runApply("apply"));

  boot().catch((e) => toast(e.message, "err"));
})();
