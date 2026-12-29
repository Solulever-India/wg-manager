"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];
  const RANK = { viewer: 1, operator: 2, admin: 3 };
  const state = {
    csrf: "", role: "viewer", user: "", server: "", servers: [], peers: [], invites: [], audit: [], page: "overview",
    peerSort: { key: "name", dir: 1 }, peerChip: "all", invSort: { key: "created_at", dir: -1 }, invChip: "open",
  };
  const can = (r) => RANK[state.role] >= RANK[r];

  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") n.className = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v === true ? "" : v);
    }
    for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k instanceof Node ? k : String(k));
    return n;
  }

  function fmt(t) {
    if (!t) return "";
    return new Date(Number(t) * 1000).toISOString().replace("T", " ").slice(0, 16);
  }

  function ago(t) {
    if (!t) return "";
    const s = Math.max(0, Date.now() / 1000 - Number(t));
    if (s < 90) return "just now";
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 129600) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  }

  function toast(text, kind = "ok") {
    const m = el("div", { class: `msg ${kind}` }, text);
    $("#toast").append(m);
    setTimeout(() => m.remove(), kind === "err" ? 9000 : 4000);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (opts.method && opts.method !== "GET") headers["x-csrf-token"] = state.csrf;
    if (opts.json !== undefined) {
      headers["content-type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
    }
    const r = await fetch(path, { credentials: "same-origin", ...opts, headers });
    if (r.status === 401) { showLogin(); throw new Error("Your session ended - sign in again."); }
    const body = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
    if (!r.ok) throw new Error((body && body.detail && (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail))) || `HTTP ${r.status}`);
    return body;
  }

  const guard = (fn) => async (...a) => {
    try { await fn(...a); } catch (e) { toast(e.message, "err"); }
  };

  function dialog({ title, body, ok = "OK", danger = false, confirmText = null }) {
    const d = $("#dlg");
    $("#dlg-title").textContent = title;
    const content = Array.isArray(body) ? body : [body];
    let typed = null;
    if (confirmText) {
      typed = el("input", { autocomplete: "off", placeholder: confirmText, spellcheck: "false" });
      content.push(el("label", { class: "mt" }, `Type ${confirmText} to confirm`, typed));
    }
    $("#dlg-body").replaceChildren(...content.map((c) => (typeof c === "string" ? el("p", {}, c) : c)));
    const okBtn = $("#dlg-ok");
    okBtn.textContent = ok;
    okBtn.className = danger ? "danger-solid" : "";
    okBtn.disabled = Boolean(confirmText);
    if (typed) typed.addEventListener("input", () => { okBtn.disabled = typed.value.trim() !== confirmText; });
    return new Promise((resolve) => {
      d.addEventListener("close", () => resolve(d.returnValue === "ok"), { once: true });
      d.returnValue = "";
      d.showModal();
      (typed || d.querySelector("input,select,textarea") || okBtn).focus();
    });
  }

  const STATE_CLASS = {
    active: "ok", applied: "ok", redeemed: "warn", "waiting-for-apply": "warn", pending: "warn", redeeming: "warn",
    disabled: "dim", revoked: "bad", "missing-key": "bad", "missing-in-registry": "bad", expired: "dim",
  };
  const STATE_LABEL = { "waiting-for-apply": "waiting for apply", "missing-key": "no key", "missing-in-registry": "not in registry" };
  const badge = (s) => el("span", { class: `badge ${STATE_CLASS[s] || "dim"}` }, STATE_LABEL[s] || s);

  function hexOk(v) { return /^#[0-9a-fA-F]{6}$/.test(v || ""); }

  function setBranding(b) {
    b = b || {};
    $("#brand-logo").replaceChildren(b.logo ? el("img", { src: b.logo, alt: "" }) : el("span", { class: "mark" }, "WG"));
    $("#brand-name").textContent = b.org_name || "";
    $("#brand-name").classList.toggle("hidden", !b.org_name);
    const title = b.console_title || "WireGuard Manager";
    $("#brand-sub").textContent = title;
    document.title = (b.org_name ? b.org_name + " - " : "") + title;
    const root = document.documentElement.style;
    if (hexOk(b.accent)) root.setProperty("--accent", b.accent); else root.removeProperty("--accent");
    const fav = $("#favicon");
    if (b.favicon) { fav.href = b.favicon; fav.removeAttribute("type"); }
    else { fav.href = "/static/favicon.svg"; fav.type = "image/svg+xml"; }
  }

  function showLogin(me) {
    $("#app").classList.add("hidden");
    $("#login").classList.remove("hidden");
    if (!me) return;
    setBranding(me.branding);
    if (me.branding.logo) {
      $("#login-logo").replaceChildren(el("img", { src: me.branding.logo, alt: "" }));
      $("#login-mark").classList.add("hidden");
    }
    const title = me.branding.console_title || "WireGuard Manager";
    $("#login-title").textContent = me.branding.org_name ? `${me.branding.org_name} ${title}` : title;
    $("#google-login").classList.toggle("hidden", me.dev_login);
    $("#dev-login").classList.toggle("hidden", !me.dev_login);
    const err = new URLSearchParams(location.hash.split("?")[1] || "").get("e");
    if (err) {
      $("#login-error").textContent = err === "denied" ? "This account has no access. Ask an admin to add you." : "Sign-in failed. Try again.";
      $("#login-error").classList.remove("hidden");
    }
  }

  function applyRole() {
    for (const n of $$("[data-role]")) n.classList.toggle("hidden", !can(n.dataset.role));
    $("#role").textContent = state.role;
    $("#role").className = `badge ${state.role === "admin" ? "ok" : state.role === "operator" ? "warn" : "dim"}`;
  }

  async function boot() {
    const me = await (await fetch("/api/me", { credentials: "same-origin" })).json();
    $("#version").textContent = me.version;
    if (!me.user) return showLogin(me);
    state.csrf = me.csrf;
    state.role = me.role || "viewer";
    state.user = me.user;
    $("#user").textContent = me.user;
    setBranding(me.branding);
    applyRole();
    state.servers = await api("/api/servers");
    const sel = $("#server");
    sel.replaceChildren(...state.servers.map((s) => el("option", { value: s.id }, s.label)));
    const saved = localStorage.getItem("wgm.server");
    state.server = state.servers.some((s) => s.id === saved) ? saved : (state.servers[0] || {}).id;
    sel.value = state.server;
    $("#server-wrap").classList.toggle("hidden", state.servers.length < 2);
    $("#login").classList.add("hidden");
    $("#app").classList.remove("hidden");
    const want = (location.hash.match(/^#\/([a-z]+)/) || [])[1];
    await go(want && $(`#page-${want}`) ? want : "overview");
  }

  const sid = () => encodeURIComponent(state.server);
  const pid = (p) => encodeURIComponent(p.id);

  const loaders = {
    overview: loadOverview,
    peers: loadPeers,
    invites: async () => { await loadInvites(); if (can("operator")) await ipHint(); },
    apply: loadApply,
    audit: loadAudit,
    users: loadUsers,
    branding: loadBranding,
    mail: loadMail,
  };

  async function go(page) {
    const link = $(`#nav a[data-page="${page}"]`);
    if (!link || link.classList.contains("hidden")) page = "overview";
    state.page = page;
    for (const a of $$("#nav a")) a.classList.toggle("active", a.dataset.page === page);
    for (const s of $$("main > section")) s.classList.toggle("hidden", s.id !== `page-${page}`);
    history.replaceState(null, "", `#/${page}`);
    await loaders[page]();
  }

  function ipKey(ip) {
    const m = (ip || "").match(/(\d+)\.(\d+)\.(\d+)\.(\d+)/);
    return m ? m.slice(1).reduce((a, x) => a * 256 + Number(x), 0) : Infinity;
  }

  function cmp(a, b, key) {
    if (key === "ip") return ipKey(a.allowed_ips || a.ip) - ipKey(b.allowed_ips || b.ip);
    const va = a[key], vb = b[key];
    if (typeof va === "number" || typeof vb === "number") return (va || 0) - (vb || 0);
    return String(va || "\uffff").localeCompare(String(vb || "\uffff"), undefined, { sensitivity: "base", numeric: true });
  }

  async function fetchPeers() {
    state.peers = await api(`/api/servers/${sid()}/peers`);
    $("#n-peers").textContent = state.peers.length;
  }

  async function fetchInvites() {
    state.invites = await api(`/api/servers/${sid()}/invites`);
    $("#n-invites").textContent = state.invites.filter((i) => ["pending", "redeemed"].includes(i.status)).length || "";
  }

  async function loadOverview() {
    const s = state.servers.find((x) => x.id === state.server);
    $("#server-info").textContent = s ? `${s.label} - ${s.endpoint} - pool ${s.pool}` : "";
    const [, , audit, ip] = await Promise.all([fetchPeers(), fetchInvites(),
      api(`/api/audit?server=${sid()}&limit=8`), api(`/api/servers/${sid()}/ip-check`)]);
    const count = (f) => state.peers.filter(f).length;
    const problems = count((p) => ["missing-key", "missing-in-registry"].includes(p.state));
    const tiles = [
      ["Active", count((p) => p.state === "active"), "ok", "peers", "active"],
      ["Waiting for apply", count((p) => p.state === "waiting-for-apply"), "warn", "peers", "waiting-for-apply"],
      ["Disabled", count((p) => p.state === "disabled"), "dim", "peers", "disabled"],
      ["Revoked", count((p) => p.state === "revoked"), "bad", "peers", "revoked"],
      ["Open invites", state.invites.filter((i) => i.status === "pending").length, "warn", "invites", null],
      ["Next free IP", ip.next_free || "none", "dim", null, null],
    ];
    if (problems) tiles.splice(4, 0, ["Problems", problems, "bad", "peers", "problems"]);
    $("#stats").replaceChildren(...tiles.map(([label, n, cls, page, chip]) => el(page ? "button" : "div", {
      class: `stat ${cls}`, type: page ? "button" : null,
      onclick: page ? guard(async () => { if (chip) state.peerChip = chip; await go(page); }) : null,
    }, el("div", { class: "stat-n" }, n), el("div", { class: "stat-l" }, label))));
    $("#recent").replaceChildren(...auditRows(audit, false));
    if (!audit.length) $("#recent").append(empty(5, "Nothing yet."));
  }

  const empty = (cols, text) => el("tr", {}, el("td", { colspan: cols, class: "muted empty" }, text));

  const PEER_CHIPS = [["all", "All"], ["active", "Active"], ["waiting-for-apply", "Waiting"], ["disabled", "Disabled"],
    ["revoked", "Revoked"], ["problems", "Problems"]];

  function chipMatch(p, chip) {
    if (chip === "all") return true;
    if (chip === "problems") return ["missing-key", "missing-in-registry"].includes(p.state);
    return p.state === chip;
  }

  async function loadPeers() {
    await fetchPeers();
    renderPeers();
  }

  function renderPeers() {
    $("#peer-chips").replaceChildren(...PEER_CHIPS.map(([k, label]) => {
      const n = state.peers.filter((p) => chipMatch(p, k)).length;
      return el("button", { type: "button", class: `chip${state.peerChip === k ? " on" : ""}`,
        onclick: () => { state.peerChip = k; renderPeers(); } }, label, el("span", { class: "chip-n" }, n));
    }));
    const { key, dir } = state.peerSort;
    $("#peer-sort").value = key;
    $("#peer-dir").textContent = dir > 0 ? "A\u2192Z" : "Z\u2192A";
    for (const th of $$("#peer-table th[data-sort]")) th.classList.toggle("sorted", th.dataset.sort === key);
    for (const th of $$("#peer-table th[data-sort]")) th.dataset.dir = th.dataset.sort === key ? (dir > 0 ? "asc" : "desc") : "";
    const q = $("#peer-filter").value.trim().toLowerCase();
    const rows = state.peers
      .filter((p) => chipMatch(p, state.peerChip))
      .filter((p) => !q || [p.id, p.name, p.allowed_ips, p.email].some((v) => (v || "").toLowerCase().includes(q)))
      .sort((a, b) => dir * cmp(a, b, key === "ip" ? "ip" : key) || cmp(a, b, "name"));
    $("#peers").replaceChildren(...rows.map(peerRow));
    if (!rows.length) $("#peers").append(empty(6, q || state.peerChip !== "all" ? "No peers match." : "No peers yet."));
  }

  function peerRow(p) {
    const real = p.state !== "missing-in-registry";
    const enabled = p.enabled !== false;
    const btn = (label, cls, fn, role) => (can(role) ? el("button", { class: `${cls} sm`, type: "button", onclick: guard(fn) }, label) : null);
    return el("tr", { class: enabled ? "" : "row-off" },
      el("td", {}, el("div", { class: "strong" }, p.name), el("div", { class: "mono muted small" }, p.id)),
      el("td", {}, p.email || el("span", { class: "muted" }, "-")),
      el("td", { class: "mono" }, p.allowed_ips),
      el("td", {}, badge(p.state)),
      el("td", { class: "small", title: p.updated_at ? `${fmt(p.updated_at)} UTC` : "" },
        p.updated_at ? [el("div", {}, ago(p.updated_at)), el("div", { class: "muted" }, p.updated_by || "")] : el("span", { class: "muted" }, "-")),
      el("td", { class: "actions" },
        real ? btn("Edit", "ghost", () => editPeer(p), "operator") : null,
        real && enabled && p.state !== "missing-key" ? btn("Disable", "ghost", () => toggle(p, false), "operator") : null,
        real && p.state === "disabled" ? btn("Enable", "ghost", () => toggle(p, true), "operator") : null,
        real && p.state !== "revoked" ? btn("Revoke", "danger", () => revokePeer(p), "admin") : null,
        btn("Delete", "danger", () => deletePeer(p), "admin")),
    );
  }

  function applyNote(r, done) {
    const a = r.apply;
    if (a && a.rc !== 0) toast(`${done}, but the server was not updated: ${a.output.split("\n")[0]} Fix it and run Apply.`, "err");
    else toast(`${done}. Server updated.`);
  }

  async function editPeer(p) {
    const name = el("input", { value: p.name, maxlength: 80, required: true });
    const email = el("input", { value: p.email || "", type: "email", maxlength: 254, placeholder: "none" });
    const ok = await dialog({ title: `Edit ${p.id}`, ok: "Save", body: [
      el("label", {}, "Name", name), el("label", { class: "mt" }, "Email", email),
      el("p", { class: "small muted" }, "The peer ID and IP stay the same. Renaming changes the comment in the server config only."),
    ] });
    if (!ok) return;
    const body = {};
    if (name.value.trim() !== p.name) body.name = name.value.trim();
    if (email.value.trim().toLowerCase() !== (p.email || "")) body.email = email.value.trim();
    if (!Object.keys(body).length) return;
    await api(`/api/servers/${sid()}/peers/${pid(p)}`, { method: "PUT", json: body });
    toast(`${p.id} saved.`);
    await loadPeers();
  }

  async function toggle(p, on) {
    const ok = await dialog({
      title: `${on ? "Enable" : "Disable"} ${p.name}?`, ok: on ? "Enable" : "Disable", danger: !on,
      body: on ? `${p.id} (${p.allowed_ips}) can connect again with the same profile. The server is updated now.`
        : `${p.id} (${p.allowed_ips}) is removed from the server now and cannot connect. The key and IP are kept, so you can enable it again later.`,
    });
    if (!ok) return;
    applyNote(await api(`/api/servers/${sid()}/peers/${pid(p)}/${on ? "enable" : "disable"}`, { method: "POST" }), `${p.id} ${on ? "enabled" : "disabled"}`);
    await loadPeers();
  }

  async function revokePeer(p) {
    const ok = await dialog({ title: `Revoke ${p.name}?`, ok: "Revoke", danger: true, confirmText: p.id, body: [
      `${p.id} (${p.allowed_ips}) is removed from the server now and its public key is deleted. Open invites for it stop working.`,
      "The entry and IP stay reserved, marked revoked. To give access again, delete it and send a new invite.",
    ] });
    if (!ok) return;
    applyNote(await api(`/api/servers/${sid()}/peers/${pid(p)}/revoke`, { method: "POST" }), `${p.id} revoked`);
    await loadPeers();
  }

  async function deletePeer(p) {
    const ok = await dialog({ title: `Delete ${p.name}?`, ok: "Delete", danger: true, confirmText: p.id, body: [
      `${p.id} is removed from the server, the peer list and the key store. Its IP ${p.allowed_ips || ""} becomes free.`,
      "This cannot be undone.",
    ] });
    if (!ok) return;
    applyNote(await api(`/api/servers/${sid()}/peers/${pid(p)}`, { method: "DELETE" }), `${p.id} deleted`);
    await loadPeers();
  }

  const INV_CHIPS = [["open", "Open"], ["all", "All"], ["applied", "Applied"], ["expired", "Expired"], ["revoked", "Revoked"]];

  async function loadInvites() {
    await fetchInvites();
    renderInvites();
  }

  function renderInvites() {
    const match = (i, k) => k === "all" || (k === "open" ? ["pending", "redeeming", "redeemed"].includes(i.status) : i.status === k);
    $("#inv-chips").replaceChildren(...INV_CHIPS.map(([k, label]) => el("button", {
      type: "button", class: `chip${state.invChip === k ? " on" : ""}`, onclick: () => { state.invChip = k; renderInvites(); },
    }, label, el("span", { class: "chip-n" }, state.invites.filter((i) => match(i, k)).length))));
    const { key, dir } = state.invSort;
    for (const th of $$("th[data-isort]")) th.dataset.dir = th.dataset.isort === key ? (dir > 0 ? "asc" : "desc") : "";
    const q = $("#inv-filter").value.trim().toLowerCase();
    const rows = state.invites.filter((i) => match(i, state.invChip))
      .filter((i) => !q || [i.peer_id, i.name, i.email, i.ip, i.created_by].some((v) => (v || "").toLowerCase().includes(q)))
      .sort((a, b) => dir * cmp(a, b, key));
    $("#invites").replaceChildren(...rows.map((i) => {
      const open = i.status === "pending" || i.status === "expired";
      return el("tr", {},
        el("td", {}, el("div", { class: "strong" }, i.name), el("div", { class: "mono muted small" }, i.peer_id)),
        el("td", {}, i.email),
        el("td", { class: "mono" }, i.ip),
        el("td", {}, badge(i.status)),
        el("td", { class: "small" }, fmt(i.created_at), el("div", { class: "muted" }, i.created_by)),
        el("td", { class: "small" }, i.status === "pending" ? fmt(i.expires_at) : ""),
        el("td", { class: "actions" },
          open && can("operator") ? el("button", { class: "ghost sm", type: "button", onclick: guard(() => resend(i)) }, "Resend") : null,
          open && can("operator") ? el("button", { class: "danger sm", type: "button", onclick: guard(() => revokeInvite(i)) }, "Revoke") : null),
      );
    }));
    if (!rows.length) $("#invites").append(empty(7, "No invites here."));
  }

  function inviteResult(r, verb) {
    const copy = el("button", { class: "ghost sm", type: "button", onclick: guard(async () => {
      await navigator.clipboard.writeText(r.link); toast("Link copied.");
    }) }, "Copy link");
    $("#invite-result").replaceChildren(r.mail_error
      ? el("div", { class: "msg warn" }, `Invite ${verb}, but the email failed: ${r.mail_error}. Send the link yourself over a trusted channel. `, copy)
      : el("div", { class: "msg ok" }, `Invite ${verb} and emailed to ${r.invite.email} (IP ${r.invite.ip}). `, copy));
  }

  async function resend(i) {
    if (!await dialog({ title: "Send a new link?", ok: "Send", body: `A new link goes to ${i.email}. The old link stops working.` })) return;
    inviteResult(await api(`/api/servers/${sid()}/invites/${i.id}/resend`, { method: "POST" }), "renewed");
    await loadInvites();
  }

  async function revokeInvite(i) {
    if (!await dialog({ title: `Revoke the invite for ${i.peer_id}?`, ok: "Revoke", danger: true, body: "The link stops working and the IP becomes free." })) return;
    await api(`/api/servers/${sid()}/invites/${i.id}/revoke`, { method: "POST" });
    toast("Invite revoked.");
    await loadInvites();
  }

  async function runApply(kind) {
    if (kind === "apply" && !await dialog({ title: "Apply peers now?", ok: "Apply", body: `The peer list is validated and checked first. If anything is wrong, nothing is changed on ${state.server}.` })) return;
    const btns = [$("#check"), $("#apply")];
    btns.forEach((b) => (b.disabled = true));
    $("#apply-result").replaceChildren(el("p", { class: "muted" }, "Running, this can take a minute..."));
    try {
      const r = await api(`/api/servers/${sid()}/${kind}`, { method: "POST" });
      $("#apply-result").replaceChildren(
        el("div", { class: `msg ${r.rc === 0 ? "ok" : "err"}` },
          r.rc === 0 ? `${kind === "check" ? "Check" : "Apply"} finished.` : `${kind === "check" ? "Check" : "Apply"} failed (rc ${r.rc}). Nothing was loaded on the server.`,
          r.activated && r.activated.length ? ` Activated: ${r.activated.join(", ")}.` : ""),
        el("pre", {}, r.output || "(no output)"));
    } catch (e) {
      $("#apply-result").replaceChildren(el("div", { class: "msg err" }, e.message));
    } finally {
      btns.forEach((b) => (b.disabled = false));
    }
  }

  async function loadApply() {
    state.servers = await api("/api/servers");
    const s = state.servers.find((x) => x.id === state.server) || {};
    $("#auto-apply").checked = Boolean(s.auto_apply);
    $("#auto-state").textContent = s.auto_apply ? "on" : "off";
    $("#auto-state").className = `badge ${s.auto_apply ? "ok" : "dim"}`;
  }

  $("#auto-apply").addEventListener("change", guard(async (ev) => {
    const on = ev.target.checked;
    const ok = await dialog({ title: `Turn auto-apply ${on ? "on" : "off"}?`, ok: on ? "Turn on" : "Turn off", danger: on,
      body: on ? "Every redeemed invite on this server is applied to the WireGuard server right away, without an operator clicking Apply."
        : "Redeemed invites wait until an operator runs Apply." });
    if (!ok) { ev.target.checked = !on; return; }
    try {
      await api(`/api/servers/${sid()}/auto-apply`, { method: "PUT", json: { enabled: on } });
      toast(`Auto-apply is ${on ? "on" : "off"}.`);
    } finally {
      await loadApply();
    }
  }));

  function auditRows(rows, withServer) {
    return rows.map((a) => el("tr", {},
      el("td", { class: "small nowrap" }, fmt(a.at)), el("td", { class: "small" }, a.actor),
      withServer ? el("td", { class: "small" }, a.server_id) : null,
      el("td", { class: "mono" }, a.action), el("td", { class: "mono small" }, a.target),
      el("td", { class: `small ${/fail|denied|refused/.test(a.result) ? "hint-bad" : ""}` }, a.result)));
  }

  async function loadAudit() {
    state.audit = await api(`/api/audit?server=${sid()}&limit=500`);
    renderAudit();
  }

  function renderAudit() {
    const q = $("#audit-filter").value.trim().toLowerCase();
    const rows = state.audit.filter((a) => !q || [a.actor, a.action, a.target, a.result].some((v) => (v || "").toLowerCase().includes(q)));
    $("#audit").replaceChildren(...auditRows(rows, true));
    if (!rows.length) $("#audit").append(empty(6, "Nothing found."));
  }

  async function loadUsers() {
    const r = await api("/api/users");
    $("#users-sub").textContent = `Who can sign in to this console${r.domain ? ` (only @${r.domain} Google accounts)` : ""} and what they can do.`;
    $("#users").replaceChildren(...r.users.map((u) => {
      const self = u.email === state.user;
      const role = u.fixed || self ? badge(u.role === "admin" ? "admin" : u.role)
        : el("select", { class: "sm", onchange: guard(async (ev) => {
          await api(`/api/users/${encodeURIComponent(u.email)}`, { method: "PUT", json: { role: ev.target.value } });
          toast(`${u.email} is now ${ev.target.value}.`);
          await loadUsers();
        }) }, ...r.roles.map((x) => el("option", { value: x, selected: x === u.role }, x)));
      return el("tr", {},
        el("td", {}, el("div", { class: "strong" }, u.email),
          u.fixed ? el("span", { class: "badge ok" }, "owner") : null, self ? el("span", { class: "badge dim" }, "you") : null),
        el("td", {}, role),
        el("td", { class: "small" }, u.added_at ? fmt(u.added_at) : "", el("div", { class: "muted" }, u.added_by)),
        el("td", { class: "small" }, u.last_login ? ago(u.last_login) : el("span", { class: "muted" }, "never")),
        el("td", { class: "actions" }, u.fixed || self ? null : el("button", { class: "danger sm", type: "button", onclick: guard(async () => {
          if (!await dialog({ title: `Remove ${u.email}?`, ok: "Remove", danger: true, body: "They are signed out on their next click and cannot sign in again." })) return;
          await api(`/api/users/${encodeURIComponent(u.email)}`, { method: "DELETE" });
          toast(`${u.email} removed.`);
          await loadUsers();
        }) }, "Remove")));
    }));
  }

  const BRAND_TEXT = ["org_name", "console_title", "product_name", "accent", "support_email", "sender_name", "sender_email", "invite_note"];

  function preview(box, url, fav) {
    box.replaceChildren(url ? el("img", { src: url, alt: "" }) : el("span", { class: "muted small" }, fav ? "Default icon" : "No logo"));
  }

  async function loadBranding() {
    const b = await api("/api/settings/branding");
    const f = $("#branding-form");
    for (const k of BRAND_TEXT) f[k].value = b[k] || "";
    f.accent_pick.value = hexOk(b.accent) ? b.accent : "#88171a";
    for (const k of ["logo", "favicon"]) f[k].value = "";
    f.remove_logo.checked = f.remove_favicon.checked = false;
    preview($("#logo-prev"), b.logo, false);
    preview($("#favicon-prev"), b.favicon, true);
    $("#branding-meta").textContent = b.updated_at ? `Last changed ${fmt(b.updated_at)} UTC by ${b.updated_by}` : "";
  }

  function routeRow(r) {
    r = r || { domains: [], host: "", port: 587, security: "starttls", username: "", password_set: false };
    const sec = el("select", { name: "security" }, ...["starttls", "ssl", "none"].map((v) =>
      el("option", { value: v, selected: v === r.security }, v === "starttls" ? "STARTTLS" : v === "ssl" ? "SSL/TLS" : "None")));
    return el("tr", {},
      el("td", {}, el("input", { name: "domains", value: (r.domains || []).join(", "), required: true, placeholder: "example.com or *" })),
      el("td", {}, el("input", { name: "host", value: r.host, required: true, placeholder: "smtp.example.com" })),
      el("td", { class: "narrow" }, el("input", { name: "port", type: "number", min: 1, max: 65535, value: r.port, required: true })),
      el("td", {}, sec),
      el("td", {}, el("input", { name: "username", value: r.username || "", maxlength: 256, placeholder: r.username_from_file ? "(from file)" : "none", autocomplete: "off" })),
      el("td", {}, el("input", { name: "password", type: "password", autocomplete: "new-password", maxlength: 1024, placeholder: r.password_set ? "unchanged" : "none" })),
      el("td", { class: "actions" }, el("button", { type: "button", class: "danger sm", onclick: (ev) => ev.target.closest("tr").remove() }, "Remove")));
  }

  async function loadMail() {
    const m = await api("/api/settings/mail");
    const f = $("#mail-form");
    f.from.value = m.from || "";
    f.admin_cc.value = (m.admin_cc || []).join(", ");
    $("#routes").replaceChildren(...m.routes.map(routeRow));
    $("#mail-source").textContent = m.source === "ui" ? "set in UI" : "from config file";
    $("#mail-reset").classList.toggle("hidden", m.source !== "ui");
    $("#mail-meta").textContent = m.source === "ui" && m.updated_at ? `Last changed ${fmt(m.updated_at)} UTC by ${m.updated_by}` : "";
  }

  let ipTimer = null;
  async function ipHint() {
    if (!state.server) return;
    const ip = $("#ip-input").value.trim();
    const r = await api(`/api/servers/${sid()}/ip-check` + (ip ? `?ip=${encodeURIComponent(ip)}` : ""));
    const hint = $("#ip-hint");
    if (!ip) {
      hint.className = "small muted grow";
      hint.textContent = r.next_free ? `Next free IP: ${r.next_free} (pool ${r.pool})` : `No free IP left in pool ${r.pool}`;
    } else if (r.ok) {
      hint.className = "small hint-ok grow";
      hint.textContent = `${r.ip} is free`;
    } else {
      hint.className = "small hint-bad grow";
      hint.textContent = `${r.ip}: ${r.reason}` + (r.next_free ? ` - next free is ${r.next_free}` : "");
    }
    $("#invite-form button[type=submit]").disabled = Boolean(ip) && !r.ok;
  }

  function setTheme(t) {
    if (t === "light" || t === "dark") {
      document.documentElement.dataset.theme = t;
      localStorage.setItem("wgm.theme", t);
    } else {
      delete document.documentElement.dataset.theme;
      localStorage.removeItem("wgm.theme");
      t = "system";
    }
    for (const b of $$("#theme button")) b.classList.toggle("on", b.dataset.theme === t);
  }

  $("#branding-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const fd = new FormData();
    const clear = [];
    for (const k of BRAND_TEXT) {
      const v = f[k].value.trim();
      if (v) fd.append(k, v); else clear.push(k);
    }
    fd.append("clear", clear.join(","));
    if (f.logo.files.length) fd.append("logo", f.logo.files[0]);
    else if (f.remove_logo.checked) fd.append("remove_logo", "true");
    if (f.favicon.files.length) fd.append("favicon", f.favicon.files[0]);
    else if (f.remove_favicon.checked) fd.append("remove_favicon", "true");
    setBranding(await api("/api/settings/branding", { method: "PUT", body: fd }));
    toast("Branding saved.");
    await loadBranding();
  }));
  $("#branding-form").accent_pick.addEventListener("input", (ev) => { $("#branding-form").accent.value = ev.target.value; });
  $("#branding-form").accent.addEventListener("input", (ev) => { if (hexOk(ev.target.value)) $("#branding-form").accent_pick.value = ev.target.value; });

  $("#invite-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const btn = f.querySelector("button[type=submit]");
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
      await guard(ipHint)();
    }
  }));

  $("#user-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    await api("/api/users", { method: "POST", json: { email: f.email.value.trim(), role: f.role.value } });
    toast(`${f.email.value.trim()} added as ${f.role.value}.`);
    f.reset();
    await loadUsers();
  }));

  $("#mail-form").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    const routes = $$("#routes tr").map((tr) => {
      const v = (n) => tr.querySelector(`[name=${n}]`).value;
      const r = { domains: v("domains"), host: v("host").trim(), port: Number(v("port")), security: v("security"), username: v("username").trim() };
      if (v("password")) r.password = v("password");
      return r;
    });
    if (!await dialog({ title: "Save mail settings?", ok: "Save", body: "All wg-manager mails use them from now on. Send a test afterwards." })) return;
    await api("/api/settings/mail", { method: "PUT", json: {
      from: f.from.value.trim(), admin_cc: f.admin_cc.value.split(",").map((x) => x.trim()).filter(Boolean), routes,
    } });
    toast("Mail settings saved.");
    await loadMail();
  }));
  $("#add-route").addEventListener("click", () => $("#routes").append(routeRow()));
  $("#mail-reset").addEventListener("click", guard(async () => {
    if (!await dialog({ title: "Use the config file again?", ok: "Reset", danger: true, body: "The mail settings made in the UI are removed." })) return;
    await api("/api/settings/mail/reset", { method: "POST" });
    toast("Using the config file for mail.");
    await loadMail();
  }));
  $("#mail-test").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const btn = ev.target.querySelector("button");
    btn.disabled = true;
    try {
      await api("/api/settings/mail/test", { method: "POST", json: { to: ev.target.to.value.trim() } });
      toast(`Test mail sent to ${ev.target.to.value.trim()}.`);
    } finally {
      btn.disabled = false;
    }
  }));

  $("#theme").addEventListener("click", (ev) => { if (ev.target.dataset.theme) setTheme(ev.target.dataset.theme); });
  $("#ip-input").addEventListener("input", () => { clearTimeout(ipTimer); ipTimer = setTimeout(guard(ipHint), 300); });

  $("#dev-login").addEventListener("submit", guard(async (ev) => {
    ev.preventDefault();
    const r = await fetch("/auth/dev", { method: "POST", body: new FormData(ev.target), credentials: "same-origin" });
    if (!r.ok) throw new Error("Sign-in refused.");
    await boot();
  }));

  $("#logout").addEventListener("click", guard(async () => {
    await api("/auth/logout", { method: "POST" });
    location.replace("/");
  }));

  document.addEventListener("click", guard(async (ev) => {
    const t = ev.target.closest("[data-page],[data-goto]");
    if (!t) return;
    ev.preventDefault();
    await go(t.dataset.page || t.dataset.goto);
  }));

  $("#server").addEventListener("change", guard(async (ev) => {
    state.server = ev.target.value;
    localStorage.setItem("wgm.server", state.server);
    $("#invite-result").replaceChildren();
    $("#apply-result").replaceChildren();
    await go(state.page);
  }));

  $("#peer-filter").addEventListener("input", renderPeers);
  $("#inv-filter").addEventListener("input", renderInvites);
  $("#audit-filter").addEventListener("input", renderAudit);
  $("#peer-sort").addEventListener("change", (ev) => { state.peerSort.key = ev.target.value; renderPeers(); });
  $("#peer-dir").addEventListener("click", () => { state.peerSort.dir *= -1; renderPeers(); });
  for (const th of $$("#peer-table th[data-sort]")) th.addEventListener("click", () => {
    const k = th.dataset.sort;
    state.peerSort = { key: k, dir: state.peerSort.key === k ? -state.peerSort.dir : (k === "updated_at" ? -1 : 1) };
    renderPeers();
  });
  for (const th of $$("th[data-isort]")) th.addEventListener("click", () => {
    const k = th.dataset.isort;
    state.invSort = { key: k, dir: state.invSort.key === k ? -state.invSort.dir : 1 };
    renderInvites();
  });
  $("#check").addEventListener("click", () => runApply("check"));
  $("#apply").addEventListener("click", () => runApply("apply"));

  setTheme(localStorage.getItem("wgm.theme") || "system");
  boot().catch((e) => toast(e.message, "err"));
})();
