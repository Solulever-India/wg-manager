"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  const KEY = "wgm.invite";

  const hex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
  const b64 = (u8) => btoa(String.fromCharCode(...u8));

  function selfTest() {
    const pub = nacl.scalarMult.base(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
    const want = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    return Array.from(pub, (b) => b.toString(16).padStart(2, "0")).join("") === want;
  }

  function keypair() {
    const priv = nacl.randomBytes(32);
    priv[0] &= 248;
    priv[31] &= 127;
    priv[31] |= 64;
    return { priv: b64(priv), pub: b64(nacl.scalarMult.base(priv)) };
  }

  function fail(text) {
    $("#loading").classList.add("hidden");
    $("#step-start").classList.add("hidden");
    $("#error").textContent = text;
    $("#error").classList.remove("hidden");
  }

  async function post(path, body) {
    const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      credentials: "omit", cache: "no-store" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(j.detail || `HTTP ${r.status}`), { status: r.status });
    return j;
  }

  function buildConf(c, priv) {
    const lines = ["[Interface]", `PrivateKey = ${priv}`, `Address = ${c.address}`];
    if (c.dns) lines.push(`DNS = ${c.dns}`);
    if (c.mtu) lines.push(`MTU = ${c.mtu}`);
    lines.push("", "[Peer]", `PublicKey = ${c.server_public_key}`, `Endpoint = ${c.endpoint}`, `AllowedIPs = ${c.allowed_ips}`);
    if (c.keepalive) lines.push(`PersistentKeepalive = ${c.keepalive}`);
    return lines.join("\n") + "\n";
  }

  function fileName(c) {
    return (`${c.server}-${c.peer_id}`.replace(/[^a-zA-Z0-9_=+.-]/g, "-").slice(0, 15) || "wg0") + ".conf";
  }

  function showConf(c, conf) {
    $("#step-start").classList.add("hidden");
    $("#step-done").classList.remove("hidden");
    $("#conf").textContent = conf;
    $("#download").addEventListener("click", () => {
      const url = URL.createObjectURL(new Blob([conf], { type: "application/octet-stream" }));
      const a = Object.assign(document.createElement("a"), { href: url, download: fileName(c) });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    $("#toggle-qr").addEventListener("click", () => {
      if (!$("#qr-img").src) {
        const qr = qrcode(0, "M");
        qr.addData(conf);
        qr.make();
        $("#qr-img").src = qr.createDataURL(6, 2);
      }
      $("#qr").classList.toggle("hidden");
    });
    $("#toggle-text").addEventListener("click", () => $("#conf").classList.toggle("hidden"));
    window.addEventListener("beforeunload", (e) => { e.preventDefault(); });
  }

  async function branding() {
    try {
      const r = await fetch("/api/invite/branding", { credentials: "omit" });
      const b = await r.json();
      if (b.logo) {
        const img = Object.assign(document.createElement("img"), { src: b.logo, alt: "" });
        $("#logo").replaceChildren(img);
      }
      const product = b.product_name || "VPN";
      const title = b.org_name ? `${b.org_name} ${product} invite` : `${product} invite`;
      $("#title").textContent = title;
      document.title = title;
      if (b.org_name) $("#foot").textContent = b.org_name;
      if (/^#[0-9a-fA-F]{6}$/.test(b.accent || "")) document.documentElement.style.setProperty("--accent", b.accent);
      if (b.favicon) {
        const fav = $("link[rel=icon]");
        fav.href = b.favicon;
        fav.removeAttribute("type");
      }
      if (b.invite_note) {
        $("#note").textContent = b.invite_note;
        $("#note").classList.remove("hidden");
      }
      if (b.support_email) {
        const a = Object.assign(document.createElement("a"), { href: `mailto:${encodeURIComponent(b.support_email).replace("%40", "@")}`, textContent: b.support_email });
        $("#help").replaceChildren("Need help? Write to ", a, ".");
        $("#help").classList.remove("hidden");
      }
    } catch (_) {
      return;
    }
  }

  async function main() {
    branding();
    const fromHash = location.hash.slice(1);
    if (fromHash) {
      sessionStorage.setItem(KEY, fromHash);
      history.replaceState(null, "", location.pathname);
    }
    const token = sessionStorage.getItem(KEY);
    if (!token) return fail("This link is incomplete. Open the full link from your email.");
    if (typeof nacl === "undefined" || typeof qrcode === "undefined") return fail("The page did not load completely. Reload it.");
    if (!window.crypto || !crypto.getRandomValues || !selfTest()) return fail("This browser cannot create keys safely. Use a current version of Chrome, Edge, Firefox or Safari.");

    let info;
    try {
      info = await post("/api/invite/inspect", { token });
    } catch (e) {
      if (e.status === 404) sessionStorage.removeItem(KEY);
      return fail(e.status === 404 ? "This invite is not valid. It may have expired or already been used. Ask an admin for a new one." : e.message);
    }
    $("#who").textContent = info.name;
    $("#server").textContent = info.server;
    $("#expires").textContent = new Date(info.expires_at * 1000).toLocaleString();
    $("#loading").classList.add("hidden");
    $("#step-start").classList.remove("hidden");

    $("#go").addEventListener("click", async () => {
      $("#go").disabled = true;
      $("#go").textContent = "Creating...";
      const kp = keypair();
      try {
        const c = await post("/api/invite/redeem", { token, public_key: kp.pub });
        sessionStorage.removeItem(KEY);
        showConf(c, buildConf(c, kp.priv));
      } catch (e) {
        kp.priv = "";
        $("#go").disabled = false;
        $("#go").textContent = "Try again";
        if (e.status === 404) {
          sessionStorage.removeItem(KEY);
          return fail("This invite is no longer valid. Ask an admin for a new one.");
        }
        $("#error").textContent = e.status === 409 ? "Please press the button again." : e.message;
        $("#error").classList.remove("hidden");
      }
    });
  }

  main();
})();
