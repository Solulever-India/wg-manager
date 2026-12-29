# wg-manager - design

Status: approved 2026-12-29 (decisions below). Updated 2026-12-30: multiple servers, branding, theme.

## Problem

Adding a WireGuard user today means an admin runs `wg genkey`, keeps both keys, edits the server config and sends the
finished config (private key included) through chat or mail. Every user's private key ends up in the admin's files and in
mailboxes, so one leak exposes every VPN user, and a session no longer proves which person connected.

Existing open-source panels (wg-easy, WireGuard-UI, wg-portal, WGDashboard) generate and store client private keys on the
server and write the WireGuard config themselves. wg-manager is for setups where:

- the server config is rendered from git plus a secret store and applied by a separate, reviewed job;
- nobody but the user ever holds the user's private key.

## Goals

1. An admin creates a user (name, email, IP) in a web UI; the user gets a one-time invite link by mail.
2. The user's browser generates the key pair. Only the public key reaches the server.
3. The public key goes to an external secret store; the peer entry (id, name, IP) goes to a git repo.
4. Applying the change to the WireGuard server stays a separate step (an admin clicks "Apply", which runs a configured
   command such as an Ansible job). wg-manager never edits the server's WireGuard config itself.
5. Revoking a user removes both entries and applies the change immediately.
6. One instance manages several WireGuard servers (like Konga for several Kong nodes): each server is a connection in the
   config file with its own secret store, registry and apply command; the UI has a server switcher.

## Non-goals

- Running WireGuard, or editing `wg0.conf` directly.
- Storing, escrowing or recovering client private keys. A lost device gets a new key pair through a new invite.
- Adding or editing servers from the UI. Servers are defined in the config file, which is reviewed like any other config.
- User self-signup.

## Flow

```
admin UI                 wg-manager                     mail             user's browser
--------                 ----------                     ----             --------------
create user  ------->  allocate IP, store invite
                       (token hash, 24h, single use)
                       send mail with link  --------->  link  ------->  open /invite/#<token>
                                                                        generate X25519 key pair (in browser)
                       <------------------------------------------------ POST public key + token
                       check token, mark used (atomic)
                       secret store: add  peer__<id> = public key
                       git: add peer entry, commit, push
                       status = waiting for apply
                       ------------------------------------------------> config (no private key) from server,
                                                                        browser inserts its private key;
                                                                        download .conf / QR code, shown once
admin "Apply"  ----->  run apply command (check first, then apply)
                       status = active, mail "your VPN is active"
```

- **Token in the URL fragment** (`#<token>`): browsers don't send fragments to servers or proxies, so the token never
  shows up in access logs. The page posts it in the request body.
- **Only a SHA-256 hash of the token is stored.** A database leak doesn't expose live invites.
- **The config is assembled in the browser:** the server sends only public values (server public key, endpoint, address,
  DNS, allowed IPs). The private key never leaves the page; it is shown once and the user downloads it.
- Opening an expired, used or revoked link shows a clear message and asks the user to contact the admin.

## Components

| Part | What | Exposure |
|---|---|---|
| `backend/` | FastAPI app: admin API, invite API, adapters, SQLite database | internal |
| `frontend/admin` | static admin UI: server switcher, peers, invites, apply, audit log, settings (branding) | internal only (VPN), nginx port 8080 |
| `frontend/invite` | static invite page + key generation | **public**, nginx port 8081: only `/invite/`, its static files and `/api/invite/*` |

The public port has no login, no listing and no other endpoints. Its nginx server block allows only those paths,
rate-limits `/api/invite/*` and adds an `x-wgm-public` header; the backend refuses every non-invite path that carries the
header, so a proxy mistake cannot expose the admin API. Public endpoints: `POST /api/invite/inspect`,
`POST /api/invite/redeem`, `GET /api/invite/branding`, `GET /api/invite/logo`.

## Servers (multi-server)

```yaml
servers:
  - id: office            # lowercase, used in URLs and audit
    label: Office VPN
    wireguard: { server_public_key, endpoint, dns, mtu, keepalive, client_allowed_ips, ip_pool: { start, end } }
    secret_store: { type: gcp, project, secret, key_prefix, credentials_file }
    registry: { type: git, repo, branch, path, list_key, ssh_key_file, known_hosts_file }
    apply: { type: command, check: [...], apply: [...], timeout_seconds }
```

Each server has its own lock, IP pool and invites; peer IDs only need to be unique per server. The admin API is
`/api/servers/{id}/...`. Admins and mail are shared by all servers.

## Settings and look

- Settings page like universal-secret-manager: organization name and logo (PNG, JPEG or WebP, max 256 KB, checked by
  magic bytes, stored in SQLite). Shown in the admin UI, on the invite page and in mails.
- Login: Google OAuth restricted to one Workspace domain (`hd` + `email_verified`) and the admin list in the config.
  Admin emails live in the deployment config only, never in the code.
- Theme: dark console with WireGuard red (`#88171a`) so it is not mistaken for other internal tools.

## Key generation in the browser

- A vendored, pinned copy of TweetNaCl (`nacl.scalarMult.base`), private key clamped like `wg genkey`; one implementation for every browser.
  No CDN, no third-party scripts; strict CSP (`default-src 'self'`) and Subresource Integrity hashes on vendored files.
- WireGuard keys are raw 32-byte Curve25519 keys in base64. Self-test against the RFC 7748 vectors on page load and refuse
  to continue if it fails.
- The server checks that the submitted public key is valid base64 of exactly 32 bytes, isn't all zeros, and isn't already
  in use.

## Adapters (pluggable, configured in YAML)

| Adapter | v1 implementation | Contract |
|---|---|---|
| Secret store | Google Secret Manager: one flat JSON secret, keys `peer__<id>` (works with secret consoles that edit flat bundles) | `add_peer(id, pubkey)`, `remove_peer(id)`, `list_peers()`; read-modify-write behind a lock, re-read to verify |
| Peer registry | git: edits a YAML list (`{ id, name, allowed_ips, keepalive }`) in a repo over SSH, commits and pushes | `add`, `remove`, `list`; commit message template from config |
| Apply | shell/SSH command, e.g. `ssh <ansible-host> <sync-command> --check` then without `--check` | returns output; admin reviews the check output in the UI before confirming |
| Mail | SMTP with routing rules: recipients of listed domains -> relay A (e.g. M365 direct send, port 25, STARTTLS, no auth); others -> relay B (e.g. AWS SES, auth) | `send(to, subject, text, html)` |
| Auth | Google OAuth (allowed domain + admin email list), like universal-secret-manager | admin only in v1 |

Later adapters (not in v1): OpenBao/Vault KV, AWS Secrets Manager, Azure Key Vault; GitHub/Bitbucket pull requests instead
of direct push; OIDC providers other than Google.

## IP allocation

Next free address from a configured pool (e.g. `10.8.0.2-10.8.0.254`), skipping addresses already in the peer registry and
in pending invites. The admin can override it.

## Data (SQLite)

- `invites`: id, server_id, peer_id, name, email, ip, token_sha256, created_by, created_at, expires_at, status
  (pending/redeemed/applied/expired/revoked), redeemed_at, redeemed_ip.
- `audit`: time, actor (admin email or `invite:<peer_id>`), server, action, target, result. No keys, no tokens.
- `branding`: organization name, logo.

## Mails (no secrets in any mail)

1. Invite: link + validity + short instructions (install WireGuard, open link on the device that will use the VPN).
2. Active: "your VPN access is active" after apply, admins in Cc.
3. Revoked (optional): sent to the admin list only.

## Security summary

- No private key on the server, in the database, the secret store, git, mails or logs.
- Invite tokens: 32 random bytes, single use, 24h expiry (configurable), stored as SHA-256, sent in the URL fragment.
- Public surface: one static page + one POST endpoint, rate-limited per IP and per token; generic error messages.
- Least privilege: the service account can only add versions to (and read) the one WireGuard secret; the git key can only
  push to that repo; the apply command is a forced command on the target host.
- The admin UI is never exposed publicly; every admin action is in the audit log.
- Containers run as non-root with a read-only root filesystem, all capabilities dropped and no-new-privileges; secrets are
  mounted files, never environment variables in the image.

## Tests

- Unit: key validation, token lifecycle (expiry, single use, race on double redeem), IP allocation, mail routing,
  adapter contracts with fakes.
- End-to-end API: create -> redeem -> waiting for apply -> apply -> active; revoke; expired/used/revoked links.
- Browser (Playwright): the invite page generates a key, posts only the public key (network log checked for the private
  key), and offers the .conf download; RFC 7748 self-test.

## Rollout

1. Build with fake adapters and a dev login; full test suite.
2. Deploy as its own container next to an existing internal admin tool, with its own service account and git key.
3. Reverse proxy: admin UI internal only; `/invite/` and `/api/invite/redeem` public with rate limit.
4. Pilot with one internal user, then use it for all new users. Existing users keep their current keys; they can be
   re-invited over time to move to device-generated keys.

## Decisions

1. Apply after a new user redeems: manual (an admin reviews the check output and clicks "Apply").
2. Revoke: immediate. Removes the peer from the secret store and the registry, then runs the apply command right away.
3. Invite validity: 24 hours (configurable).
4. "Your VPN is active" mail goes to the user, with the admins in Cc (`mail.admin_cc`, default = admin list).
