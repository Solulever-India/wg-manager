# wg-manager

A small web console for onboarding WireGuard VPN users **without ever handling their private keys**.

An admin creates an invite. The user opens a one-time link, their browser generates the key pair, and only the public key
reaches the server. wg-manager stores the public key in your secret store, adds the peer to a YAML file in git, and runs
your existing apply job (for example Ansible) when an admin clicks **Apply**. It never edits `wg0.conf` itself.

One instance can manage several WireGuard servers, each with its own secret store, git file and apply command.

## Features

- **Private keys stay on the user's device.** Keys are generated in the browser (vendored TweetNaCl, pinned with SRI,
  RFC 7748 self-test). The server, database, git, mails and logs only ever see the public key.
- **One-time invites**: 24 h by default, single use, token in the URL fragment, only its SHA-256 stored.
- **Config download and QR code** for desktop and mobile WireGuard apps.
- **Manual apply** with a check run first; **revoke** removes the peer and applies immediately.
- **Multiple servers** in one console, with a server switcher.
- **Mail routing per recipient domain**, e.g. internal users through Microsoft 365 direct send, everyone else through
  Amazon SES.
- **Google sign-in** restricted to one Workspace domain plus an admin list.
- **Branding** (organization name and logo) on the console, the invite page and in mails.
- **Audit log** of every admin and invite action.
- Separate public listener that serves only the invite page and `/api/invite/*`.

## How it works

```
admin ──► create invite ──► mail with https://vpn.example.com/invite/#<token>
user  ──► opens link, browser makes key pair ──► POST public key
          wg-manager: secret store  peer__<id> = <public key>
                      git           wg_peers: - { id, name, allowed_ips, keepalive }
admin ──► Check / Apply ──► your sync job renders wg0.conf and runs `wg syncconf`
user  ◄── "your VPN is active" mail
```

See [DESIGN.md](DESIGN.md) for the full design and security model.

## Requirements on your side

- A WireGuard server whose peers are rendered from a git YAML list plus a secret store (flat JSON bundle,
  keys `peer__<id>`). The list entries must be one-line YAML flow mappings, for example:
  ```yaml
  wg_peers:
    - { id: "jane-doe", name: "Jane Doe", allowed_ips: "10.8.0.10/32", keepalive: "25" }
  ```
- A command that applies the change, reachable over SSH. [scripts/forced-command.sh](scripts/forced-command.sh) is an
  example forced command that allows only `check` and `apply`:
  ```
  restrict,command="/usr/local/bin/wgm-forced-command" ssh-ed25519 AAAA... wg-manager-apply
  ```
- Google Secret Manager (more stores can be added in `backend/wgm/adapters/secret_store.py`).

## Quick start (local demo, no real VPN)

```bash
mkdir -p secrets
WGM_CONFIG_FILE=./config/dev.yaml docker compose up -d --build
```

- Admin console: http://127.0.0.1:8080 (dev sign-in as `admin@example.com`)
- Invite links point to http://127.0.0.1:8081/invite/

The demo uses in-memory adapters and does not send mail: after creating an invite, use **Copy link**.

## Production

```bash
sudo ./scripts/init-secrets.sh          # session secret + SSH keys for git and apply, owned by uid 10001
cp config/config.example.yaml config/config.yaml
# edit config/config.yaml; put the OAuth client secret, GCP service-account JSON,
# known_hosts and SES credentials into ./secrets
docker compose up -d --build
```

| Port | Bind (env) | Expose to |
|---|---|---|
| 8080 admin console | `WGM_ADMIN_BIND`, `WGM_ADMIN_PORT` | internal network / VPN only |
| 8081 invite page | `WGM_PUBLIC_BIND`, `WGM_PUBLIC_PORT` | the internet, through your TLS reverse proxy |

Set `WGM_TRUSTED_PROXY` to your reverse proxy's address so nginx rate-limits by the real client IP, and keep
`app.trusted_proxies` at the Docker network range so the backend trusts nginx.

Least privilege:

- Give the service account access to the WireGuard secret only (accessor + version adder).
- Push to the peer-list repository with a deploy key (`ssh_key_file`) or a repository access token over HTTPS
  (`token_file`, `token_username`), limited to that repository. Keep the peer list in its own small repository so
  the key cannot change anything else.
- Run the apply key as a forced command (above).

## Development

```bash
python -m venv .venv
.venv/bin/pip install -r backend/requirements-dev.txt
cd backend && ../.venv/bin/python -m pytest -q
```

Stack: Python 3.12, FastAPI, Authlib, SQLite; plain HTML/CSS/JS served by unprivileged nginx; no build step.

## Author

Sagar Kumar
