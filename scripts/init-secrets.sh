#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p secrets
[ -s secrets/session_secret ] || head -c 48 /dev/urandom | base64 | tr -d '\n' > secrets/session_secret
for f in google_client_secret known_hosts; do [ -e "secrets/$f" ] || : > "secrets/$f"; done
[ -e secrets/git_deploy_key ] || ssh-keygen -q -t ed25519 -N "" -C wg-manager-git -f secrets/git_deploy_key
[ -e secrets/apply_key ] || ssh-keygen -q -t ed25519 -N "" -C wg-manager-apply -f secrets/apply_key
chmod 700 secrets
chmod 600 secrets/*
chmod 644 secrets/*.pub
if [ "$(id -u)" = 0 ]; then chown -R 10001 secrets; else echo "run as root (or sudo chown -R 10001 secrets) so the container user can read them"; fi
echo "public keys to register:"
cat secrets/git_deploy_key.pub secrets/apply_key.pub
