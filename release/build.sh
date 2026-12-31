#!/usr/bin/env bash
# Builds a Docker image with this Vaultwarden and our web vault, both as they are committed. See README.md.
set -euo pipefail

# The other repositories are next to this one, and a relative setting starts here
cd "$(dirname "${BASH_SOURCE[0]}")/.."
web=$(cd "${WEB_VAULT_REPO:-../vaultwarden-web}" && pwd)
# Everything else happens in the server repository
cd "${SERVER_REPO:-../vaultwarden-sm}"

fail() {
  echo "$1" >&2
  exit 1
}

for repo in "$PWD" "$web"; do
  [[ -z $(git -C "$repo" status --porcelain) ]] || fail "Commit or remove the changes in $repo first"
done
# Vaultwarden says which web vault it was made for
wanted=$(sed -n 's/^vault_version: "\(.*\)"$/\1/p' docker/DockerSettings.yaml)
base=$(git -C "$web" describe --tags --abbrev=0 --match 'v*')
[[ ${base%+*} == "$wanted" ]] || fail "This Vaultwarden needs the web vault $wanted, but $web is based on $base"

context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
(cd "$web/apps/web" && npm run dist:oss:selfhost)
cp -R "$web/apps/web/build" "$context/web-vault"
# Vaultwarden shows this version on its admin page
printf '{"version":"%s"}' "${wanted#v}" >"$context/web-vault/vw-version.json"

# A name of its own for each content, so that a server never keeps an older one
image=vaultwarden-sm:$(git describe --tags --abbrev=0 --match '[0-9]*')-$(git rev-parse --short=8 HEAD)-$(git -C "$web" rev-parse --short=8 HEAD)
# The Dockerfile stays as it is. Only its stage `vault`, the official web vault, is replaced by ours.
docker buildx build --platform "${PLATFORM:-linux/amd64}" --file docker/Dockerfile.debian \
  --build-context "vault=$context" --tag "$image" --load .
echo "$image"
