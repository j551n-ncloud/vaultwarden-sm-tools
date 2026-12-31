#!/usr/bin/env bash
# Writes the server, our web vault as it is built here, and one Dockerfile for both into a folder, for a pipeline which
# can only build the Dockerfile of a repository as it is. See README.md.
set -euo pipefail

fail() {
  echo "$1" >&2
  exit 1
}

target=${1:?Give the folder for the image repository}
mkdir -p "$target"
target=$(cd "$target" && pwd)
# Everything in it goes away below, so only an empty folder or one from an earlier run
[[ -z $(ls -A "$target") || -d $target/web-vault-build ]] || fail "$target is not empty and this script did not make it"

# The other repositories are next to this one, and a relative setting starts here
cd "$(dirname "${BASH_SOURCE[0]}")/.."
web=$(cd "${WEB_VAULT_REPO:-../vaultwarden-web}" && pwd)
server=$(cd "${SERVER_REPO:-../vaultwarden-sm}" && pwd)

for repo in "$server" "$web"; do
  [[ -z $(git -C "$repo" status --porcelain) ]] || fail "Commit or remove the changes in $repo first"
done
# Vaultwarden says which web vault it was made for
wanted=$(sed -n 's/^vault_version: "\(.*\)"$/\1/p' "$server/docker/DockerSettings.yaml")
base=$(git -C "$web" describe --tags --abbrev=0 --match 'v*')
[[ ${base%+*} == "$wanted" ]] || fail "This Vaultwarden needs the web vault $wanted, but $web is based on $base"

# Built here and not in the pipeline: that build needs more memory than a pipeline usually has
(cd "$web/apps/web" && npm run dist:oss:selfhost)
find "$target" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git -C "$server" archive HEAD | tar -x -C "$target"
# Not the name web-vault: the server's .gitignore has that one
cp -R "$web/apps/web/build" "$target/web-vault-build"
# Vaultwarden shows this version on its admin page
printf '{"version":"%s"}' "${wanted#v}" >"$target/web-vault-build/vw-version.json"
# Such a pipeline builds every file with this name. Only ours may be left.
find "$target" -name Dockerfile ! -path "$target/.git/*" -delete

official=$target/docker/Dockerfile.debian
for line in '^FROM .* AS vault$' '^ARG VW_VERSION$'; do
  [[ $(grep -c "$line" "$official") == 1 ]] || fail "$official has no single line $line any more, adapt this script"
done
# Without the history of the server there, the build can't find out the version itself
version=$(git -C "$server" describe --tags --abbrev=0 --match '[0-9]*')-$(git -C "$server" rev-parse --short=8 HEAD)
# The official Dockerfile stays as it is, but for its stage `vault`: that one is our web vault now
awk -v version="$version" '
  # After the lines at the top which are settings for Docker, they only count before the first other line
  !noted && !/^# (syntax|check|escape)=/ {
    print "# Made by release/image-repo.sh from docker/Dockerfile.debian. Change that script, not this file."
    noted = 1
  }
  /^FROM .* AS vault$/ {
    print "FROM scratch AS vault"
    print "COPY web-vault-build /web-vault"
    next
  }
  /^ARG VW_VERSION$/ { print "ARG VW_VERSION=" version; next }
  { print }
' "$official" >"$target/Dockerfile"
printf '\n# Our web vault\n!web-vault-build\n' >>"$target/.dockerignore"

echo "Server $(git -C "$server" rev-parse --short=8 HEAD), web vault $(git -C "$web" rev-parse --short=8 HEAD)"
