#!/usr/bin/env bash
# Moves our commits to another official version of Vaultwarden and of the web vault it needs. See README.md.
set -euo pipefail

# The other repositories are next to this one, and a relative setting starts here
cd "$(dirname "${BASH_SOURCE[0]}")/.."
web=$(cd "${WEB_VAULT_REPO:-../vaultwarden-web}" && pwd)
# Everything else happens in the server repository
cd "${SERVER_REPO:-../vaultwarden-sm}"
version=${1:?is missing, for example 1.39.0}

fail() {
  echo "$1" >&2
  exit 1
}

fetch() { git -C "$1" fetch --quiet --no-tags ${3:+"$3"} origin "refs/tags/$2:refs/tags/$2"; }

# Repository, its new tag, and what all official tags look like
move() {
  local old
  old=$(git -C "$1" describe --tags --abbrev=0 --match "$3")
  if [[ $old == "$2" ]]; then
    echo "$1 is based on $2 already"
    return
  fi
  git -C "$1" tag --force "before-$version" >/dev/null
  git -C "$1" rebase --onto "$2" "$old" ||
    fail "Solve the conflicts in $1, continue with \`git rebase --continue\`, then run this again"
  echo "$1 is based on $2 now. The state from before has the tag before-$version."
}

for repo in "$PWD" "$web"; do
  [[ -z $(git -C "$repo" status --porcelain) ]] || fail "Commit or remove the changes in $repo first"
done

fetch "$PWD" "$version"
wanted=$(git show "$version:docker/DockerSettings.yaml" | sed -n 's/^vault_version: "\(.*\)"$/\1/p')
web_tag=$(git -C "$web" ls-remote --tags --refs --sort=-version:refname origin "refs/tags/$wanted+*" | sed -n '1s#.*refs/tags/##p')
[[ -n $web_tag ]] || fail "There is no web vault $wanted"
fetch "$web" "$web_tag" --depth=1

move "$PWD" "$version" '[0-9]*'
move "$web" "$web_tag" 'v*'
(cd "$web" && npm ci)
echo "Now run release/check.sh"
