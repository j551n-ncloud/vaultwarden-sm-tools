#!/usr/bin/env bash
# Runs all tests of our parts, or only those of the named ones: server, vwsm, ansible, web, browser. See README.md.
# The part databases only runs if it is named. It needs IMAGE and OFFICIAL.
set -uo pipefail

# This repository has vwsm and the browser tests. The others are next to it, and a relative setting starts here.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
tools=$PWD
web=$(cd "${WEB_VAULT_REPO:-../vaultwarden-web}" && pwd) || exit 1
ansible_repo=${ANSIBLE_REPO:-../vaultwarden-sm-ansible}
repo=$(cd "${SERVER_REPO:-../vaultwarden-sm}" && pwd) || exit 1
# Cargo works on the server from here on
cd "$repo" || exit 1
parts=" ${*:-server vwsm ansible web browser} "
server_target=${CARGO_TARGET_DIR:-$repo/target}
vwsm_target=${CARGO_TARGET_DIR:-$tools/vwsm/target}

wants() { [[ $parts == *" $1 "* ]]; }

for part in $parts; do
  case $part in
    server | vwsm | ansible | web | browser | databases) ;;
    *) echo "There is no part $part" >&2 && exit 1 ;;
  esac
done
if wants browser; then
  # They come last, so better find out now
  : "${PLAYWRIGHT_CORE:?is missing, see web-vault-tests/README.md}"
fi
if wants databases; then
  : "${IMAGE:?is missing, see release/README.md}" "${OFFICIAL:?is missing, see release/README.md}"
  : "${PLAYWRIGHT_CORE:?is missing, see web-vault-tests/README.md}"
fi
logs=$(mktemp -d) || exit 1
echo "Logs: $logs"

# Runs one check. Its output is only in the log.
check() {
  local name=$1 start=$SECONDS
  shift
  if "$@" >"$logs/$name.log" 2>&1; then
    echo "ok      $name ($((SECONDS - start)) s)"
  else
    echo "FAILED  $name, see $logs/$name.log"
    touch "$logs/failed"
  fi
}

server() {
  check server-format cargo fmt --all -- --check
  check server-tests cargo test --features sqlite
  check server-clippy cargo clippy --features sqlite --all-targets -- -D warnings
  # The other databases only have to compile, which works without their libraries
  local none=$server_target/no-libraries features
  mkdir -p "$none"
  for features in mysql postgresql sqlite,mysql,postgresql; do
    MYSQLCLIENT_LIB_DIR=$none MYSQLCLIENT_VERSION=8.4.0 PQ_LIB_DIR=$none \
      check "server-clippy-$features" cargo clippy --features "$features" -- -D warnings
  done
}

vwsm() {
  cd "$tools/vwsm" || return
  check vwsm-format cargo fmt -- --check
  check vwsm-clippy cargo clippy --all-targets -- -D warnings
  check vwsm-tests cargo test --lib --bins
}

# A server of its own with an empty database, only for these tests
end_to_end() {
  local folder=$logs/server port=8391 result=0 pid
  # A server which is left over would answer in place of the new one, and the tests would pass against it
  # A connection is enough, since what listens there may never answer
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "Port $port is in use, stop what listens there"
    return 1
  fi
  # In its own folder and without any other setting, so that it never uses the .env file or the database of a real one
  mkdir "$folder" && cd "$folder" || return
  env -i PATH=/usr/bin:/bin HOME="$folder" DATA_FOLDER="$folder" ROCKET_ADDRESS=127.0.0.1 ROCKET_PORT=$port \
    DOMAIN=http://127.0.0.1:$port WEB_VAULT_ENABLED=false SIGNUPS_ALLOWED=true ORG_EVENTS_ENABLED=true \
    ORG_GROUPS_ENABLED=true \
    LOGIN_RATELIMIT_MAX_BURST=1000 LOGIN_RATELIMIT_SECONDS=1 \
    SM_LOGIN_RATELIMIT_MAX_BURST=1000 SM_LOGIN_RATELIMIT_SECONDS=1 \
    UNAUTHENTICATED_RATELIMIT_MAX_BURST=1000 UNAUTHENTICATED_RATELIMIT_SECONDS=1 \
    "$server_target/debug/vaultwarden" >"$logs/server.log" 2>&1 &
  pid=$!
  if curl --silent --fail --max-time 5 --retry 50 --retry-delay 1 --retry-connrefused --output /dev/null "http://127.0.0.1:$port/alive"; then
    (cd "$tools/vwsm" && VWSM_TEST_SERVER=http://127.0.0.1:$port cargo test --test e2e -- --include-ignored) || result=1
  else
    echo "The server did not start, see $logs/server.log"
    result=1
  fi
  # It has to be the new server which answered
  kill "$pid" || result=1
  wait "$pid"
  if grep "panicked at" "$logs/server.log"; then result=1; fi
  return $result
}

ansible() {
  local python
  python=$(head -1 "$(command -v ansible-playbook)" | cut -c3-)
  cd "$tools" && cd "$ansible_repo" || return
  ANSIBLE_HOME=$logs/ansible ANSIBLE_LOCAL_TEMP=$logs/ansible/tmp check ansible-tests "$python" -B -m unittest discover -s tests
}

# The official project has errors of its own in other folders. With more than 2, the compiler itself failed.
web_types() {
  local output
  output=$(npx tsc --noEmit --pretty false --project apps/web/tsconfig.json)
  (($? <= 2)) && ! grep -E "secrets-manager|entity-events" <<<"$output"
}

web_vault() {
  cd "$web" || return
  # These rules complain about classes of the official project
  local rules='{"tailwindcss/no-custom-classname":"off","tailwindcss/enforces-negative-arbitrary-values":"off","tailwindcss/enforces-shorthand":"off","tailwindcss/no-contradicting-classname":"off"}'
  local history=app/dirt/event-logs/components/entity-events
  check web-format npx prettier --check apps/web/src/app/secrets-manager "apps/web/src/$history" \
    apps/web/src/locales/{en,de}/messages.json
  check web-lint npx eslint --rule "$rules" apps/web/src/app/secrets-manager "apps/web/src/$history"
  check web-types web_types
  check web-tests npx jest -c apps/web/jest.config.js --maxWorkers=4 app/secrets-manager app/layouts/user-layout "$history"
}

build_web_vault() { (cd "$web/apps/web" && npm run dist:oss:selfhost); }

# Two servers at the same time, each with one half of the files
browser() {
  local files=("$tools"/web-vault-tests/*.test.mjs) half part
  half=$(((${#files[@]} + 1) / 2))
  export VAULTWARDEN=$server_target/debug/vaultwarden VWSM=$vwsm_target/debug/vwsm WEB_VAULT_FOLDER=$web/apps/web/build
  local pids=() pid
  for part in 1 2; do
    PORT=839$((part + 2)) WORK=$logs/browser-$part check "browser-tests-$part" node "$tools/web-vault-tests/run.mjs" \
      --test-concurrency=3 "${files[@]:(part - 1) * half:half}" &
    pids+=($!)
  done
  # One which ends too early leaves no mark of its own
  for pid in "${pids[@]}"; do wait "$pid" || touch "$logs/failed"; done
  # The file which the ones above leave out
  ORG_GROUPS_ENABLED=false PORT=8393 WORK=$logs/browser-no-groups check browser-tests-without-groups \
    node "$tools/web-vault-tests/run.mjs" "$tools/web-vault-tests/without-groups.mjs"
}

# In a shell of its own, since the parts change the folder. A part can also fail before its first check.
part() {
  ("$@") && return
  touch "$logs/failed"
  return 1
}
build_vwsm() { cd "$tools/vwsm" && cargo build; }

# Our image with MySQL, MariaDB and PostgreSQL. It has its own server and web vault.
databases() {
  SERVER_REPO=$repo VWSM=${VWSM:-$vwsm_target/debug/vwsm} check databases node --test "$tools/release/databases.mjs"
}

# What needs much memory runs one after the other
(
  if wants server; then part server; fi
  if wants vwsm; then part vwsm; fi
  if wants vwsm || wants browser; then check build-server cargo build --features sqlite; fi
  if wants vwsm || wants browser || wants databases; then check build-vwsm part build_vwsm; fi
  if wants vwsm; then check vwsm-end-to-end part end_to_end; fi
) &
in_turn=$!
if wants ansible; then part ansible; fi
if wants web; then part web_vault; fi
wait "$in_turn" || touch "$logs/failed"
if wants browser; then
  check build-web-vault build_web_vault
  browser
fi
if wants databases; then part databases; fi

[[ ! -e $logs/failed ]] && echo "All checks passed"
