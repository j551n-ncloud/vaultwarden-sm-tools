#!/usr/bin/env bash
# The two steps of action.yml:
#   fetch.sh install  downloads vwsm, checks it and puts it on the PATH
#   fetch.sh fetch    reads the secrets and gives them to the following steps
# Never with set -x: the log must not show a value
set +xv
set -euo pipefail
LC_ALL=C

releases=https://github.com/j551n-ncloud/vaultwarden-sm-tools/releases/download

# The names which "vwsm run" refuses, from vwsm/src/names.rs. test.sh compares the two lists
denied="BASH_ENV ENV SHELLOPTS BASHOPTS PS0 PS1 PS2 PS4 PROMPT_COMMAND IFS PATH HOME SHELL ZDOTDIR
NODE_OPTIONS NODE_PATH JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS CURL_CA_BUNDLE REQUESTS_CA_BUNDLE
OPENSSL_CONF OPENSSL_MODULES EDITOR VISUAL SUDO_EDITOR PAGER MANPAGER SYSTEMD_PAGER LESSOPEN LESSCLOSE BROWSER
SUDO_ASKPASS RSYNC_RSH CVS_RSH MAKEFLAGS MAKEFILES MFLAGS GNUMAKEFLAGS GOFLAGS TAR_OPTIONS GCONV_PATH
GLIBC_TUNABLES FPATH MODULE_PATH BASH_LOADABLES_PATH LUA_INIT CLASSPATH PHPRC PHP_INI_SCAN_DIR R_PROFILE
R_PROFILE_USER DOTNET_STARTUP_HOOKS RUSTC_WRAPPER OPENSSL_ENGINES VIMINIT GVIMINIT EXINIT ANSIBLE_CONFIG
XDG_CONFIG_HOME CURL_HOME NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED"
denied_prefixes="LD_ DYLD_ PYTHON PERL RUBY GEM_ GIT_ SSH_ SSL_CERT_ VWSM_ NPM_CONFIG_"
denied_suffix=_PROXY
# GitHub does not let a step change these
github_prefixes="GITHUB_ RUNNER_"

state=""
trap '[ -z "$state" ] || rm -rf "$state"' EXIT

fail() {
  echo "::error::vwsm action: $*"
  exit 1
}

install_vwsm() {
  local version=${INPUT_VERSION:-} arch program dir expected actual
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
    fail 'the input "version" must be a version like 0.2.0. "latest" is not possible'
  [ "$(uname -s)" = Linux ] || fail "only Linux runners are supported"
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "only amd64 and arm64 runners are supported, this one is $(uname -m)" ;;
  esac
  program=vwsm-linux-$arch
  dir=$(mktemp -d "${RUNNER_TEMP:?}/vwsm.XXXXXX")

  local file
  for file in "$program" SHA256SUMS; do
    curl --fail --silent --show-error --location --proto '=https' --retry 3 \
      --output "$dir/$file" "$releases/vwsm-$version/$file" ||
      fail "could not download $file of the release vwsm-$version"
  done
  expected=$(awk -v file="$program" '$2 == file || $2 == "*" file { print $1 }' "$dir/SHA256SUMS")
  [[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "SHA256SUMS has no single checksum for $program"
  actual=$(sha256sum "$dir/$program")
  if [ "${actual%% *}" != "$expected" ]; then
    rm -rf "$dir"
    fail "the checksum of $program is wrong, vwsm is not installed"
  fi
  mv "$dir/$program" "$dir/vwsm"
  chmod 0755 "$dir/vwsm"
  echo "$dir" >>"${GITHUB_PATH:?}"
  echo "vwsm $version for $arch is installed, the checksum is correct"
}

# Without the spaces at both ends
trim() {
  local text=$1
  text=${text#"${text%%[![:space:]]*}"}
  printf '%s' "${text%"${text##*[![:space:]]}"}"
}

# $1 is the name, $2 the number of its line. An invalid name is not repeated, it could be a value
check_name() {
  local upper word
  [[ $1 =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] ||
    fail "line $2 of \"secrets\": the part before \"=\" is not a valid name for an environment variable"
  upper=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')
  for word in $denied; do
    [ "$upper" != "$word" ] || fail "line $2 of \"secrets\": the name $1 is not allowed"
  done
  for word in $denied_prefixes $github_prefixes; do
    [[ $upper != "$word"* ]] || fail "line $2 of \"secrets\": the name $1 is not allowed"
  done
  [[ $upper != *"$denied_suffix" ]] || fail "line $2 of \"secrets\": the name $1 is not allowed"
}

# Each line on its own, since the log is searched line by line. The runner reads %25 as %
mask() {
  local rest=${1//$'\r'/$'\n'}$'\n' line
  while [ -n "$rest" ]; do
    line=${rest%%$'\n'*}
    rest=${rest#*$'\n'}
    if [[ $line =~ [^[:space:]] ]]; then
      printf '::add-mask::%s\n' "${line//\%/%25}"
    fi
  done
}

fetch_secrets() {
  local uuid='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
  local line name id number=0 count=0 seen=" " i value delimiter block=""
  local names=() ids=()

  : "${GITHUB_ENV:?}"
  [ -n "${INPUT_SERVER:-}" ] || fail 'the input "server" is empty'
  [ -n "${INPUT_ACCESS_TOKEN:-}" ] ||
    fail 'the input "access-token" is empty. A pull request from a fork gets no secrets'

  # All lines first, so that a mistake costs no login
  while IFS= read -r line || [ -n "$line" ]; do
    number=$((number + 1))
    line=$(trim "$line")
    [[ -n $line && $line != '#'* ]] || continue
    [[ $line == *=* ]] || fail "line $number of \"secrets\" is not ENV_NAME=<id of the secret>"
    name=$(trim "${line%%=*}")
    id=$(trim "${line#*=}")
    check_name "$name" "$number"
    [[ $id =~ $uuid ]] || fail "line $number of \"secrets\": the part after \"=\" is not the id of a secret"
    [[ $seen != *" $name "* ]] || fail "line $number of \"secrets\": the name $name is there twice"
    seen="$seen$name "
    names[count]=$name
    ids[count]=$id
    count=$((count + 1))
  done <<<"${INPUT_SECRETS:-}"
  [ "$count" -gt 0 ] || fail 'the input "secrets" has no line. Use "install-only: true" to only install vwsm'

  command -v vwsm >/dev/null || fail "vwsm is not on the PATH"
  export VWSM_SERVER=$INPUT_SERVER VWSM_ACCESS_TOKEN=$INPUT_ACCESS_TOKEN
  [ -z "${INPUT_CA_FILE:-}" ] || export VWSM_CA_FILE=$INPUT_CA_FILE
  # One login for all secrets, and the saved session is gone after this step
  if [ -z "${VWSM_STATE_DIR:-}" ]; then
    state=$(mktemp -d "${RUNNER_TEMP:?}/vwsm-state.XXXXXX")
    export VWSM_STATE_DIR=$state
  fi

  for ((i = 0; i < count; i++)); do
    name=${names[i]}
    # The x keeps the line breaks at the end. A zero byte, which no variable can hold, becomes \001
    value=$(vwsm secret get "${ids[i]}" | tr '\000' '\001' && printf x) ||
      fail "could not read the secret for $name"
    value=${value%x}
    # vwsm adds one line break
    value=${value%$'\n'}
    [ -n "$value" ] || fail "the secret for $name is empty"
    [[ $value != *$'\001'* ]] || fail "the secret for $name has a byte which an environment variable cannot hold"
    mask "$value"
    delimiter=vwsm_$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#delimiter}" -eq 37 ] || fail "could not make a random delimiter"
    [[ $value != *"$delimiter"* ]] || fail "the secret for $name contains the delimiter, run the job again"
    block+="$name<<$delimiter"$'\n'"$value"$'\n'"$delimiter"$'\n'
  done

  # Only now, so that a failed step gives no secret to the following steps
  printf '%s' "$block" >>"$GITHUB_ENV"
  echo "Secrets for the following steps: ${names[*]}"
}

case "${1:-}" in
  install) install_vwsm ;;
  fetch) fetch_secrets ;;
  *) fail "use: fetch.sh install|fetch" ;;
esac
