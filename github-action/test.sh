#!/usr/bin/env bash
# Tests of fetch.sh and of the GitLab template, without a server and without network.
# vwsm, curl and uname are small scripts on the PATH.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/values" "$work/temp"

failures=0
check() {
  local what=$1
  shift
  if "$@"; then
    echo "ok    $what"
  else
    echo "FAIL  $what"
    failures=$((failures + 1))
  fi
}
not() { ! "$@"; }

# The fake vwsm prints the file of the id, and a line break as vwsm does
cat >"$work/bin/vwsm" <<'FAKE'
#!/bin/sh
[ "$1 $2" = "secret get" ] || exit 9
echo "$VWSM_SERVER ${VWSM_CA_FILE:-no-ca} $VWSM_STATE_DIR" >>"$FAKE_DIR/calls"
if [ ! -f "$FAKE_DIR/$3" ]; then
  printf 'half-of-a-VALUE'
  echo "Error: no secret" >&2
  exit 1
fi
cat "$FAKE_DIR/$3"
echo
FAKE
chmod +x "$work/bin/vwsm"

id1=11111111-1111-1111-1111-111111111111
id2=22222222-2222-2222-2222-222222222222
id3=33333333-3333-3333-3333-333333333333
id4=44444444-4444-4444-4444-444444444444
missing=99999999-9999-9999-9999-999999999999
# shellcheck disable=SC2016
printf '%s' ' p@ss "double" '\''single'\'' $HOME $(id) `id` \n \\ 100% %25 %0A a=b <<EOF ::set-env:: ; & é ' >"$work/values/$id1"
printf '%s\n\n%s\r\n%s\n' '-----BEGIN TEST KEY-----' 'second line' '-----END TEST KEY-----' >"$work/values/$id2"
printf '' >"$work/values/$id3"
printf 'a\000b' >"$work/values/$id4"

# run <lines of secrets>: the log and the exit code are in $work/log and $status
run() {
  : >"$work/env"
  : >"$work/log"
  : >"$work/values/calls"
  status=0
  env PATH="$work/bin:$PATH" FAKE_DIR="$work/values" RUNNER_TEMP="$work/temp" GITHUB_ENV="${env_file:-$work/env}" \
    INPUT_SERVER=https://vault.example.com INPUT_ACCESS_TOKEN=test-token INPUT_CA_FILE="${ca:-}" \
    INPUT_SECRETS="$1" bash "$here/fetch.sh" fetch >>"$work/log" 2>&1 || status=$?
}

# Reads $work/env as the runner does: NAME<<DELIMITER, the lines, DELIMITER. One file for each name
read_env() {
  rm -rf "$work/got"
  mkdir "$work/got"
  local line name="" delimiter="" value="" first=1
  while IFS= read -r line; do
    if [ -z "$name" ]; then
      [[ $line == *'<<'* ]] || return 1
      name=${line%%<<*}
      delimiter=${line#*<<}
      value=""
      first=1
    elif [ "$line" = "$delimiter" ]; then
      printf '%s' "$value" >"$work/got/$name"
      name=""
    else
      [ "$first" = 1 ] || value+=$'\n'
      value+=$line
      first=0
    fi
  done <"$work/env"
  [ -z "$name" ]
}

run "
  # a comment
  PASSWORD=$id1
	KEY_FILE = $id2  "
check "two secrets are read" test "$status" = 0
check "the file for GITHUB_ENV can be read" read_env
# The names are the ones of this test, so ls is enough
# shellcheck disable=SC2012
check "only the two names are written" test "$(ls "$work/got" | tr '\n' ' ')" = "KEY_FILE PASSWORD "
check "special characters arrive unchanged" cmp -s "$work/got/PASSWORD" "$work/values/$id1"
check "several lines arrive unchanged" cmp -s "$work/got/KEY_FILE" "$work/values/$id2"
check "a line is masked" grep -qx -- '::add-mask::-----BEGIN TEST KEY-----' "$work/log"
check "a line is masked without its carriage return" grep -qx '::add-mask::second line' "$work/log"
check "% is written as %25 in a mask" grep -qF '100%25 %2525 %250A' "$work/log"
check "no empty mask" not grep -qx '::add-mask::' "$work/log"
check "the value is only in mask lines" not grep -v '^::add-mask::' <(grep -E 'p@ss|second line' "$work/log")
check "vwsm gets the server and no CA file" grep -q '^https://vault.example.com no-ca ' "$work/values/calls"
check "one folder for the saved session" test "$(sort -u "$work/values/calls" | wc -l | tr -d ' ')" = 1
check "the folder of the saved session is gone" test -z "$(ls "$work/temp")"

ca=/etc/ssl/my-ca.pem
run "PASSWORD=$id1"
ca=""
check "vwsm gets the CA file" grep -q ' /etc/ssl/my-ca.pem ' "$work/values/calls"

# The log and GITHUB_ENV as one file show the order
env_file=$work/log
run "PASSWORD=$id1
KEY_FILE=$id2"
env_file=""
last_mask=$(grep -n '^::add-mask::' "$work/log" | tail -1 | cut -d: -f1 || true)
first_write=$(grep -n '<<vwsm_' "$work/log" | head -1 | cut -d: -f1 || true)
check "all masks come before the values are written" test "${last_mask:-999999}" -lt "${first_write:-0}"

for name in 1ABC 'A B' 'A-B' '' PATH path LD_PRELOAD Git_Dir https_proxy VWSM_ACCESS_TOKEN NODE_OPTIONS GITHUB_ENV; do
  run "$name=$id1"
  check "the name \"$name\" is refused" test "$status" != 0
  check "... before vwsm is called" test ! -s "$work/values/calls"
done

for lines in "PASSWORD" "PASSWORD=my-secret-name" "A=$id1
A=$id2" "" "# only a comment"; do
  run "$lines"
  check "refused: $(printf '%s' "$lines" | tr '\n' ' ')" test "$status" != 0
done

run "PASSWORD=$id1
OTHER=$missing"
check "a failing vwsm fails the step" test "$status" != 0
check "... nothing of its output is printed" not grep -q 'half-of-a-VALUE' "$work/log"
check "... no secret is written" test ! -s "$work/env"

run "EMPTY=$id3"
check "an empty value is refused" test "$status" != 0
check "... and not written" test ! -s "$work/env"

run "ZERO=$id4"
check "a zero byte is refused" test "$status" != 0

# An od which always gives the same bytes, so that the delimiter can be in a value
printf '#!/bin/sh\necho " 00000000000000000000000000000000"\n' >"$work/bin/od"
chmod +x "$work/bin/od"
printf 'before\nvwsm_00000000000000000000000000000000\nINJECTED=1\n' >"$work/values/$id4"
run "BAD=$id4"
check "a value with the delimiter is refused" test "$status" != 0
check "... and not written" test ! -s "$work/env"
rm "$work/bin/od"

# The names which vwsm refuses and the ones of fetch.sh
list_of_rust() {
  sed -n "/^const $1:/,/];/p" "$repo/vwsm/src/names.rs" | grep -o '"[A-Z0-9_]*"' | tr -d '"' | sort
}
list_of_script() {
  awk -v start="$1=\"" 'index($0, start) == 1 { on = 1; $0 = substr($0, length(start) + 1) }
    on { last = sub(/"$/, ""); print; if (last) exit }' "$here/fetch.sh" | tr ' ' '\n' | grep . | sort
}
check "the refused names are those of vwsm" diff <(list_of_rust DENIED) <(list_of_script denied)
check "the refused prefixes are those of vwsm" diff <(list_of_rust DENIED_PREFIXES) <(list_of_script denied_prefixes)
check "the refused ending is that of vwsm" grep -q '^const DENIED_SUFFIX: &str = "_PROXY";' "$repo/vwsm/src/names.rs"

# Install, with a fake release. $FAKE_SUM replaces the checksum
cat >"$work/bin/curl" <<'FAKE'
#!/bin/sh
while [ $# -gt 1 ]; do
  [ "$1" != --output ] || out=$2
  shift
done
case "$1" in
  */SHA256SUMS)
    sum=${FAKE_SUM:-$(printf 'program\n' | sha256sum | cut -d' ' -f1)}
    printf '%s  vwsm-linux-amd64\n%s  vwsm-linux-arm64\n' "$sum" "$sum" >"$out"
    ;;
  *) echo program >"$out" ;;
esac
FAKE
# The text is a script of its own, nothing of it expands here
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "$1" = -s ]; then echo "${FAKE_OS:-Linux}"; else echo "${FAKE_ARCH:-x86_64}"; fi\n' >"$work/bin/uname"
chmod +x "$work/bin/curl" "$work/bin/uname"

# install <version> [NAME=value...]
install() {
  local version=$1
  shift
  : >"$work/path"
  status=0
  env PATH="$work/bin:$PATH" RUNNER_TEMP="$work/temp" GITHUB_PATH="$work/path" INPUT_VERSION="$version" "$@" \
    bash "$here/fetch.sh" install >"$work/log" 2>&1 || status=$?
}

for arch in x86_64 aarch64; do
  install 0.2.0 FAKE_ARCH=$arch
  check "install on $arch" test "$status" = 0
  check "... vwsm is in the folder for the PATH" test -x "$(cat "$work/path")/vwsm"
done
for version in "" latest 0.2 '0.2.0/../x'; do
  install "$version"
  check "the version \"$version\" is refused" test "$status" != 0
done
install 0.2.0 FAKE_OS=Darwin
check "macOS is refused" test "$status" != 0
install 0.2.0 FAKE_ARCH=riscv64
check "another architecture is refused" test "$status" != 0
install 0.2.0 FAKE_SUM="$(printf '%064d' 0)"
check "a wrong checksum is refused" test "$status" != 0
check "... nothing is added to the PATH" test ! -s "$work/path"

# The shell part of the GitLab template, run with sh
sed -n '/^    - |$/,$p' "$repo/gitlab-ci/vwsm.gitlab-ci.yml" | sed -e 1d -e 's/^      //' >"$work/before_script.sh"
echo 'command -v vwsm' >>"$work/before_script.sh"
gitlab() {
  local version=$1
  shift
  status=0
  env PATH="$work/bin:$PATH" TMPDIR="$work/temp" VWSM_VERSION="$version" "$@" \
    sh -e "$work/before_script.sh" >"$work/log" 2>&1 || status=$?
}
gitlab 0.2.0
check "GitLab: install" test "$status" = 0
check "GitLab: vwsm is on the PATH" grep -q '/vwsm$' "$work/log"
gitlab latest
check "GitLab: \"latest\" is refused" test "$status" != 0
gitlab 0.2.0 FAKE_SUM="$(printf '%064d' 0)"
check "GitLab: a wrong checksum is refused" test "$status" != 0

echo
if [ "$failures" != 0 ]; then
  echo "$failures checks failed"
  exit 1
fi
echo "All checks passed"
