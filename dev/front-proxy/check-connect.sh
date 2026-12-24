#!/usr/bin/env bash
# TASK-97: 前段・模擬の上流・通知の受け口を一括で起動し、疎通と転送ヘッダを確かめて停止する（手で流す）。
# 使い方: check-connect.sh [<nginx の実行ファイルの絶対パス>]（省略時は PATH の nginx）
# 終了コード: 0 = 全て期待どおり、1 = 期待に反する結果、2 = 誤用・環境や起動の失敗（判定不能。合格にしない）。
# 出力は確認の名前と件数だけ（証明書の内容と作業ディレクトリのパスを出さない）。
# 成功は手元の loopback の観測〔モック〕で、安全の確認でも spec の確定でもない（CG-2・ACPT-7）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../scripts/lib.sh
source "${DIR}/../../scripts/lib.sh"

die() {
  echo "error: $*" >&2
  exit 2
}

[ "$#" -le 1 ] || die "usage: check-connect.sh [<absolute path to nginx>]"
require_cmd curl || exit 2
require_cmd openssl || exit 2
require_cmd mktemp || exit 2
if [ "$#" -eq 1 ]; then
  ngx="$1"
  case "${ngx}" in
    /*) ;;
    *) die "nginx path must be absolute" ;;
  esac
else
  ngx="$(command -v nginx)" || die "nginx not found on PATH (see README.md)"
fi
{ [ -f "${ngx}" ] && [ -x "${ngx}" ]; } || die "nginx is not an executable file"

work=""
stub_pid=""
front_pid=""
notice_pid=""

stop() { # <pid>。自分が起動した子だけを止める
  [ -n "$1" ] || return 0
  kill "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
cleanup() {
  local rc=$?
  trap - EXIT
  trap '' INT TERM
  stop "${front_pid}"
  stop "${stub_pid}"
  stop "${notice_pid}"
  [ -z "${work}" ] || rm -rf -- "${work}"
  exit "${rc}"
}
trap cleanup EXIT
trap 'exit 2' INT TERM

work="$(mktemp -d)" || die "mktemp failed"
for conf in nginx.conf upstream-stub.conf notice-receiver.conf; do
  ln -s "${DIR}/${conf}" "${work}/${conf}" || die "cannot link ${conf}"
done
mkdir "${work}/notice-capath" || die "cannot create notice-capath"
"${DIR}/gen-test-certs.sh" "${work}" >"${work}/certs.log" 2>&1 || die "gen-test-certs.sh failed"

# start <conf> <pid-file>: 起動して子の PID を started_pid に置く。
# ポートの応答ではなく pid ファイルの中身で判定する（別の実行の待ち受けを合格にしない）。
start() {
  local conf="$1" pid_file="$2" i content
  "${ngx}" -e stderr -t -q -p "${work}" -c "${conf}" >"${work}/${conf}.log" 2>&1 ||
    die "nginx configuration test failed: ${conf}"
  "${ngx}" -e stderr -p "${work}" -c "${conf}" >>"${work}/${conf}.log" 2>&1 &
  started_pid=$!
  case "${conf}" in
    nginx.conf) front_pid="${started_pid}" ;;
    upstream-stub.conf) stub_pid="${started_pid}" ;;
    *) notice_pid="${started_pid}" ;;
  esac
  # 約 5 秒の上限は確認用の仮の値
  for ((i = 0; i < 50; i++)); do
    kill -0 "${started_pid}" 2>/dev/null || break
    content=""
    if [ -f "${work}/${pid_file}" ]; then content="$(cat "${work}/${pid_file}" 2>/dev/null)" || content=""; fi
    [ "${content}" != "${started_pid}" ] || return 0
    sleep 0.1
  done
  die "nginx did not start: ${conf} (is a port already in use?)"
}
start upstream-stub.conf stub-nginx.pid
start nginx.conf nginx.pid
start notice-receiver.conf notice-nginx.pid

total=0
bad=0
check() { # <名前> <期待> <実際>
  total=$((total + 1))
  if [ "$2" = "$3" ]; then
    echo "ok          $1"
  else
    bad=$((bad + 1))
    echo "UNEXPECTED  $1"
  fi
}

# 検証は外さない（-k を使わない）。-v は証明書の内容を出すため使わない
c() { curl -q --silent --noproxy '*' --max-time 5 "$@"; }
front_url="https://auth.example.test:18443/connect"
# front <curl の追加の引数...>: 本文を body、ヘッダを headers に置き、状態コード（失敗は exit=N）を status に置く
front() {
  local rc=0
  : >"${work}/body"
  : >"${work}/headers"
  status="$(c --cacert "${work}/ca.crt" --resolve auth.example.test:18443:127.0.0.1 \
    -D "${work}/headers" -o "${work}/body" -w '%{http_code}' "$@" "${front_url}")" || rc=$?
  [ "${rc}" -eq 0 ] || status="exit=${rc}"
}
line() { # <名前> <本文の行>。同じ行がちょうど 1 つ
  check "$1" 1 "$(grep -cFx -- "$2" "${work}/body" || true)"
}
header() { # <名前> <ヘッダ名> <値>。同名が 1 行で値が一致
  local all same
  tr -d '\r' <"${work}/headers" >"${work}/headers.lf"
  all="$(grep -ci -- "^$2:" "${work}/headers.lf" || true)"
  # 大小文字を無視するのはヘッダ名だけ。値は区別する（Cookie の __Host- 接頭辞などの変質を見逃さない）
  same="$(grep -i -- "^$2:" "${work}/headers.lf" | cut -d: -f2- | grep -cFx -- " $3" || true)"
  check "$1" "1 1" "${all} ${same}"
}
hsts="max-age=63072000; includeSubDomains"

front
check "01 https through the front proxy returns 200" 200 "${status}"

rc=0
c --resolve auth.example.test:18443:127.0.0.1 -o /dev/null "${front_url}" 2>/dev/null || rc=$?
check "02 https without the test CA fails verification" 60 "${rc}"

front -H 'X-Forwarded-For: 203.0.113.9'
line "03 upstream peer is the front proxy address" "peer=127.0.0.2"
line "03 forged X-Forwarded-For is not adopted" "client=127.0.0.1"
line "03 X-Forwarded-For order" "xff=[203.0.113.9, 127.0.0.1, 198.51.100.1]"

front -H 'X-Forwarded-Proto: http'
line "04 forged X-Forwarded-Proto is overwritten" "proto=[https]"

front -H 'Origin: https://auth.example.test:18443' -H 'Sec-Fetch-Site: same-origin' \
  -H 'Cookie: __Host-stub=dummy'
line "05 Host is passed through" "host=[auth.example.test:18443]"
line "05 Origin is passed through" "origin=[https://auth.example.test:18443]"
line "05 Sec-Fetch-Site is passed through" "sec-fetch-site=[same-origin]"
line "05 Cookie reaches the upstream" "cookie=present"

# 別 origin の実際の値も書き換えずに渡る（ブラウザの確かめでは no-referrer のため null になる）
for spec in "https://rp.example.test:18091 same-site" "http://127.0.0.1:18090 cross-site"; do
  read -r from site <<<"${spec}"
  front -H "Origin: ${from}" -H "Sec-Fetch-Site: ${site}"
  line "05 ${site} Origin is passed through" "origin=[${from}]"
done

header "06 Set-Cookie is unchanged" Set-Cookie "__Host-stub=dummy; Path=/; Secure; HttpOnly; SameSite=Lax"
header "06 Content-Security-Policy is unchanged" Content-Security-Policy \
  "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
header "06 Vary is unchanged" Vary "Origin"
header "06 Cache-Control is a single no-store" Cache-Control "no-store"
header "06 HSTS is a single line" Strict-Transport-Security "${hsts}"

: >"${work}/body"
status="$(c -H 'X-Forwarded-For: 203.0.113.9' -o "${work}/body" -w '%{http_code}' \
  http://127.0.0.1:18081/connect)" || status="failed"
check "07 direct request to the stub returns 200" 200 "${status}"
line "07 direct peer is outside the allow list" "peer=127.0.0.1"
line "07 forwarded header from outside the allow list is ignored" "client=127.0.0.1"

got="$(c --resolve auth.example.test:18080:127.0.0.1 -o /dev/null -w '%{http_code} %{redirect_url}' \
  http://auth.example.test:18080/connect)" || got="failed"
check "08 http is redirected to https" "301 ${front_url}" "${got}"

front -H 'Host: other.example.test'
check "09 unexpected Host is rejected" 421 "${status}"

# 送り手の設定の相対パスは作業ディレクトリが基準
for spec in "18444 204 0" "18445 000 60" "18446 000 60"; do
  read -r port want_code want_rc <<<"${spec}"
  rc=0
  code="$(cd "${work}" && curl -q -K "${DIR}/notice-sender.curlrc" -o /dev/null -w '%{http_code}' \
    --resolve "rp.example.test:${port}:127.0.0.1" -d test=1 \
    "https://rp.example.test:${port}/notice" 2>/dev/null)" || rc=$?
  check "10 notice to port ${port}" "${want_code} ${want_rc}" "${code} ${rc}"
done
stop "${notice_pid}"
notice_pid=""
check "10 receiver logged only the accepted notice" '18444 POST "/notice" 204' \
  "$(cat "${work}/notice-access.log" 2>/dev/null || true)"

stop "${stub_pid}"
stub_pid=""
front
check "11 upstream down returns 502" 502 "${status}"
header "11 502 has a single no-store" Cache-Control "no-store"
header "11 502 has a single HSTS" Strict-Transport-Security "${hsts}"

echo "check-connect: ${total} checks, ${bad} unexpected"
[ "${bad}" -eq 0 ] || exit 1
