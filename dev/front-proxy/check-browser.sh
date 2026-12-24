#!/usr/bin/env bash
# TASK-97: 前段を通した Cookie・Origin・HSTS の振る舞いを headless の Chromium で確かめて停止する（手で流す）。
# 使い方: check-browser.sh <nginx> <chrome の実体> <certutil>（全て絶対パス）
# 終了コード: 0 = 全て期待どおり、1 = 期待に反する結果、2 = 誤用・道具なし・起動の失敗・観測なし（合格にしない）。
# 出力は確認の名前・件数・試行回数だけ（証明書の内容・パス・Chromium の標準エラーを出さない）。
# 試験用の CA は作業ディレクトリの中の HOME にだけ入れ、検証やサンドボックスを外す引数は使わない（DPOL-30）。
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

[ "$#" -eq 3 ] || die "usage: check-browser.sh <nginx> <chrome> <certutil> (absolute paths)"
for tool in "$@"; do
  case "${tool}" in
    /*) ;;
    *) die "tool paths must be absolute" ;;
  esac
  { [ -f "${tool}" ] && [ -x "${tool}" ]; } || die "a tool path is not an executable file"
done
ngx="$1"
chrome="$2"
certutil="$3"
require_cmd curl || exit 2
require_cmd openssl || exit 2
require_cmd mktemp || exit 2
require_cmd timeout || exit 2

work=""
pids=""

cleanup() {
  local rc=$? pid i
  trap - EXIT
  trap '' INT TERM
  for pid in ${pids}; do # 自分が起動した子だけを止める
    kill "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
  done
  if [ -n "${work}" ]; then
    # Chromium の子が終了の直後に書くことがあるので、少し待って消し直す
    for ((i = 0; i < 20; i++)); do
      rm -rf -- "${work}" 2>/dev/null && break
      sleep 0.2
    done
    [ ! -e "${work}" ] || echo "warning: working directory was not removed" >&2
  fi
  exit "${rc}"
}
trap cleanup EXIT
trap 'exit 2' INT TERM

work="$(mktemp -d)" || die "mktemp failed"
for conf in nginx.conf upstream-stub.conf cross-site-stub.conf; do
  ln -s "${DIR}/${conf}" "${work}/${conf}" || die "cannot link ${conf}"
done
"${DIR}/gen-test-certs.sh" "${work}" >"${work}/certs.log" 2>&1 || die "gen-test-certs.sh failed"

# 信頼ストア（NSS）を作業ディレクトリの HOME に作る。利用者の HOME と OS の置き場には触れない
make_home() { # <HOME のパス>
  mkdir -p "$1/.pki/nssdb" || die "cannot create a temporary HOME"
  "${certutil}" -d "sql:$1/.pki/nssdb" -N --empty-password >/dev/null 2>&1 || die "certutil -N failed"
}
make_home "${work}/home-ca"
make_home "${work}/home-noca"
"${certutil}" -d "sql:${work}/home-ca/.pki/nssdb" -A -t C,, -n front-ca -i "${work}/ca.crt" \
  >/dev/null 2>&1 || die "certutil -A failed"

# 起動の判定は pid ファイルの中身（別の実行の待ち受けを合格にしない）
start() { # <conf> <pid-file>
  local conf="$1" pid_file="$2" i content pid
  "${ngx}" -e stderr -t -q -p "${work}" -c "${conf}" >"${work}/${conf}.log" 2>&1 ||
    die "nginx configuration test failed: ${conf}"
  "${ngx}" -e stderr -p "${work}" -c "${conf}" >>"${work}/${conf}.log" 2>&1 &
  pid=$!
  pids="${pid} ${pids}"
  # 約 5 秒の上限は確認用の仮の値
  for ((i = 0; i < 50; i++)); do
    kill -0 "${pid}" 2>/dev/null || break
    content=""
    if [ -f "${work}/${pid_file}" ]; then content="$(cat "${work}/${pid_file}" 2>/dev/null)" || content=""; fi
    [ "${content}" != "${pid}" ] || return 0
    sleep 0.1
  done
  die "nginx did not start: ${conf} (is a port already in use?)"
}
start upstream-stub.conf stub-nginx.pid
start nginx.conf nginx.pid
start cross-site-stub.conf cross-nginx.pid

# 試行回数の上限と 1 回の打ち切りは仮の値
readonly MAX_TRIES=3
readonly LIMIT_SECONDS=30
https_url="https://auth.example.test:18443/connect"
http_url="http://auth.example.test:18080/connect"
profiles=0

new_profile() {
  profiles=$((profiles + 1))
  profile="${work}/profile-${profiles}"
}
# browse <HOME> <URL> [<期待する失敗の名前>]: profile を使って 1 回開き、DOM を dom、標準エラーを err に置く。
# 戻り値 0 = 観測あり（模擬の上流の本文か、指定した失敗の名前）、1 = 観測なし。
# 読み込みに失敗すると DOM は空で、失敗の名前は標準エラーに出る
# 環境のプロキシ設定は使わない（要求を loopback の外に出さない）
browse() {
  timeout -k 5 "${LIMIT_SECONDS}" env -u XDG_CONFIG_HOME -u XDG_CACHE_HOME -u XDG_DATA_HOME \
    HOME="$1" "${chrome}" --headless=new --user-data-dir="${profile}" --no-first-run \
    --disable-background-networking --no-proxy-server --host-resolver-rules="MAP *.example.test 127.0.0.1" \
    --dump-dom "$2" >"${work}/dom" 2>"${work}/err" </dev/null || true
  grep -q 'peer=' "${work}/dom" && return 0
  [ -n "${3:-}" ] && grep -q -- "$3" "${work}/dom" "${work}/err"
}
# observe <browse の引数...>: 観測が空のときだけ新しいプロファイルでやり直す。試行回数を tries に置く
observe() {
  for ((tries = 1; tries <= MAX_TRIES; tries++)); do
    new_profile
    if browse "$@"; then return 0; fi
  done
  die "no observation after ${MAX_TRIES} tries"
}

total=0
bad=0
report() { # <名前> <0 = 期待どおり>
  total=$((total + 1))
  if [ "$2" -eq 0 ]; then
    echo "ok          $1 (tries=${tries})"
  else
    bad=$((bad + 1))
    echo "UNEXPECTED  $1 (tries=${tries})"
  fi
}
# 本文の先頭行は <pre> の開きタグの後ろに続くため、タグを落としてから行の完全一致で数える
body_has() { # <行>...
  local want
  sed 's/<[^>]*>/\n/g' "${work}/dom" >"${work}/lines"
  for want in "$@"; do
    grep -qFx -- "${want}" "${work}/lines" || return 1
  done
}
failed_with() { # <失敗の名前>。上流の本文が無く、その名前がある
  ! grep -q 'peer=' "${work}/dom" && grep -q -- "$1" "${work}/dom" "${work}/err"
}
log_count() { # <アクセスログの "メソッド パス" 状態>
  grep -cF -- "$1" "${work}/access.log" || true
}

# 応答ヘッダの確かめ（CSRF-28・31・32・51）。CSP・X-Frame-Options・nosniff・Referrer-Policy が
# それぞれ 1 行で値が一致すること。検証は外さない（-k を使わない）
headers_are() { # <URL> <form-action の値> <Referrer-Policy の値>
  local want name all same rc=0
  curl -q --silent --noproxy '*' --max-time 5 --cacert "${work}/ca.crt" \
    --resolve auth.example.test:18443:127.0.0.1 --resolve rp.example.test:18091:127.0.0.1 \
    -D "${work}/headers" -o /dev/null "$1" || die "cannot fetch response headers"
  tr -d '\r' <"${work}/headers" >"${work}/headers.lf"
  for want in \
    "Content-Security-Policy: default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action $2" \
    "X-Frame-Options: DENY" "X-Content-Type-Options: nosniff" "Referrer-Policy: $3"; do
    name="${want%%:*}"
    all="$(grep -ci -- "^${name}:" "${work}/headers.lf" || true)"
    same="$(grep -cFx -- "${want}" "${work}/headers.lf" || true)"
    [ "${all} ${same}" = "1 1" ] || rc=1
  done
  total=$((total + 1))
  if [ "${rc}" -eq 0 ]; then
    echo "ok          H headers $1"
  else
    bad=$((bad + 1))
    echo "UNEXPECTED  H headers $1"
  fi
}
auth="https://auth.example.test:18443"
headers_are "${auth}/connect" "'self'" no-referrer
headers_are "${auth}/" "'self'" no-referrer
headers_are "${auth}/browser/form" "'self'" same-origin
for path in form-bad-cookie submit.js seed-same seed-cross; do
  headers_are "${auth}/browser/${path}" "'self'" no-referrer
done
for origin in http://127.0.0.1:18090 https://rp.example.test:18091; do
  headers_are "${origin}/send" "${auth}" no-referrer
  headers_are "${origin}/submit.js" "'self'" no-referrer
  headers_are "${origin}/missing" "'self'" no-referrer
done

observe "${work}/home-ca" "${https_url}"
rc=0
body_has "proto=[https]" "client=127.0.0.1" || rc=1
report "B1 https with the test CA reaches the upstream" "${rc}"

observe "${work}/home-noca" "${https_url}" ERR_CERT_AUTHORITY_INVALID
rc=0
failed_with ERR_CERT_AUTHORITY_INVALID || rc=1
report "B2 https without the test CA fails verification" "${rc}"

# post <名前> <開くパス> <Origin> <Sec-Fetch-Site> <cookie>: form の自動送信の POST の結果を確かめる
# B4〜B6 の送信元は Referrer-Policy が no-referrer のため Origin は null（前段が消した場合の空と区別する）。
# 別 origin の実際の値を前段が通すことは check-connect.sh で確かめる
post() {
  local before rc=0
  before="$(log_count ' POST "/connect" 200 ')"
  observe "${work}/home-ca" "https://auth.example.test:18443$2"
  body_has "origin=[$3]" "sec-fetch-site=[$4]" "cookie=$5" || rc=1
  [ "$(log_count ' POST "/connect" 200 ')" -gt "${before}" ] || rc=1
  report "$1" "${rc}"
}
self="https://auth.example.test:18443"
post "B3 same-origin form POST sends Origin and the __Host- cookie" /browser/form \
  "${self}" same-origin present
post "B4 __Host- cookie with Domain is not stored" /browser/form-bad-cookie \
  null same-origin absent
post "B5 cross-site POST does not send the Lax cookie" /browser/seed-cross \
  null cross-site absent
# SameSite=Lax は同一サイトの別 origin を止めない。届き方の観測で、拒否の判定は Gate の側にある
post "B6 same-site POST from a sibling origin sends the cookie" /browser/seed-same \
  null same-site present

before="$(log_count ' GET "/connect" 301 ')"
observe "${work}/home-ca" "${http_url}"
rc=0
body_has "proto=[https]" || rc=1
[ "$(log_count ' GET "/connect" 301 ')" -gt "${before}" ] || rc=1
report "B7 http before HSTS is redirected to https by 301" "${rc}"

# B8 は「https を開いた後」の同じプロファイルが要る。やり直すときは覚えさせる操作から行う
observed=1
for ((tries = 1; tries <= MAX_TRIES; tries++)); do
  new_profile
  browse "${work}/home-ca" "${https_url}" || continue
  body_has "proto=[https]" || die "cannot prime the profile with https"
  before="$(log_count ' GET "/connect" 301 ')"
  if browse "${work}/home-ca" "${http_url}" ERR_SSL_PROTOCOL_ERROR; then
    observed=0
    break
  fi
done
[ "${observed}" -eq 0 ] || die "no observation after ${MAX_TRIES} tries"
rc=0
failed_with ERR_SSL_PROTOCOL_ERROR || rc=1
[ "$(log_count ' GET "/connect" 301 ')" -eq "${before}" ] || rc=1
report "B8 http after HSTS becomes https on the plaintext port and fails" "${rc}"

echo "check-browser: ${total} checks, ${bad} unexpected"
[ "${bad}" -eq 0 ] || exit 1
