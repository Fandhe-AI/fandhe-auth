#!/usr/bin/env bash
# openssl の逆依存の根が許可表の中だけであることを `cargo tree` で検査する（TASK-665 (2/6)・DPOL-10・DPOL-11）。
# 呼び出し元: `make ssl-roots`。CI へは `scripts/lint.sh`（`make lint`・lint ジョブ）から呼ばれる（TASK-665 5/6）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
#
# 規則（どれも Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）:
#   a) 「根」は直接の親: 本番の木で `openssl`・`openssl-sys` に辺を持つ package が許可表に完全一致すること。
#   b) 許可表は正確な名前（OPENSSL_PARENTS・OPENSSL_SYS_PARENTS）。接頭辞では許さない。空なら検査不能（2）。
#   c) `openssl-sys` も合否に入れる（`openssl` を経ない直接リンクで抜けさせない）。
#   d) 親は crates.io 由来に限る。path・git 等の来源の括弧が付く親は、表の名前でも `non-registry` の違反。
#   e) 範囲は check-openssl-vendored.sh の走査 A と同じ（試験専用メンバーを除く本番メンバー・normal と build・
#      既定 feature + PROD_FEATURES）。全 feature と全メンバーの走査は参考の警告。分類表は同スクリプトのものを使う。
# 毎回、先に合成の木と偽 crate の自己試験（J1-J10・K1-K7）を流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は crate 名・件数・理由名だけ（cargo の生の出力は絶対パスを含むため出さない）。
# 限界: dev の依存・別 workspace の crates/trial-deps/fuzz・組込み先の最終バイナリは対象外。名前と来源の表示に頼る
# 発見的な検査で、人のレビュー（TASK-83）の代わりにならない。
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./check-openssl-vendored.sh
source "${DIR}/check-openssl-vendored.sh"

# 出典: spec の 03-poc/ の Cargo.lock の実測（webauthn-rs 0.5 系）。比較用の alt と SAML 候補は DPOL-10 が除くため入れない。
OPENSSL_PARENTS=(webauthn-rs-core webauthn-attestation-ca)
OPENSSL_SYS_PARENTS=(openssl webauthn-rs-core webauthn-attestation-ca)

# judge_roots <木の本文>: `--prefix depth --format '{p}'` の木から、許可表に無い（または来源が crates.io でない）親を
# 1 行 `<対象> <親> <理由>` で出す。木が壊れていれば終了コード 2。
judge_roots() {
  if [ "${#OPENSSL_PARENTS[@]}" -eq 0 ] || [ "${#OPENSSL_SYS_PARENTS[@]}" -eq 0 ]; then
    log "error: allowed parent table is empty; cannot inspect"
    return 2
  fi
  printf '%s\n' "$1" | awk -v op="${OPENSSL_PARENTS[*]}" -v osp="${OPENSSL_SYS_PARENTS[*]}" '
    BEGIN {
      n = split(op, A, " "); for (i = 1; i <= n; i++) OK["openssl", A[i]] = 1
      n = split(osp, B, " "); for (i = 1; i <= n; i++) OK["openssl-sys", B[i]] = 1
      prev = -1
    }
    /^[ \t]*$/ { next }
    {
      if (!match($0, /^[0-9]+/)) exit 2
      d = substr($0, 1, RLENGTH) + 0
      rest = substr($0, RLENGTH + 1)
      if (!match(rest, /^[^ ]+ v[^ ]+/)) exit 2
      split(rest, F, " ")
      nm = F[1]
      tail = substr(rest, RLENGTH + 1)
      while (sub(/ \(\*\)$/, "", tail) || sub(/ \(proc-macro\)$/, "", tail)) { }
      if (d > prev + 1) exit 2
      names[d] = nm; nr[d] = (tail != ""); prev = d
      if (nm == "openssl" || nm == "openssl-sys") {
        if (d == 0) exit 2
        p = names[d - 1]; reason = ""
        if (!((nm, p) in OK)) reason = "not-allowed"
        else if (nr[d - 1]) reason = "non-registry"
        if (reason != "") print nm, p, reason
      }
    }
    END { if (prev < 0) exit 2 }'
}

# depth_tree <dir> <locked|offline> [追加引数...]: 深さ付きの木を stdout に返す。失敗は 2（原因の分類名だけ出す）。
depth_tree() {
  local dir="$1" mode="$2" out flag="--offline" err="${WORK}/tree.err" kind="other"
  shift 2
  [ "${mode}" = "locked" ] && flag="--locked"
  if ! out="$({ { cd "${dir}" && cargo tree "${flag}" -e normal,build --target all --prefix depth --format '{p}' "$@"; } 2>"${err}"; } 2>/dev/null)"; then
    if grep -qi 'lock file' "${err}" 2>/dev/null; then
      kind="lockfile"
    elif grep -qiE 'failed to (download|get|fetch)|network|registry|index' "${err}" 2>/dev/null; then
      kind="fetch"
    elif grep -qiE 'failed to (parse|load) manifest|could not find|no matching package' "${err}" 2>/dev/null; then
      kind="manifest"
    fi
    log "error: cargo tree failed (${dir##*/}, cause: ${kind}); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${out}"
}

# run_judge <木>: JOUT に違反の行、JRC に judge_roots の終了コードを入れる。
run_judge() {
  JRC=0
  JOUT="$(judge_roots "$1" 2>/dev/null)" || JRC=$?
}

# jexpect <id> <木> <期待の終了コード> <期待の件数>: 期待と違えば 1 で止める。
jexpect() {
  local n=0
  run_judge "$2"
  [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c .)"
  if [ "${JRC}" -ne "$3" ] || { [ "$3" -eq 0 ] && [ "${n}" -ne "$4" ]; }; then
    log "FAIL selftest $1: rc=${JRC} count=${n} (expected rc=$3 count=$4)"
    exit 1
  fi
}

# kcount <id> <木> <eq0|ge1|eqN>: 偽 crate の木の違反件数を確かめる。
kcount() {
  case "$3" in
    eq0 | ge1 | eq2) ;;
    *)
      log "error: unknown expectation '$3' in selftest $1; cannot inspect"
      exit 2
      ;;
  esac
  run_judge "$2"
  local n=0
  [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c .)"
  if [ "${JRC}" -ne 0 ] || { [ "$3" = eq0 ] && [ "${n}" -ne 0 ]; } || { [ "$3" = ge1 ] && [ "${n}" -lt 1 ]; } || { [ "$3" = eq2 ] && [ "${n}" -ne 2 ]; }; then
    log "FAIL selftest $1: rc=${JRC} count=${n} (expected $3)"
    exit 1
  fi
}

# mkws <dir> <名前> <追加本文> [<名前> <追加本文>...]: 本番・試験専用などの複数メンバーの偽 workspace。依存は ../../openssl を指す。
mkws() {
  local w="$1" m members="" nm extra
  shift
  if ! mkdir -p "${w}" 2>/dev/null; then
    log "error: cannot write fixture (ws); cannot inspect"
    exit 2
  fi
  while [ "$#" -gt 0 ]; do
    nm="$1"; extra="$2"; shift 2
    members="${members}\"${nm}\", "
    if ! mkdir -p "${w}/${nm}/src" 2>/dev/null ||
      ! printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n%s\n' "${nm}" "${extra}" 2>/dev/null >"${w}/${nm}/Cargo.toml" ||
      ! : 2>/dev/null >"${w}/${nm}/src/lib.rs"; then
      log "error: cannot write fixture (ws member); cannot inspect"
      exit 2
    fi
  done
  m="${members%, }"
  if ! printf '[workspace]\nresolver = "3"\nmembers = [%s]\n' "${m}" 2>/dev/null >"${w}/Cargo.toml"; then
    log "error: cannot write fixture (ws root); cannot inspect"
    exit 2
  fi
}

selftest() {
  local f="${WORK}/fx" t a tp="${TEST_ONLY_PKGS[0]}"
  local W='webauthn-rs-core v0.5.0' O='openssl v0.10.0' S='openssl-sys v0.9.0'
  if ! mkdir -p "${f}" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi

  # J: 合成の木（crates.io 由来の親は offline の偽 crate で作れないため、合格側はここで確かめる）
  jexpect J1 $'0m v0.1.0 (/x)\n1serde v1.0.0' 0 0
  jexpect J2 $'0m v0.1.0 (/x)\n1webauthn-rs v0.5.0\n2webauthn-rs-core v0.5.0\n3openssl v0.10.0' 0 0
  jexpect J3 $'0m v0.1.0 (/x)\n1openssl v0.10.0' 0 1
  jexpect J4 $'0m v0.1.0 (/x)\n1other v1.0.0\n2openssl v0.10.0' 0 1
  jexpect J5 $'0m v0.1.0 (/x)\n1webauthn-rs-core v0.5.0\n2helper v1.0.0\n3openssl v0.10.0' 0 1
  jexpect J6 $'0m v0.1.0 (/x)\n1webauthn-rs-core v0.5.0\n2openssl v0.10.0\n1other v1.0.0\n2openssl v0.10.0' 0 1
  jexpect J7a $'0m v0.1.0 (/x)\n1other v1.0.0\n2openssl-probe v0.1.0\n2openssl-macros v0.1.0\n2openssl-src v300.0.0' 0 0
  jexpect J7b $'0m v0.1.0 (/x)\n1webauthn-rs v0.5.0\n2openssl v0.10.0' 0 1
  jexpect J7c $'0m v0.1.0 (/x)\n1webauthn-rs-core-x v0.5.0\n2openssl v0.10.0' 0 1
  jexpect J8a "0m v0.1.0 (/x)"$'\n'"1${W} (/p/q)"$'\n'"2${O}" 0 1
  jexpect J8b "0m v0.1.0 (/x)"$'\n'"1${W} (https://example.invalid/r)"$'\n'"2${O}" 0 1
  jexpect J8c "0m v0.1.0 (/x)"$'\n'"1${W} (proc-macro)"$'\n'"2${O}"$'\n'"1${W} (*)" 0 0
  jexpect J9a "0m v0.1.0 (/x)"$'\n'"1${O}"$'\n'"2${S}"$'\n'"1webauthn-attestation-ca v0.5.0"$'\n'"2${S}" 0 1
  jexpect J9b "0m v0.1.0 (/x)"$'\n'"1other v1.0.0"$'\n'"2${S}" 0 1
  jexpect J10a $'0m v0.1.0 (/x)\nopenssl v0.10.0' 2 0
  jexpect J10b $'0m v0.1.0 (/x)\n1openssl' 2 0
  jexpect J10c $'0m v0.1.0 (/x)\n2openssl v0.10.0' 2 0
  jexpect J10d $'0openssl v0.10.0' 2 0

  # K: 実際の cargo tree の出力の形
  mkpkg "${f}/openssl" "openssl" ""
  mkpkg "${f}/webauthn-rs-core" "webauthn-rs-core" $'[dependencies]\nopenssl = { path = "../openssl" }'
  mkpkg "${f}/k1" "k1" $'[dependencies]\nopenssl = { path = "../openssl" }'
  t="$(depth_tree "${f}/k1" offline)" || exit 2
  kcount K1 "${t}" ge1
  mkpkg "${f}/k2" "k2" $'[build-dependencies]\nopenssl = { path = "../openssl" }'
  t="$(depth_tree "${f}/k2" offline)" || exit 2
  kcount K2 "${t}" ge1
  mkpkg "${f}/k3" "k3" $'[dev-dependencies]\nopenssl = { path = "../openssl" }'
  t="$(depth_tree "${f}/k3" offline)" || exit 2
  kcount K3 "${t}" eq0
  mkpkg "${f}/k4" "k4" $'[dependencies]\nwebauthn-rs-core = { path = "../webauthn-rs-core" }'
  t="$(depth_tree "${f}/k4" offline)" || exit 2
  kcount K4 "${t}" ge1

  mkws "${f}/k5" k5 $'[features]\nx = ["dep:openssl"]\n[dependencies]\nopenssl = { path = "../../openssl", optional = true }'
  build_feature_args ""
  t="$(depth_tree "${f}/k5" offline --workspace ${FA[@]+"${FA[@]}"})" || exit 2
  kcount K5a "${t}" eq0
  build_feature_args "k5/x"
  t="$(depth_tree "${f}/k5" offline --workspace ${FA[@]+"${FA[@]}"})" || exit 2
  kcount K5b "${t}" ge1

  mkws "${f}/k6" prod6 "" "${tp}" $'[dependencies]\nopenssl = { path = "../../openssl" }'
  a="$(depth_tree "${f}/k6" offline --workspace --exclude "${tp}")" || exit 2
  kcount K6a "${a}" eq0
  a="$(depth_tree "${f}/k6" offline --workspace)" || exit 2
  kcount K6b "${a}" ge1

  mkpkg "${f}/pa" "pa" $'[dependencies]\nopenssl = { path = "../openssl" }'
  mkpkg "${f}/pb" "pb" $'[dependencies]\nopenssl = { path = "../openssl" }'
  mkpkg "${f}/k7" "k7" $'[dependencies]\npa = { path = "../pa" }\npb = { path = "../pb" }'
  t="$(depth_tree "${f}/k7" offline)" || exit 2
  kcount K7 "${t}" eq2

  log "selftest ok (J1-J10, K1-K7)"
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

# scan_info <ラベル> <追加引数...>: 参考の走査。失敗しても終了コードに影響させず警告だけ出す。
scan_info_roots() {
  local label="$1" t n
  shift
  if t="$(depth_tree "${ROOT_DIR}" locked "$@")"; then
    run_judge "${t}"
    if [ "${JRC}" -ne 0 ]; then
      log "warn: scan ${label} (info, not gated) could not be judged; result not affected"
      return 0
    fi
    n=0
    [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c .)"
    log "scan ${label} (info, not gated) violations: ${n}"
    [ "${n}" -ne 0 ] && log "warn: openssl root outside allowed set in scan ${label}; confirm it is not a production dependency"
  else
    log "warn: scan ${label} (info, not gated) could not run; result not affected"
  fi
  return 0
}

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo awk mktemp mkdir rm grep dirname basename; do
    require_cmd "${c}" || exit 2
  done
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi
  # 偽 crate は repo の target/ の下に作る（/tmp の親の .cargo/config.toml を他人に置かれる道を避ける）。
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/openssl-roots.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  selftest
  check_member_classification

  local tree n_total=0 target n
  build_feature_args "${PROD_FEATURES:-}"
  tree="$(depth_tree "${ROOT_DIR}" locked --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"})" || exit 2
  case "${tree}" in [0-9]*) ;; *)
    log "error: production tree is empty; cannot inspect"
    exit 2
    ;;
  esac
  JRC=0
  JOUT="$(judge_roots "${tree}")" || JRC=$?
  if [ "${JRC}" -ne 0 ]; then
    log "error: cannot judge dependency tree; cannot inspect"
    exit 2
  fi
  for target in openssl openssl-sys; do
    n=0
    [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c "^${target} " || true)"
    log "scan A ${target}: ${n}"
    n_total=$((n_total + n))
  done
  if [ "${n_total}" -ne 0 ]; then
    printf '%s\n' "${JOUT}" | while read -r viol parent reason; do
      log "violation: ${viol} <- ${parent} (${reason})"
    done
    log "FAIL: openssl reverse dependency outside allowed roots (DPOL-10, DPOL-11)"
    exit 1
  fi
  scan_info_roots B --workspace --all-features "${EXCLUDE_ARGS[@]}"
  scan_info_roots C --workspace
  log "ok: openssl reverse dependency roots within allowed set (DPOL-10, DPOL-11)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
