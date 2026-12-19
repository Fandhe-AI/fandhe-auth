#!/usr/bin/env bash
# jsonwebtoken の暗号 backend の feature が `aws_lc_rs` だけであることを `cargo tree -e features` で検査する（TASK-669 (1/4)・DPOL-17）。
# 呼び出し元: `make jwt-features`。`make lint`・CI へはまだ結線しない（TASK-669 4/4）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
#
# 規則（どれも Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）。名前は完全一致。`jsonwebtoken` の package の節ごとに判定する:
#   F1  節の feature に `rust_crypto` がある（`rsa` を引く道。DPOL-17 の本体）。
#   F1x feature の節（`jsonwebtoken feature "rust_crypto"`）が 1 つでもある（F1 の二重の守り）。
#   F2  節の feature に `aws_lc_rs` が無い（backend が `aws_lc_rs` でない。古い版も安全側で違反）。
#   F3  節の feature に JWTF_ALLOWED の外のものがある（`rust_crypto` は F1 で数える）。
# 走査 A（本番メンバーの normal・build・既定 feature + PROD_FEATURES）だけが合否。B（全 feature）・C（試験専用メンバーを含む）・
# D（C に dev の辺を加える）は参考の警告。本番の木に jsonwebtoken が 0 件なら合格だが、DPOL-17 を満たしたとは言わない。
# 毎回、先に合成の木と偽 crate の自己試験（T1-T13・Q1-Q4）を流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は crate 名・版・feature 名・件数・規則名だけ（cargo の生の出力は絶対パスを含むため出さない）。
# 限界: 別 workspace の crates/trial-deps/fuzz・組込み先の最終バイナリ・名前を変えた fork は対象外。発見的な検査で TASK-83 の代わりにならない。
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./check-openssl-vendored.sh
source "${DIR}/check-openssl-vendored.sh"

JWTF_ALLOWED=(aws_lc_rs use_pem default)

# judge_jwtf <木>: `--prefix depth --format '{p}|{f}'` の木から、jsonwebtoken の節ごとに `NODE <名> <版>` と違反
# （`<規則> <名> <版> <feature>`。F1x は版・feature が `-`）を出す。木が壊れていれば終了コード 2。
judge_jwtf() {
  if [ "${#JWTF_ALLOWED[@]}" -eq 0 ]; then
    log "error: allowed feature table is empty; cannot inspect"
    return 2
  fi
  printf '%s\n' "$1" | awk -v ja="${JWTF_ALLOWED[*]}" '
    BEGIN { n = split(ja, A, " "); for (i = 1; i <= n; i++) OK[A[i]] = 1; prev = -1; bad = 0; nn = 0 }
    /^[ \t]*$/ { next }
    {
      if (!match($0, /^[0-9]+/)) { bad = 1; exit }
      d = substr($0, 1, RLENGTH) + 0
      rest = substr($0, RLENGTH + 1)
      if (d > prev + 1) { bad = 1; exit }
      prev = d
      if (rest ~ /^[^ ]+ feature "/) {
        split(rest, F, " ")
        if (F[1] == "jsonwebtoken") {
          f = rest; sub(/^[^ ]+ feature "/, "", f); sub(/".*$/, "", f)
          if (f == "rust_crypto") X = 1
        }
        next
      }
      if (!match(rest, /\|[^|]*$/)) { bad = 1; exit }
      left = substr(rest, 1, RSTART - 1); feat = substr(rest, RSTART + 1)
      while (sub(/ \(\*\)$/, "", feat) || sub(/ \(proc-macro\)$/, "", feat)) { }
      while (sub(/ \(\*\)$/, "", left) || sub(/ \(proc-macro\)$/, "", left)) { }
      if (!match(left, /^[^ ]+ v[^ ]+/)) { bad = 1; exit }
      split(left, L, " ")
      if (L[1] != "jsonwebtoken") next
      id = left "|" feat; gsub(/ /, "_", id)
      if (id in seen) next
      seen[id] = 1; ids[++nn] = id; ver[id] = L[2]; feats[id] = feat
    }
    END {
      if (bad || prev < 0) exit 2
      if (X) print "F1x jsonwebtoken - -"
      for (k = 1; k <= nn; k++) {
        id = ids[k]; v = ver[id]
        print "NODE jsonwebtoken " v
        m = split(feats[id], G, ","); has = 0
        for (g = 1; g <= m; g++) {
          if (G[g] == "") continue
          if (G[g] == "aws_lc_rs") has = 1
          if (G[g] == "rust_crypto") print "F1 jsonwebtoken " v " rust_crypto"
          else if (!(G[g] in OK)) print "F3 jsonwebtoken " v " " G[g]
        }
        if (!has) print "F2 jsonwebtoken " v " -"
      }
    }' | sort -u
}

# jf_tree <dir> <locked|offline> <辺の種類> [追加引数...]: 深さ付きの木を stdout に返す。失敗は 2（原因の分類名だけ出す）。
jf_tree() {
  local dir="$1" mode="$2" edges="$3" out flag="--offline" err="${WORK}/tree.err" kind="other"
  shift 3
  [ "${mode}" = "locked" ] && flag="--locked"
  if ! out="$({ { cd "${dir}" && cargo tree "${flag}" -e "${edges}" --target all --prefix depth --format '{p}|{f}' "$@"; } 2>"${err}"; } 2>/dev/null)"; then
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

# run_judge <木>: JALL に判定の全行、JOUT に違反の行（NODE を除く）、JRC に終了コードを入れる。
run_judge() {
  JRC=0
  JALL="$(judge_jwtf "$1" 2>/dev/null)" || JRC=$?
  JOUT="$(printf '%s\n' "${JALL}" | grep -v '^NODE ' || true)"
}

# count_lines <本文>: 空でない行数。
count_lines() {
  local n=0
  [ -n "$1" ] && n="$(printf '%s\n' "$1" | grep -c .)"
  echo "${n}"
}

# jexpect <id> <木> <期待の終了コード> [期待する違反の行...]: 違反の集合が期待と違えば 1 で止める。
jexpect() {
  local id="$1" tree="$2" rc="$3" want got
  shift 3
  run_judge "${tree}"
  want="$(if [ "$#" -gt 0 ]; then printf '%s\n' "$@" | sort -u; fi)"
  got="$(printf '%s\n' "${JOUT}" | sort -u | grep . || true)"
  if [ "${JRC}" -ne "${rc}" ] || { [ "${rc}" -eq 0 ] && [ "${got}" != "${want}" ]; }; then
    log "FAIL selftest ${id}: rc=${JRC} violations=$(count_lines "${got}") (expected rc=${rc} violations=$(count_lines "${want}"))"
    exit 1
  fi
}

selftest() {
  local f="${WORK}/fx" t u="jsonwebtoken v12.0.0 (/x/y)"
  if ! mkdir -p "${f}" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi
  local R='0m v0.1.0 (/x)|'$'\n'

  # T: 合成の木
  jexpect T1 "${R}1${u}|aws_lc_rs" 0
  jexpect T2 "${R}1${u}|aws_lc_rs,use_pem" 0
  jexpect T2b "${R}1${u}|aws_lc_rs,default,use_pem" 0
  jexpect T3 "${R}1${u}|rust_crypto" 0 "F1 jsonwebtoken v12.0.0 rust_crypto" "F2 jsonwebtoken v12.0.0 -"
  jexpect T4 "${R}1${u}|aws_lc_rs,rust_crypto" 0 "F1 jsonwebtoken v12.0.0 rust_crypto"
  jexpect T5 "${R}1${u}|" 0 "F2 jsonwebtoken v12.0.0 -"
  jexpect T6 "${R}1${u}|aws_lc_rs,foo" 0 "F3 jsonwebtoken v12.0.0 foo"
  jexpect T7 "${R}1${u}|aws_lc_rs"$'\n'"1jsonwebtoken v9.0.0 (/x/z)|" 0 "F2 jsonwebtoken v9.0.0 -"
  jexpect T8 "${R}1${u}|aws_lc_rs"$'\n'"1jsonwebtoken v12.0.0 (/x/z)|rust_crypto" 0 \
    "F1 jsonwebtoken v12.0.0 rust_crypto" "F2 jsonwebtoken v12.0.0 -"
  jexpect T9 "${R}1${u}|aws_lc_rs,use_pem"$'\n'"1other v1.0.0|"$'\n'"2${u}|aws_lc_rs,use_pem (*)" 0
  jexpect T10 "${R}1jsonwebtoken-ext v1.0.0 (/x/y)|rust_crypto"$'\n'"1xjsonwebtoken v1.0.0|" 0
  jexpect T11 "${R}1jsonwebtoken feature \"rust_crypto\""$'\n'"2${u}|aws_lc_rs" 0 "F1x jsonwebtoken - -"
  jexpect T12a $'0m v0.1.0 (/x)|\n2jsonwebtoken v12.0.0|aws_lc_rs' 2
  jexpect T12b $'0m v0.1.0 (/x)|\n1jsonwebtoken|aws_lc_rs' 2
  jexpect T12c "" 2
  # T13: 同じ package（名・版・来源）が別の feature 集合で再出現したら 2 回目の違反も拾う（DPOL-17）
  jexpect T13 "${R}1${u}|aws_lc_rs"$'\n'"1other v1.0.0|"$'\n'"2${u}|rust_crypto" 0 \
    "F1 jsonwebtoken v12.0.0 rust_crypto" "F2 jsonwebtoken v12.0.0 -"
  # T13: 同じ package（名・版・来源）が別の feature 集合で再出現したら 2 回目の違反も拾う（antigravity P1）
  jexpect T13 "${R}1${u}|aws_lc_rs"$'\n'"1other v1.0.0|"$'\n'"2${u}|rust_crypto" 0 \
    "F1 jsonwebtoken v12.0.0 rust_crypto" "F2 jsonwebtoken v12.0.0 -"

  # Q: 実際の cargo tree の出力の形（偽の jsonwebtoken。feature の定義は実物に倣う）
  mkpkg "${f}/aws-lc-rs" "aws-lc-rs" ""
  mkpkg "${f}/rsa" "rsa" ""
  mkpkg "${f}/jsonwebtoken" "jsonwebtoken" $'[features]\ndefault = ["use_pem"]\nuse_pem = []\naws_lc_rs = ["dep:aws-lc-rs"]\nrust_crypto = ["dep:rsa"]\n[dependencies]\naws-lc-rs = { path = "../aws-lc-rs", optional = true }\nrsa = { path = "../rsa", optional = true }'
  mkpkg "${f}/q1" "q1" $'[dependencies]\njsonwebtoken = { path = "../jsonwebtoken", default-features = false, features = ["aws_lc_rs"] }'
  t="$(jf_tree "${f}/q1" offline features,normal,build)" || exit 2
  jexpect Q1 "${t}" 0
  mkpkg "${f}/q2" "q2" $'[dependencies]\njsonwebtoken = { path = "../jsonwebtoken", default-features = false, features = ["rust_crypto"] }'
  t="$(jf_tree "${f}/q2" offline features,normal,build)" || exit 2
  jexpect Q2 "${t}" 0 "F1 jsonwebtoken v0.1.0 rust_crypto" "F1x jsonwebtoken - -" "F2 jsonwebtoken v0.1.0 -"
  mkpkg "${f}/q3" "q3" $'[dependencies]\njsonwebtoken = { path = "../jsonwebtoken", default-features = false, features = ["aws_lc_rs", "rust_crypto"] }'
  t="$(jf_tree "${f}/q3" offline features,normal,build)" || exit 2
  jexpect Q3 "${t}" 0 "F1 jsonwebtoken v0.1.0 rust_crypto" "F1x jsonwebtoken - -"
  mkpkg "${f}/q4" "q4" $'[dependencies]\njsonwebtoken = { path = "../jsonwebtoken" }'
  t="$(jf_tree "${f}/q4" offline features,normal,build)" || exit 2
  jexpect Q4 "${t}" 0 "F2 jsonwebtoken v0.1.0 -"

  log "selftest ok (T1-T13, Q1-Q4)"
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

# scan_info_jwtf <ラベル> <辺の種類> <追加引数...>: 参考の走査。失敗しても終了コードに影響させず件数だけ出す。
scan_info_jwtf() {
  local label="$1" edges="$2" t
  shift 2
  if t="$(jf_tree "${ROOT_DIR}" locked "${edges}" "$@")"; then
    run_judge "${t}"
    if [ "${JRC}" -ne 0 ]; then
      log "warn: scan ${label} (info, not gated) could not be judged; result not affected"
      return 0
    fi
    log "scan ${label} (info, not gated) jsonwebtoken nodes: $(count_lines "$(printf '%s\n' "${JALL}" | grep '^NODE ' || true)") violations: $(count_lines "${JOUT}")"
  else
    log "warn: scan ${label} (info, not gated) could not run; result not affected"
  fi
  return 0
}

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo awk mktemp mkdir rm grep sort dirname basename; do
    require_cmd "${c}" || exit 2
  done
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/jwt-features.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  selftest
  check_member_classification

  local tree nodes n
  build_feature_args "${PROD_FEATURES:-}"
  tree="$(jf_tree "${ROOT_DIR}" locked features,normal,build --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"})" || exit 2
  case "${tree}" in [0-9]*) ;; *)
    log "error: production tree is empty; cannot inspect"
    exit 2
    ;;
  esac
  run_judge "${tree}"
  if [ "${JRC}" -ne 0 ]; then
    log "error: cannot judge dependency tree; cannot inspect"
    exit 2
  fi
  nodes="$(count_lines "$(printf '%s\n' "${JALL}" | grep '^NODE ' || true)")"
  n="$(count_lines "${JOUT}")"
  log "scan A jsonwebtoken nodes: ${nodes} violations: ${n}"
  if [ "${n}" -ne 0 ]; then
    printf '%s\n' "${JOUT}" | while read -r rule name ver feat; do
      log "violation: ${rule} ${name} ${ver} ${feat}"
    done
    log "FAIL: jsonwebtoken backend is not aws_lc_rs only (DPOL-17)"
    exit 1
  fi
  scan_info_jwtf B features,normal,build --workspace --all-features "${EXCLUDE_ARGS[@]}"
  scan_info_jwtf C features,normal,build --workspace
  scan_info_jwtf D features,normal,build,dev --workspace
  if [ "${nodes}" -eq 0 ]; then
    log "ok: no jsonwebtoken in production tree (DPOL-17 precondition not met; not a satisfaction of DPOL-17)"
  else
    log "ok: jsonwebtoken backend is aws_lc_rs only in production tree (DPOL-17)"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
