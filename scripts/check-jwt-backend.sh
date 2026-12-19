#!/usr/bin/env bash
# JWT の署名・検証が aws-lc-rs か ring に限られることを `cargo tree` で検査する（TASK-665 (4/6)・DPOL-10・DPOL-11）。
# 呼び出し元: `make jwt-backend`。CI へは `scripts/lint.sh`（`make lint`・lint ジョブ）から呼ばれる（TASK-665 5/6）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
#
# 規則（どれも Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）。表は正確な名前の完全一致:
#   W1 JWT の crate（JWT_CRATES）で JWT_ALLOWED に無いものが本番の木にある。
#   W2 JWT の crate の下（推移閉包）に openssl 系（OPENSSL_LIKE）がある。
#   W3 JWT の crate の下に別の暗号 backend（ALT_BACKENDS）がある。範囲は JWT の crate の下に限る。
#   W4 JWT の crate の下に aws-lc-rs・ring が 1 つも無い。
#   W5 本番メンバーの直接の依存に OPENSSL_LIKE か ALT_BACKENDS がある（口の実装が JWT の crate を通さず直に使う道）。
# `(*)` で子を省かれた package は、辺の集合の推移閉包で扱う（祖先の列だけでは見落とす）。ノードは名前・版・来源で区別する。
# JWT の crate が 0 件でも合格（署名は口で受けている。DPOL-11）。範囲は ssl-roots の走査 A と同じで、B・C は参考の警告。
# feature の検査は DPOL-17・TASK-669 の担当で `scripts/check-jwt-features.sh`（`make jwt-features`）が持つ。毎回、先に自己試験（P1-P15・Q1-Q3）を流す。
# 出力は crate 名・件数・規則名だけ。限界: 組込み先の最終バイナリ・名前の表に頼る発見的な検査で、TASK-83 の代わりにならない。
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./check-openssl-roots.sh
source "${DIR}/check-openssl-roots.sh"

JWT_CRATES=(jsonwebtoken josekit jwt-simple jwt biscuit frank_jwt compact_jwt jwtk alcoholic_jwt jose-jws jose-jwk jose-jwa picky openidconnect)
JWT_ALLOWED=(jsonwebtoken)
OPENSSL_LIKE=(openssl openssl-sys boring boring-sys native-tls)
ALT_BACKENDS=(rsa p256 p384 p521 ecdsa ed25519-dalek ed25519-compact k256 botan botan-sys mbedtls)
OK_BACKENDS=(aws-lc-rs ring)

# judge_jwt <木>: 違反を 1 行ずつ（W1 <crate> / W2・W3 <jwt> <hit> / W4 <jwt> / W5 <crate>）出す。木が壊れていれば 2。
judge_jwt() {
  if [ "${#JWT_CRATES[@]}" -eq 0 ] || [ "${#OPENSSL_LIKE[@]}" -eq 0 ] || [ "${#ALT_BACKENDS[@]}" -eq 0 ] || [ "${#OK_BACKENDS[@]}" -eq 0 ]; then
    log "error: name table is empty; cannot inspect"
    return 2
  fi
  printf '%s\n' "$1" | awk -v jc="${JWT_CRATES[*]}" -v ja="${JWT_ALLOWED[*]}" -v ol="${OPENSSL_LIKE[*]}" -v ab="${ALT_BACKENDS[*]}" -v ok="${OK_BACKENDS[*]}" '
    function load(s, T,   n, a, i) { n = split(s, a, " "); for (i = 1; i <= n; i++) T[a[i]] = 1 }
    BEGIN { load(jc, JC); load(ja, JA); load(ol, OL); load(ab, AB); load(ok, OK); prev = -1; bad = 0 }
    /^[ \t]*$/ { next }
    {
      if (!match($0, /^[0-9]+/)) { bad = 1; exit 2 }
      d = substr($0, 1, RLENGTH) + 0
      rest = substr($0, RLENGTH + 1)
      if (!match(rest, /^[^ ]+ v[^ ]+/)) { bad = 1; exit 2 }
      split(rest, F, " ")
      nm = F[1]
      # ノードの識別子は名前・版・来源（`(*)`・`(proc-macro)` の印は除く）。同名で版・来源の違う package を混ぜない。
      id = rest
      gsub(/ \((\*|proc-macro)\)/, "", id)
      sub(/^ +/, "", id)
      gsub(/ /, "_", id)
      if (d > prev + 1) { bad = 1; exit 2 }
      stack[d] = id; prev = d; present[id] = 1; name[id] = nm
      if (d > 0) {
        p = stack[d - 1]
        if (!((p SUBSEP id) in E)) { E[p SUBSEP id] = 1; adj[p] = adj[p] " " id }
      }
      if (d == 1 && ((nm in OL) || (nm in AB))) W5[nm] = 1
    }
    END {
      if (bad || prev < 0) exit 2
      for (nm in W5) print "W5", nm
      for (j in present) {
        jn = name[j]
        if (!(jn in JC)) continue
        if (!(jn in JA)) print "W1", jn
        delete seen; qn = 1; q[1] = j; seen[j] = 1; okc = 0
        for (qi = 1; qi <= qn; qi++) {
          cur = q[qi]; m = split(adj[cur], kids, " ")
          for (k = 1; k <= m; k++) {
            c = kids[k]
            if (c in seen) continue
            seen[c] = 1; q[++qn] = c
            cn = name[c]
            if (cn in OL) print "W2", jn, cn
            if (cn in AB) print "W3", jn, cn
            if (cn in OK) okc++
          }
        }
        if (okc == 0) print "W4", jn
      }
    }' | sort -u
}

# jfacts <木>: 参考の事実（JWT の crate の数・aws-lc-rs か ring が本番の木にあるか）。合否に使わない。
jfacts() {
  printf '%s\n' "$1" | awk -v jc="${JWT_CRATES[*]}" -v ok="${OK_BACKENDS[*]}" '
    BEGIN { n = split(jc, a, " "); for (i = 1; i <= n; i++) JC[a[i]] = 1; n = split(ok, b, " "); for (i = 1; i <= n; i++) OK[b[i]] = 1 }
    { if (match($0, /^[0-9]+/)) { split(substr($0, RLENGTH + 1), F, " "); if (F[1] in JC) J[F[1]] = 1; if (F[1] in OK) K[F[1]] = 1 } }
    END { nj = 0; nk = 0; for (x in J) nj++; for (x in K) nk++; print nj, nk }'
}

# jrun <木>: JOUT に違反の行、JRC に judge_jwt の終了コードを入れる。
jrun() {
  JRC=0
  JOUT="$(judge_jwt "$1" 2>/dev/null)" || JRC=$?
}

# pexpect <id> <木> <期待の終了コード> <期待の出力（改行区切り・sort 済み）>
pexpect() {
  jrun "$2"
  if [ "${JRC}" -ne "$3" ] || { [ "$3" -eq 0 ] && [ "${JOUT}" != "$4" ]; }; then
    log "FAIL selftest $1: rc=${JRC} (expected rc=$3 and output match)"
    exit 1
  fi
}

selftest_jwt() {
  local f="${WORK}/jx" t R=$'0m v0.1.0 (/x)'
  if ! mkdir -p "${f}" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi
  pexpect P1 "${R}"$'\n1jsonwebtoken v9.0.0\n2aws-lc-rs v1.0.0' 0 ""
  pexpect P2 "${R}"$'\n1jsonwebtoken v9.0.0\n2ring v0.17.0' 0 ""
  pexpect P3 "${R}"$'\n1jsonwebtoken v9.0.0\n2openssl v0.10.0\n2ring v0.17.0' 0 "W2 jsonwebtoken openssl"
  pexpect P4 "${R}"$'\n1jsonwebtoken v9.0.0\n2helper v1.0.0\n3openssl-sys v0.9.0\n2aws-lc-rs v1.0.0' 0 "W2 jsonwebtoken openssl-sys"
  pexpect P5 "${R}"$'\n1josekit v0.8.0\n2aws-lc-rs v1.0.0' 0 "W1 josekit"
  pexpect P6 "${R}"$'\n1jsonwebtoken v9.0.0\n2rsa v0.9.0\n2ring v0.17.0' 0 "W3 jsonwebtoken rsa"
  pexpect P7 "${R}"$'\n1jsonwebtoken v9.0.0\n2serde v1.0.0' 0 "W4 jsonwebtoken"
  pexpect P8 "${R}"$'\n1p256 v0.13.0' 0 "W5 p256"
  pexpect P9 "${R}"$'\n1other v1.0.0\n2shared v1.0.0\n3openssl v0.10.0\n1jsonwebtoken v9.0.0\n2shared v1.0.0 (*)\n2ring v0.17.0' 0 "W2 jsonwebtoken openssl"
  pexpect P10 "${R}"$'\n1webauthn-rs-core v0.5.0\n2openssl v0.10.0\n2p256 v0.13.0\n1serde v1.0.0' 0 ""
  pexpect P13 "${R}"$'\n1jsonwebtoken v9.0.0\n2ring v0.17.0\n1jsonwebtoken v8.0.0\n2serde v1.0.0' 0 "W4 jsonwebtoken"
  pexpect P14 "${R}"$'\n1other v1.0.0\n2shared v1.0.0\n3openssl v0.10.0\n1jsonwebtoken v9.0.0\n2shared v2.0.0\n2ring v0.17.0' 0 ""
  pexpect P15 "${R}"$'\n1jsonwebtoken v9.0.0 (/a)\n2ring v0.17.0\n1jsonwebtoken v9.0.0 (/b)\n2serde v1.0.0' 0 "W4 jsonwebtoken"
  pexpect P11a $'0m v0.1.0 (/x)\n2jsonwebtoken v9.0.0' 2 ""
  pexpect P11b $'0m v0.1.0 (/x)\njsonwebtoken v9.0.0' 2 ""
  pexpect P11c "" 2 ""
  pexpect P12 "${R}"$'\n1jsonwebtoken' 2 ""

  mkpkg "${f}/openssl" "openssl" ""
  mkpkg "${f}/aws-lc-rs" "aws-lc-rs" ""
  mkpkg "${f}/rsa" "rsa" ""
  mkpkg "${f}/jwt-ssl" "jsonwebtoken" $'[dependencies]\nopenssl = { path = "../openssl" }'
  mkpkg "${f}/jwt-ok" "jsonwebtoken" $'[dependencies]\naws-lc-rs = { path = "../aws-lc-rs" }'
  mkpkg "${f}/q1" "q1" $'[dependencies]\njsonwebtoken = { path = "../jwt-ssl" }'
  mkpkg "${f}/q2" "q2" $'[dependencies]\njsonwebtoken = { path = "../jwt-ok" }'
  mkpkg "${f}/q3" "q3" $'[dependencies]\nrsa = { path = "../rsa" }'
  t="$(depth_tree "${f}/q1" offline)" || exit 2
  pexpect Q1 "${t}" 0 $'W2 jsonwebtoken openssl\nW4 jsonwebtoken'
  t="$(depth_tree "${f}/q2" offline)" || exit 2
  pexpect Q2 "${t}" 0 ""
  t="$(depth_tree "${f}/q3" offline)" || exit 2
  pexpect Q3 "${t}" 0 "W5 rsa"
  log "selftest ok (P1-P15, Q1-Q3)"
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

# scan_info_jwt <ラベル> <追加引数...>: 参考の走査。失敗しても終了コードに影響させず警告だけ出す。
scan_info_jwt() {
  local label="$1" t n
  shift
  if t="$(depth_tree "${ROOT_DIR}" locked "$@")"; then
    jrun "${t}"
    if [ "${JRC}" -ne 0 ]; then
      log "warn: scan ${label} (info, not gated) could not be judged; result not affected"
      return 0
    fi
    n=0
    [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c .)"
    log "scan ${label} (info, not gated) violations: ${n}"
    [ "${n}" -ne 0 ] && log "warn: JWT backend rule hit in scan ${label}; confirm it is not a production dependency"
  else
    log "warn: scan ${label} (info, not gated) could not run; result not affected"
  fi
  return 0
}

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo awk sort mktemp mkdir rm grep dirname basename; do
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
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/jwt-backend.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  selftest_jwt
  check_member_classification

  local tree facts n
  build_feature_args "${PROD_FEATURES:-}"
  tree="$(depth_tree "${ROOT_DIR}" locked --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"})" || exit 2
  case "${tree}" in [0-9]*) ;; *)
    log "error: production tree is empty; cannot inspect"
    exit 2
    ;;
  esac
  JRC=0
  JOUT="$(judge_jwt "${tree}")" || JRC=$?
  if [ "${JRC}" -ne 0 ]; then
    log "error: cannot judge dependency tree; cannot inspect"
    exit 2
  fi
  facts="$(jfacts "${tree}")"
  log "scan A facts: jwt crates=${facts% *} ok backends=${facts#* }"
  n=0
  [ -n "${JOUT}" ] && n="$(printf '%s\n' "${JOUT}" | grep -c .)"
  log "scan A violations: ${n}"
  if [ "${n}" -ne 0 ]; then
    printf '%s\n' "${JOUT}" | while read -r rule a b; do
      log "violation: ${rule} ${a} ${b}"
    done
    log "FAIL: JWT signing/verification backend outside aws-lc-rs/ring (DPOL-10, DPOL-11)"
    exit 1
  fi
  scan_info_jwt B --workspace --all-features "${EXCLUDE_ARGS[@]}"
  scan_info_jwt C --workspace
  if [ "${facts% *}" -eq 0 ]; then
    log "ok: no JWT crate in production tree (signing via ports; DPOL-11)"
  else
    log "ok: JWT backend limited to aws-lc-rs/ring (DPOL-10, DPOL-11)"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
