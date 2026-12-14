#!/usr/bin/env bash
# 外部ログインの方式の追加に、検査表の行と契約テストの組が同時にそろうことを走査する（TASK-717 の追記・#6331）。
# 根拠: PLG-37・PLG-41〜PLG-43・LIB-8・LIB-22・D-2026-11-21-9 の (4)(e)(f)(i)(j)。方式の追加は minor で、追加の変更に検査表の行と契約テストの組を同時に要求する。
# 発見的で、人のレビュー（TASK-83）の代わりにならず、PLG-41 等を「確定」にする根拠にもならない（CG-2・ACPT-7）。悪意のある変更からの保護ではない（PLG-22）。
# `make check`・CI へは結線しない（検査表と組が repo に無い間は 2 で落ちるため。結線は TASK-743・TASK-718 の後に人が決める）。呼び出し元: `make method-add`（名前は暫定）。
# 検査を外す引数・環境変数・例外の許可リストは作らない（DPOL-30〜32）。
#
# 走査の対象: crates/{core,secret,db-tests,client}/src の *.rs。`//` の行は目印以外では見ず、行末の `//` 以降も除く。
# 基準の集合: 規則より前からある方式 BASE_METHODS（script の中に固定。足した方式 = 列挙子 − 基準の集合。git の履歴は読まない）。
# 目印（提案。形は TASK-743・TASK-718 が決め、そのとき目印と走査を合わせて直す）: 検査表の直前の行コメント TABLE_MARK、組の割り当ての直前の SUITE_MARK。
#   目印の直後の項目（fn・const・static）の `{}`／`;` までを、表・組の範囲とする。
# 規則（違反が 1 件でもあれば 1。違反が 0 件で検査不能があれば 2）:
#   M0 ExternalAuthMethod の enum がちょうど 1 件で、`{}` が対応し、列挙子が全て単純な識別子であること。基準の方式が全て残っていること（削除は make api-diff の担当）
#   M0c 表・組の目印が各 0〜1 件で、直後が項目であること
#   M1 足した方式ごとに、表の範囲の match の腕のパターン（`=>` の左。`|` の継続行を含む）に `ExternalAuthMethod::<名前>` があること。右辺・継続行の本体は数えない。表が無ければ全て欠け
#   M2 足した方式ごとに、組の範囲に `ExternalAuthMethod::<名前>` があること。組が無ければ全て欠け
#   M3 表の範囲に `_ =>` の腕が無いこと（網羅的な match。D-2026-11-21-9 の (4)(i)）
#   M4 enum に #[non_exhaustive] が付いていること（無ければ方式の追加が major になり PLG-37 と食い違う）
#   足した方式が無いとき、表か組の目印が無ければ検査不能（2）。
# 契約の版の引き上げ・破壊的変更の印・既存の方式の行・crates/plugin-* の変更は要求しない（PLG-37。方式の追加は minor）。
# 限界: 行ごとの走査。ブロックコメント・文字列・マクロが作る式・別名（use ... as）は見ない。出力は規則 ID・パスと行番号・方式の名前だけ。
# 終了コード: 自己試験の失敗は 1（本走査をしない）。本走査は 1・2・0（上の規則）。
set -euo pipefail
unset CDPATH GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
export LC_ALL=C

# TODO(TASK-743): 検査表の形・置き場が決まったら目印と走査の範囲を合わせて直す。
# TODO(TASK-718): 契約テストの組の割り当ての形・置き場が決まったら目印と走査の範囲を合わせて直す。
BASE_METHODS="Oidc OAuth Saml"
TABLE_MARK="// method-check: table"
SUITE_MARK="// method-check: suite"
SRC_CRATES="core secret db-tests client"

for c in awk find sort mktemp; do
  require_cmd "${c}" || exit 2
done

TMP="$(mktemp -d)" || {
  log "mktemp failed"
  exit 2
}
trap 'rm -rf -- "${TMP:-}"' EXIT

# shellcheck disable=SC2016 # awk の本体は単一引用符の中で展開しない
# 入力は「パス<TAB>行番号<TAB>本文」。
AWK_PROG='
function viol(rule, where, extra) { V++; print rule " " where extra }
function inc(msg) { I++; print "I " msg }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
# 行 i から本体の終わりの行を返す。見つからなければ 0
function endof(i,   j, k, s, c, depth, brk, started, isconst) {
  depth = 0; brk = 0; started = 0
  # const・static は `}` で終えず、depth == 0 && brk <= 0 の `;` で終える（配列要素の構造体リテラルの `}` を越える）
  isconst = (T[i] ~ /(^|[^A-Za-z0-9_])(const|static)[ \t]/ && T[i] !~ /(^|[^A-Za-z0-9_])fn[ \t]/)
  for (j = i; j <= n && F[j] == F[i]; j++) {
    s = T[j]
    for (k = 1; k <= length(s); k++) {
      c = substr(s, k, 1)
      if (c == "{") { depth++; started = 1 }
      else if (c == "}") { depth--; if (!isconst && started && depth <= 0) return j }
      else if (c == "[") brk++
      else if (c == "]") brk--
      else if (c == ";" && depth == 0 && brk <= 0) { if (isconst || !started) return j }
    }
  }
  return 0
}
# 目印の直後の項目の範囲を RS_/RE_ に入れる。0 = 目印なし、1 = 範囲あり、-1 = 検査不能
function range(kind, mark,   cnt, mi, j) {
  cnt = 0
  for (j = 1; j <= n; j++) if (CM[j] && trim(R[j]) == mark) { cnt++; mi = j }
  if (cnt == 0) return 0
  if (cnt > 1) { inc("M0c: " cnt " " kind " markers found; cannot inspect"); return -1 }
  j = mi + 1
  while (j <= n && F[j] == F[mi] && (CM[j] || T[j] ~ /^[ \t]*$/ || T[j] ~ /^[ \t]*#\[/)) j++
  if (j > n || F[j] != F[mi] || T[j] !~ /^[ \t]*(pub(\([a-z]+\))?[ \t]+)?((const|async|unsafe)[ \t]+)*(fn|const|static)[ \t]/) {
    inc("M0c: " kind " marker at " F[mi] ":" N[mi] " is not followed by an item; cannot inspect"); return -1
  }
  RS = j; RE = endof(j)
  if (RE == 0) { inc("M0c: " kind " item braces at " F[j] ":" N[j] " are not balanced; cannot inspect"); return -1 }
  MKL = N[mi]; MKF = F[mi]
  return 1
}
# 表の範囲の各行から、腕のパターンの部分だけを PT[] に取り出す（右辺・継続行の本体は除く。M1）
# 状態: 0 = match の `{` の前、1 = パターン、2 = 腕の本体（`=>` の後。深さ 0 の `,` か `{` で始まる本体の閉じで終わる）、3 = match の終わり
function mkpat(s, e,   j, k, c, st, d, first, sawm, line, pt) {
  st = 0; d = 0; first = ""; sawm = 0
  for (j = s; j <= e; j++) {
    line = T[j]; pt = ""
    for (k = 1; k <= length(line); k++) {
      c = substr(line, k, 1)
      if (st == 0) {
        if (!sawm && substr(line, k) ~ /^match[^A-Za-z0-9_]/ && (k == 1 || substr(line, k - 1, 1) !~ /[A-Za-z0-9_]/)) sawm = 1
        if (sawm && c == "{") st = 1
      } else if (st == 1) {
        if (c == "=" && substr(line, k + 1, 1) == ">") { st = 2; d = 0; first = ""; k++ }
        else if (c == "}") st = 3
        else pt = pt c
      } else if (st == 2) {
        if (first == "" && c !~ /[ \t]/) first = c
        if (c == "(" || c == "[" || c == "{") d++
        else if (c == ")" || c == "]") d--
        else if (c == "}") { if (d == 0) st = 3; else { d--; if (d == 0 && first == "{") st = 1 } }
        else if (c == "," && d == 0) st = 1
      }
    }
    PT[j] = pt " "
  }
}
function inrange(s, e, name, patt,   j, re) {
  re = "(^|[^A-Za-z0-9_])ExternalAuthMethod::" name "($|[^A-Za-z0-9_])"
  if (patt) mkpat(s, e)
  for (j = s; j <= e; j++) {
    if (patt) { if (PT[j] ~ re) return 1 }
    else if (T[j] ~ re) return 1
  }
  return 0
}
{
  p = index($0, "\t"); f = substr($0, 1, p - 1); r = substr($0, p + 1)
  q = index(r, "\t"); n++; F[n] = f; N[n] = substr(r, 1, q - 1); R[n] = substr(r, q + 1)
  CM[n] = (R[n] ~ /^[ \t]*\/\//)
  t = R[n]; if (CM[n]) t = ""; else sub(/\/\/.*$/, "", t)
  T[n] = t
}
END {
  V = 0; I = 0
  nb = split(BASE, bm, " ")
  ere = "(^|[^A-Za-z0-9_])pub[ \t]+enum[ \t]+ExternalAuthMethod($|[^A-Za-z0-9_])"
  cnt = 0; defi = 0
  for (i = 1; i <= n; i++) if (!CM[i] && T[i] ~ ere) { cnt++; defi = i }
  if (cnt == 0) { inc("M0: no ExternalAuthMethod enum found; cannot inspect"); print "method-add: violations=" V " cannot-inspect=" I; exit 2 }
  if (cnt > 1) { inc("M0: " cnt " ExternalAuthMethod enum definitions found; cannot inspect"); print "method-add: violations=" V " cannot-inspect=" I; exit 2 }
  e = endof(defi)
  if (e == 0) { inc("M0: enum braces are not balanced; cannot inspect"); print "method-add: violations=" V " cannot-inspect=" I; exit 2 }
  body = ""
  for (j = defi; j <= e; j++) body = body " " T[j]
  sub(/^[^{]*\{/, "", body); sub(/\}[^}]*$/, "", body)
  np = split(body, parts, ",")
  nv = 0; okv = 1
  for (i = 1; i <= np; i++) {
    v = trim(parts[i])
    if (v == "") continue
    if (v !~ /^[A-Z][A-Za-z0-9_]*$/) { okv = 0; inc("M0: enum variant at " F[defi] ":" N[defi] " is not a plain identifier; cannot inspect"); break }
    VAR[v] = 1; nv++; VL[nv] = v
  }
  if (okv) for (i = 1; i <= nb; i++) if (!(bm[i] in VAR)) { okv = 0; inc("M0: base method " bm[i] " is missing from the enum; cannot inspect") }
  # M4
  ne = 0
  for (j = defi - 1; j >= 1 && F[j] == F[defi] && j >= defi - 12; j--) {
    if (CM[j]) continue
    if (T[j] ~ /non_exhaustive/) { ne = 1; break }
    if (T[j] ~ /[;{}]/) break
  }
  if (!ne) viol("M4", F[defi] ":" N[defi], " ExternalAuthMethod lacks #[non_exhaustive]")
  if (!okv) { print "method-add: violations=" V " cannot-inspect=" I; exit (V > 0 ? 1 : 2) }
  for (i = 1; i <= nb; i++) BM[bm[i]] = 1
  na = 0
  for (i = 1; i <= nv; i++) if (!(VL[i] in BM)) AD[++na] = VL[i]
  tr = range("table", TABLE_MARK); TS = RS; TE = RE; TF = MKF; TL = MKL
  sr = range("suite", SUITE_MARK); SS = RS; SE = RE; SF = MKF; SL = MKL
  if (tr == 1) for (j = TS; j <= TE; j++) if (T[j] ~ /(^|[^A-Za-z0-9_])_[ \t]*=>/) viol("M3", F[j] ":" N[j], " wildcard arm in the check table")
  if (na == 0) {
    if (tr == 0) inc("M1: no check table marker found; cannot inspect")
    if (sr == 0) inc("M2: no contract suite marker found; cannot inspect")
  }
  for (i = 1; i <= na; i++) {
    m = AD[i]
    if (tr != -1 && !(tr == 1 && inrange(TS, TE, m, 1))) viol("M1", (tr == 1 ? TF ":" TL : "-"), " " m " has no check table row")
    if (sr != -1 && !(sr == 1 && inrange(SS, SE, m, 0))) viol("M2", (sr == 1 ? SF ":" SL : "-"), " " m " has no contract suite entry")
  }
  print "method-add: violations=" V " cannot-inspect=" I " added=" na
  exit (V > 0 ? 1 : (I > 0 ? 2 : 0))
}'

# scan_root <ルート>: 終了コードは 0・1・2
scan_root() {
  local root="$1" dirs="" d
  for d in ${SRC_CRATES}; do
    if [ -d "${root}/crates/${d}/src" ]; then dirs="${dirs} crates/${d}/src"; fi
  done
  (
    cd "${root}" || exit 2
    {
      if [ -n "${dirs}" ]; then
        # shellcheck disable=SC2086 # dirs は固定の相対パスの並び
        find ${dirs} -type f -name '*.rs' | sort | while IFS= read -r f; do
          awk -v F="${f}" '{ print F "\t" FNR "\t" $0 }' "${f}"
        done
      fi
    } | awk -v BASE="${BASE_METHODS}" -v TABLE_MARK="${TABLE_MARK}" -v SUITE_MARK="${SUITE_MARK}" "${AWK_PROG}"
  )
}

# 自己試験の見本を作る。引数: ルート 列挙子 attr(0/1) 表の行 表のワイルドカード(0/1) 表の追加行 組の項目 表の目印の数 組の目印(0/1) 末尾の追加
st_gen() {
  local root="$1" variants="$2" attr="$3" trows="$4" twild="$5" textra="$6" srows="$7" tmark="$8" smark="$9" top="${10}" v k
  mkdir -p "${root}/crates/core/src"
  {
    echo '#[derive(Debug)]'
    if [ "${attr}" = 1 ]; then echo '#[non_exhaustive]'; fi
    echo 'pub enum ExternalAuthMethod {'
    for v in ${variants}; do echo "    ${v},"; done
    echo '}'
    k=0
    while [ "${k}" -lt "${tmark}" ]; do
      k=$((k + 1))
      echo "${TABLE_MARK}"
      echo "fn method_checks_${k}(m: ExternalAuthMethod) -> u8 {"
      echo '    match m {'
      for v in ${trows}; do echo "        ExternalAuthMethod::${v} => 1,"; done
      if [ -n "${textra}" ]; then echo "        ${textra}"; fi
      if [ "${twild}" = 1 ]; then echo '        _ => 0,'; fi
      echo '    }'
      echo '}'
    done
    if [ "${smark}" = 1 ]; then
      echo "${SUITE_MARK}"
      echo 'fn method_suite() {'
      echo '    let _ = ['
      for v in ${srows}; do echo "        ExternalAuthMethod::${v},"; done
      echo '    ];'
      echo '}'
    fi
    if [ -n "${top}" ]; then echo "${top}"; fi
  } > "${root}/crates/core/src/plugin_registry.rs"
}

ST_FAILS=0
# st_case <名前> <期待の終了コード> <st_gen の引数 9 個（ルートを除く）>
st_case() {
  local name="$1" want="$2" root="${TMP}/st-$1" rc=0
  shift 2
  st_gen "${root}" "$@"
  scan_root "${root}" > /dev/null 2>&1 || rc=$?
  if [ "${rc}" -ne "${want}" ]; then
    log "self-test ${name}: want ${want}, got ${rc}"
    ST_FAILS=$((ST_FAILS + 1))
  fi
}

self_test() {
  local b="${BASE_METHODS}" f="${BASE_METHODS} Foo"
  st_case S0 2 "${b}" 1 "" 0 "" "" 0 0 ""
  st_case S1 0 "${b}" 1 "${b}" 0 "" "${b}" 1 1 ""
  st_case S2 0 "${f}" 1 "${f}" 0 "" "${f}" 1 1 ""
  st_case S3 1 "${f}" 1 "${b}" 0 "" "${f}" 1 1 ""
  st_case S4 1 "${f}" 1 "${f}" 0 "" "${b}" 1 1 ""
  st_case S5 1 "${f}" 1 "${b}" 0 "" "${b}" 1 1 ""
  st_case S6 1 "${f}" 1 "" 0 "" "" 0 0 ""
  st_case S7 1 "${f}" 1 "${b}" 0 "// ExternalAuthMethod::Foo => 9," "${f}" 1 1 ""
  st_case S8 1 "${f}" 1 "${f}" 1 "" "${f}" 1 1 ""
  st_case S9 1 "${f}" 0 "${f}" 0 "" "${f}" 1 1 ""
  st_case S10 2 "${b}" 1 "${b}" 0 "" "${b}" 1 1 "pub enum ExternalAuthMethod { Oidc }"
  st_case S11 2 "${b}" 1 "${b}" 0 "" "${b}" 2 1 ""
  st_case S12 2 "Oidc OAuth" 1 "Oidc OAuth" 0 "" "Oidc OAuth" 1 1 ""
  st_case S13 2 "${b} Foo(u8)" 1 "${b}" 0 "" "${b}" 1 1 ""
  st_case S14 2 "${b}" 1 "" 0 "" "${b}" 0 1 ""
  # M1: 既存方式の腕の右辺にだけ追加方式があっても行とみなさない
  st_case S16 1 "${f}" 1 "${b}" 0 "ExternalAuthMethod::Oidc => ExternalAuthMethod::Foo as u8," "${f}" 1 1 ""
  # M1: 継続行の本体（矢印なしの行）でのビット OR は検査行とみなさない（PLG-41〜PLG-43）
  st_case S18 1 "${f}" 1 "${b}" 0 "ExternalAuthMethod::Oidc => 1
        | ExternalAuthMethod::Foo as u8," "${f}" 1 1 ""
  # M1: 本物の複数行パターン（`|` の継続）は検査行に数える
  st_case S19 0 "${f}" 1 "${b}" 0 "ExternalAuthMethod::Bar
        | ExternalAuthMethod::Foo => 2," "${f}" 1 1 ""
  # M2: const の組の配列要素が構造体リテラルでも後続の要素を走査する
  st_case S17 0 "${f}" 1 "${f}" 0 "" "" 1 0 "${SUITE_MARK}
const SUITE: &[S] = &[
    S { m: ExternalAuthMethod::Oidc },
    S { m: ExternalAuthMethod::Foo },
];"
  # 方式の追加は minor（PLG-37）: 契約の版や既存の方式の行を変えずに通ること（S2 が同じ形）
  st_case S15 0 "${f} Bar" 1 "${f} Bar" 0 "" "${f} Bar" 1 1 ""
  if [ "${ST_FAILS}" -gt 0 ]; then
    log "self-test failed: ${ST_FAILS} case(s)"
    return 1
  fi
}

self_test || exit 1
rc=0
scan_root "${ROOT_DIR}" || rc=$?
exit "${rc}"
