#!/usr/bin/env bash
# 基準の rev との公開 API の差分を検査し、破壊的変更で失敗する（TASK-717 (2/8)・LIB-8）。
# 主は cargo-semver-checks（--release-type minor 固定。合否を決める）。補完は cargo-public-api の一覧で、同じ経路の公開関数の引数・戻り値が変わったときだけ破壊的変更とする。
# 補完の理由: 主は引数の型の変更を見逃す版がある（B2）。行の消失だけでは判定せず、const 化・unsafe を外す変更・境界の除去・引数名の変更（互換）は正規化して除く（LIB-8）。
# 基準は環境変数 API_BASELINE_REV で明示する。既定値は置かない（比較の相手は未決。docs/records/task-717-versioning.md の 7 章）。
# 対象は本体の 4 crate。基準の木に無い crate は「基準なし」として比較から外し、数を出す。実際に比べた数が足りなければ 2。
# major を許す・対象を減らす引数や環境変数は作らない（DPOL-30〜32 の向き）。
# 実行のたびに自己試験（workspace 外の見本 crate での陰性・陽性対照）を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 道具の版は出すだけで止めない（版は人が確定する）。基準の木・target は mktemp の下だけに置き、作業ツリーを変えない。
# 出力は crate 名・道具名・件数・lint 名・判定だけ（生の出力・絶対パスは出さない）。
# 終了コード: 0 合格 / 1 破壊的変更または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
# lib.sh は git rev-parse を使うので、その前に git の有無を確かめる（無ければ 2）。
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
source "${DIR}/lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-api-diff.sh" "$@"

TARGET_PKGS=(
  fandhe-auth-core
  fandhe-auth-secret
  fandhe-auth-db-tests
  fandhe-auth-client
)

TMP=""
ACTIVE_REPO=""
ACTIVE_WT=""
cleanup() {
  if [ -n "${ACTIVE_WT}" ] && [ -n "${ACTIVE_REPO}" ]; then
    git -C "${ACTIVE_REPO}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
    git -C "${ACTIVE_REPO}" worktree prune >/dev/null 2>&1 || true
  fi
  if [ -n "${TMP}" ]; then
    rm -rf "${TMP}"
  fi
}
trap cleanup EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd git || exit 2
require_cmd cargo || exit 2
require_cmd cargo-semver-checks || exit 2
require_cmd cargo-public-api || exit 2
require_cmd sort || exit 2

REV_IN="${API_BASELINE_REV:-}"
if [ -z "${REV_IN}" ]; then
  echo "usage: API_BASELINE_REV=<rev> scripts/check-api-diff.sh (基準の rev を明示する。既定値は無い)" >&2
  exit 2
fi
case "${REV_IN}" in
  -*) die2 "API_BASELINE_REV must not start with '-'" ;;
esac
BASE_SHA="$(git rev-parse --verify --end-of-options "${REV_IN}^{commit}" 2>/dev/null)" || die2 "API_BASELINE_REV does not resolve to a commit"

TMP="$(mktemp -d)"
export CARGO_TARGET_DIR="${TMP}/target"
# 版は変数で受け、失敗は 2 にする。先頭行は head を使わず取り出す（SIGPIPE で中断させない）。
# 結果は VER_LINE へ置く（コマンド置換の中で die2 しても親が止まらないため）。
VER_LINE=""
ver_line() {
  local v
  v="$("$@" --version 2>/dev/null)" || die2 "cannot run: $1 $2"
  v="${v%%$'\n'*}"
  VER_LINE="$(printf '%s' "${v}" | tr -cd "[:alnum:]. -")"
}
ver_line cargo semver-checks
log "${VER_LINE}"
ver_line cargo public-api
log "${VER_LINE}"

# sig_changed <base一覧> <今の一覧>: 同じ経路（最初の '(' の前まで）の公開関数で、const・unsafe を除いた署名（async の付け外しは違いに数える）が違うものの数を出す。
# 引数ごとに 'static を外す（制約の緩和。一部の引数だけでもよい）と、戻り値に 'static を足す（強化）は互換なので同じとみなす（逆の向きは違いに数える）。const 化・unsafe を外す変更、where 節・型引数・引数の impl Trait の境界（緩和は互換）、引数名の変更は互換なので正規化で除き、違いに数えない。経路ごと無い行は数えない（主の担当）。
# 限界（文字列の正規化）: 境界を厳しくする変更は補完では見えず、主の cargo-semver-checks の担当。入れ子の括弧を含む境界・複雑な型は取りこぼし・誤検知がありうる（docs/records/task-717-versioning.md の 3 章）。
sig_changed() {
  awk '
    function norm(l, i, h, t) {
      gsub(/^pub (const |unsafe )+/, "pub ", l)
      sub(/ where .*$/, "", l)
      i = index(l, "(")
      if (i) { h = substr(l, 1, i - 1); t = substr(l, i); gsub(/: [^,>]+/, "", h); gsub(/[A-Za-z_][A-Za-z0-9_]*: /, "", t); l = h t }
      return l
    }
    function key(l, i) { sub(/^pub async fn /, "pub fn ", l); i = index(l, "("); return i ? substr(l, 1, i - 1) : l }
    # 署名を 頭・引数列・戻り値側 に分け、引数は最上位のカンマで割る（<>・()・[] の入れ子は割らない）。
    function parse(l, p, i, j, k, d, ch, m, s) {
      i = index(l, "("); p["h"] = substr(l, 1, i - 1); l = substr(l, i + 1)
      j = index(l, ") -> "); if (!j) { j = 0; for (k = length(l); k > 0; k--) if (substr(l, k, 1) == ")") { j = k; break } }
      p["t"] = substr(l, j); l = substr(l, 1, j - 1)
      m = 0; d = 0; s = ""
      for (k = 1; k <= length(l); k++) {
        ch = substr(l, k, 1)
        if (ch ~ /[<(\[]/) d++; else if (ch ~ /[>)\]]/ && !(ch == ">" && substr(l, k - 1, 1) == "-")) d--
        if (ch == "," && d == 0) { p[++m] = s; s = "" } else s = s ch
      }
      if (length(s) || m) p[++m] = s
      for (k = 1; k <= m; k++) sub(/^ +/, "", p[k])
      p["n"] = m
    }
    # 引数位置の impl Trait: 前置（& / &mut）が同じで、c の境界の項が b の境界の項の部分集合（緩和は互換。強化・別の境界は違い）。
    function impl_relax(b, c, pre, rb, rc, nb, nc, ab, ac, i, j, f) {
      pre = ""
      if (match(b, /^&(mut )?/)) pre = substr(b, 1, RLENGTH)
      if (pre != "" && substr(c, 1, length(pre)) != pre) return 0
      rb = substr(b, length(pre) + 1); rc = substr(c, length(pre) + 1)
      if (rb !~ /^impl / || rc !~ /^impl /) return 0
      nb = split(substr(rb, 6), ab, / \+ /); nc = split(substr(rc, 6), ac, / \+ /)
      for (i = 1; i <= nc; i++) { f = 0; for (j = 1; j <= nb; j++) if (ac[i] == ab[j]) f = 1; if (!f) return 0 }
      return 1
    }
    # t から " + <a>" の項を 1 つ外す（無ければ t のまま）。
    function drop_auto(t, a, m) {
      if (match(t, " \\+ " a "($|[^A-Za-z0-9_])")) { m = substr(t, RSTART + RLENGTH - 1, 1); return substr(t, 1, RSTART - 1) (m ~ /[A-Za-z0-9_]/ ? "" : m) substr(t, RSTART + RLENGTH) }
      return t
    }
    # s を最上位の " + " で割る（<>・()・[] の入れ子の中は割らない）。項数を返す。
    function split_terms(s, a, k, d, ch, n, cur) {
      n = 0; d = 0; cur = ""
      for (k = 1; k <= length(s); k++) {
        ch = substr(s, k, 1)
        if (ch ~ /[<(\[]/) d++; else if (ch ~ /[>)\]]/ && !(ch == ">" && substr(s, k - 1, 1) == "-")) d--
        if (d == 0 && substr(s, k, 3) == " + ") { a[++n] = cur; cur = ""; k += 2; continue }
        cur = cur ch
      }
      a[++n] = cur
      return n
    }
    # 戻り値の最上位の impl Trait（LIB-8）: 旧の境界の項が全て新に残り、増えた項があるだけなら互換。減る・置き換わる・入れ子の中の変更は違い。
    # 増えた項が ? で始まる（?Sized 等。緩める境界）なら互換とみなさない。
    function ret_grow(tb, tc, pre, ab, ac, nb, nc, i, j, f) {
      pre = ") -> impl "
      if (substr(tb, 1, length(pre)) != pre || substr(tc, 1, length(pre)) != pre) return 0
      nb = split_terms(substr(tb, length(pre) + 1), ab); nc = split_terms(substr(tc, length(pre) + 1), ac)
      for (i = 1; i <= nb; i++) { f = 0; for (j = 1; j <= nc; j++) if (ab[i] == ac[j]) f = 1; if (!f) return 0 }
      for (j = 1; j <= nc; j++) { f = 0; for (i = 1; i <= nb; i++) if (ab[i] == ac[j]) f = 1; if (!f && ac[j] ~ /^\?/) return 0 }
      return 1
    }
    # 基準 b に対し c が互換か: 頭が同じで、戻り値側は同じ、または static を足して強めた形（外す向きは違い）で、引数ごとに同じ、または基準の引数の static 寿命だけを外した形（緩和は互換）。
    function compat(b, c, pb, pc, i, x, tb, tc, nb, nc, u, v) {
      parse(b, pb); parse(c, pc)
      if (pb["h"] != pc["h"] || pb["n"] != pc["n"]) return 0
      if (pb["t"] != pc["t"]) {
        # 戻り値側: static 寿命を強める（足す）変更は互換。外す向き・別の型は違いに数える。
        tb = pb["t"]; tc = pc["t"]
        nb = gsub(/\047static /, "", tb); nc = gsub(/\047static /, "", tc)
        # 自動トレイト（Send・Sync 等）の追加は互換、外す向きは違い。
        for (x in AUTO) { u = drop_auto(tb, x); v = drop_auto(tc, x); if (u != tb && v == tc) return 0; tb = u; tc = v }
        if (nc < nb) return 0
        # 戻り値の最上位の impl Trait は、境界が増えただけなら種類によらず互換（ret_grow）。
        if (tb != tc && !ret_grow(tb, tc)) return 0
      }
      for (i = 1; i <= pb["n"]; i++) { x = pb[i]; gsub(/\047static /, "", x); if (pc[i] != pb[i] && pc[i] != x && !impl_relax(pb[i], pc[i])) return 0 }
      return 1
    }
    BEGIN { AUTO["Send"]; AUTO["Sync"]; AUTO["Unpin"]; AUTO["UnwindSafe"]; AUTO["RefUnwindSafe"] }
    FNR == NR { if ($0 ~ /^pub (const |unsafe |async )*fn /) { n = norm($0); cur[n] = 1; k = key(n); ck[k] = 1; cl[k, ++cn[k]] = n } next }
    $0 ~ /^pub (const |unsafe |async )*fn / {
      n = norm($0); k = key(n)
      if ((k in ck) && !(n in cur)) { ok = 0; for (q = 1; q <= cn[k] && !ok; q++) if (compat(n, cl[k, q])) ok = 1; if (!ok) c++ }
    }
    END { print c + 0 }
  ' "$2" "$1"
}

# api_check <repo> <sha> <pkg>...: repo の作業ツリーを sha の木と比べる。結果はグローバルへ置く。
#   R_SEMVER / R_PUBAPI: 0 合格・1 破壊的変更・2 道具の誤り。 R_COMPARED: semver-checks が比べた数。
#   R_SKIPPED: 基準なしで外した数。 R_RULES: 当たった lint 名（空白区切り）。 R_SIGCHG: 同じ経路で署名が変わった公開関数の数（補完）。
R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_SIGCHG=0
api_check() {
  local repo="$1" sha="$2" pkg d out rc n
  shift 2
  R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_SIGCHG=0
  local work
  work="$(mktemp -d "${TMP}/w.XXXXXX")"
  ACTIVE_REPO="${repo}"
  ACTIVE_WT="${work}/base"
  git -C "${repo}" worktree add --detach "${ACTIVE_WT}" "${sha}" >/dev/null 2>&1 || { R_SEMVER=2; R_PUBAPI=2; return 0; }
  for pkg in "$@"; do
    d="crates/${pkg#fandhe-auth-}"
    if ! git -C "${repo}" cat-file -e "${sha}:${d}/Cargo.toml" 2>/dev/null; then
      R_SKIPPED=$((R_SKIPPED + 1))
      continue
    fi
    # 主: cargo-semver-checks
    out="${work}/semver.txt"
    rc=0
    (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}" --release-type minor) >"${out}" 2>&1 || rc=$?
    n="$(grep -c '^ *Checking ' "${out}" || true)"
    R_COMPARED=$((R_COMPARED + n))
    if [ "${rc}" -ne 0 ]; then
      if grep -q 'semver requires new' "${out}"; then
        [ "${R_SEMVER}" -eq 2 ] || R_SEMVER=1
        R_RULES="${R_RULES} $(sed -n 's/^--- failure \([a-z_0-9]*\):.*/\1/p' "${out}" | sort -u | tr '\n' ' ')"
      else
        R_SEMVER=2
      fi
    elif [ "${n}" -ne 1 ]; then
      R_SEMVER=2
    fi
    # 補完: cargo-public-api。同じ経路の公開関数で、正規化（const・unsafe の除去）後も署名が違うものを数える（引数・戻り値の変更。B2）。
    # 行が消えただけ（経路ごと無い）は主が見るので数えない。道具が動かない・出力が空のときは 2（fail-closed）。
    if (cd "${ACTIVE_WT}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/base.txt" \
      && (cd "${repo}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/cur.txt" \
      && [ -s "${work}/base.txt" ] && [ -s "${work}/cur.txt" ]; then
      n="$(sig_changed "${work}/base.txt" "${work}/cur.txt")"
      R_SIGCHG=$((R_SIGCHG + n))
      if [ "${n}" -gt 0 ]; then
        [ "${R_PUBAPI}" -eq 2 ] || R_PUBAPI=1
        R_RULES="${R_RULES} signature_changed"
      fi
    else
      R_PUBAPI=2
    fi
  done
  git -C "${repo}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
  git -C "${repo}" worktree prune >/dev/null 2>&1 || true
  ACTIVE_WT=""
  ACTIVE_REPO=""
  rm -rf "${work}"
}

verdict() {
  if [ "${R_SEMVER}" -eq 2 ] || [ "${R_PUBAPI}" -eq 2 ]; then
    echo 2
  elif [ "${R_SEMVER}" -eq 1 ] || [ "${R_PUBAPI}" -eq 1 ]; then
    echo 1
  else
    echo 0
  fi
}

# 自己試験の見本（version 1.0.0 の workspace 外の crate）。ケースごとに src/lib.rs を作り直す。
fixture_src() {
  local cfn="" ufn="unsafe " keep="a: u32" gone="pub fn gone() {}" tmeth="" evar="A, B" nvar="A" extra=""
  case "$1" in
    base) ;;
    A1) extra="pub fn added() {}" ;;
    A2) tmeth="fn d(&self) {}" ;;
    A3) nvar="A, B" ;;
    B1) tmeth="fn req(&self);" ;;
    B2) keep="a: u64" ;;
    B3) gone="" ;;
    B4) evar="A, B, C" ;;
    C1) cfn="const " ;;
    C2) ufn="" ;;
    *) die2 "unknown fixture case" ;;
  esac
  printf 'pub %sfn keep(%s) -> u32 { 0 }\npub %sfn soon(a: u32) -> u32 { a }\n%s\npub trait T { fn m(&self); %s }\npub enum E { %s }\n#[non_exhaustive]\npub enum N { %s }\npub struct S;\n%s\n' \
    "${cfn}" "${keep}" "${ufn}" "${gone}" "${tmeth}" "${evar}" "${nvar}" "${extra}"
}

# B2（引数の型の変更）は主が見逃す版があるので、補完の署名比較で 1 にする。C1・C2（const 化・unsafe を外す）は互換で 0。
SELF_CASES="A1:0 A2:0 A3:0 B1:1 B2:1 B3:1 B4:1 C1:0 C2:0"
self_test() {
  local fx="${TMP}/fixture" c exp got
  mkdir -p "${fx}/crates/fixture/src"
  printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "1.0.0"\nedition = "2021"\n' >"${fx}/crates/fixture/Cargo.toml"
  fixture_src base >"${fx}/crates/fixture/src/lib.rs"
  git -C "${fx}" init -q
  git -C "${fx}" add -A
  git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  local sha
  sha="$(git -C "${fx}" rev-parse HEAD)"
  for c in ${SELF_CASES}; do
    exp="${c#*:}"
    c="${c%%:*}"
    fixture_src "${c}" >"${fx}/crates/fixture/src/lib.rs"
    api_check "${fx}" "${sha}" fandhe-auth-fixture
    got="$(verdict)"
    log "self-test ${c}: semver=${R_SEMVER} public-api=${R_PUBAPI} verdict=${got} expected=${exp}"
    if [ "${got}" = "2" ]; then
      die2 "self-test ${c}: a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
    fi
    if [ "${R_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    if [ "${got}" != "${exp}" ]; then
      echo "error: self-test ${c} mismatch (detector abnormal)" >&2
      exit 1
    fi
  done
  rm -rf "${fx}"
}

# 署名比較の単体の試験: 引数ごとの 'static の緩和（全部・一部）は互換で 0、厳しくする向き・別の型は 1。
sig_unit_test() {
  local b="${TMP}/sig-b.txt" n="${TMP}/sig-n.txt" got
  printf "pub fn f(a: &'static str, b: &'static str) -> u32\n" >"${b}"
  for c in "pub fn f(a: &str, b: &'static str) -> u32:0" "pub fn f(a: &'static str, b: &str) -> u32:0" "pub fn f(a: &str, b: &str) -> u32:0" "pub fn f(a: &'static str, b: &'static str) -> u32:0" "pub fn f(a: &str, b: &String) -> u32:1"; do
    printf '%s\n' "${c%:*}" >"${n}"
    got="$(sig_changed "${b}" "${n}")"
    [ "${got}" = "${c##*:}" ] || { echo "error: sig unit test mismatch: ${c} got ${got}" >&2; exit 1; }
  done
  printf 'pub fn f(a: &str) -> u32\n' >"${b}"
  printf "pub fn f(a: &'static str) -> u32\n" >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "1" ] || { echo "error: sig unit test mismatch: tightening got ${got}" >&2; exit 1; }
  # 引数の impl Trait の境界: 緩和は互換で 0、強化は 1。
  printf 'pub fn h(a: impl Clone + Send) -> u32\n' >"${b}"
  printf 'pub fn h(a: impl Clone) -> u32\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "0" ] || { echo "error: sig unit test mismatch: impl relaxing got ${got}" >&2; exit 1; }
  printf 'pub fn h(a: impl Clone) -> u32\n' >"${b}"
  printf 'pub fn h(a: impl Clone + Send) -> u32\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "1" ] || { echo "error: sig unit test mismatch: impl tightening got ${got}" >&2; exit 1; }
  # 戻り値の 'static 強化は互換で 0、外す向きは 1。
  printf 'pub fn g(a: &str) -> &str\n' >"${b}"
  printf "pub fn g(a: &str) -> &'static str\n" >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "0" ] || { echo "error: sig unit test mismatch: return strengthening got ${got}" >&2; exit 1; }
  printf "pub fn g(a: &str) -> &'static str\n" >"${b}"
  printf 'pub fn g(a: &str) -> &str\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "1" ] || { echo "error: sig unit test mismatch: return weakening got ${got}" >&2; exit 1; }
  # 戻り値の自動トレイトの追加は互換で 0、外す向きは 1。
  printf 'pub fn r() -> impl Clone\n' >"${b}"
  printf 'pub fn r() -> impl Clone + Send\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "0" ] || { echo "error: sig unit test mismatch: auto trait added got ${got}" >&2; exit 1; }
  printf 'pub fn r() -> impl Clone + Send\n' >"${b}"
  printf 'pub fn r() -> impl Clone\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "1" ] || { echo "error: sig unit test mismatch: auto trait removed got ${got}" >&2; exit 1; }
  # 第 2 引数以降の impl Trait の緩和は互換で 0。
  printf 'pub fn k(a: u32, b: impl Clone + Send) -> u32\n' >"${b}"
  printf 'pub fn k(a: u32, b: impl Clone) -> u32\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "0" ] || { echo "error: sig unit test mismatch: second-arg impl relaxing got ${got}" >&2; exit 1; }
  # 戻り値の impl Trait の境界の追加は種類によらず互換で 0。減る・置き換え・追加と削除の同時・?Sized の追加・入れ子の中の変更は 1。
  for c in "impl Clone:impl Clone + Debug:0" "impl Clone + Debug:impl Clone:1" "impl Clone:impl Debug:1" "impl Clone + Debug:impl Clone + Display:1" "impl Clone:impl Clone + ?Sized:1" "impl Clone:impl Clone + 'a:0" "impl Iterator<Item = u8>:impl Iterator<Item = u8> + Debug:0" "impl Iterator<Item = u8>:impl Iterator<Item = u16> + Debug:1" "Option<impl Clone>:Option<impl Clone + Debug>:1" "impl Clone:Box<dyn Clone>:1"; do
    printf 'pub fn q() -> %s\n' "${c%%:*}" >"${b}"
    c="${c#*:}"
    printf 'pub fn q() -> %s\n' "${c%:*}" >"${n}"
    got="$(sig_changed "${b}" "${n}")"
    [ "${got}" = "${c##*:}" ] || { echo "error: sig unit test mismatch: return impl bounds: ${c} got ${got}" >&2; exit 1; }
  done
  # 引数位置の impl Trait の強化は今までどおり 1（戻り値の規則を当てない）。
  printf 'pub fn w(a: impl Clone) -> u32\n' >"${b}"
  printf 'pub fn w(a: impl Clone + Debug) -> u32\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "1" ] || { echo "error: sig unit test mismatch: arg impl tightening got ${got}" >&2; exit 1; }
}

sig_unit_test
self_test
log "self-test passed"

api_check "${ROOT_DIR}" "${BASE_SHA}" "${TARGET_PKGS[@]}"
EXPECT=$(( ${#TARGET_PKGS[@]} - R_SKIPPED ))
log "targets=${#TARGET_PKGS[@]} no-baseline=${R_SKIPPED} compared=${R_COMPARED} public-api-signature-changes=${R_SIGCHG}"
V="$(verdict)"
if [ "${R_COMPARED}" -lt "${EXPECT}" ] || [ "${EXPECT}" -lt 1 ]; then
  die2 "compared ${R_COMPARED} crate(s), expected ${EXPECT}"
fi
if [ "${V}" = "2" ]; then
  die2 "a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
fi
if [ "${V}" = "1" ]; then
  log "breaking change detected: semver=${R_SEMVER} public-api=${R_PUBAPI} rules:${R_RULES:- none}"
  exit 1
fi
log "no breaking change against the baseline"
