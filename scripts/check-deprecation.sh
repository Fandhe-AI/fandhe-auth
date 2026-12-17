#!/usr/bin/env bash
# 破壊的変更時の deprecated と移行期間の規則（LIB-9）の検査（TASK-717 (4/8)・D-2026-12-17-2）。判定の中身は deprecation-lib.sh。
# make api-diff が見ない「削除の前に #[deprecated] の版があったか」を見る。基準は API_BASELINE_REV（既定値なし。公開版の代わりの base。D-2026-12-17-2）。
# 規則 DP0〜DP3 は書き手の提案で、確定は人（ACPT-7）。削除は cargo-semver-checks（--release-type minor）の *_missing の項目で、基準の木のソースの #[deprecated] を、ファイル全体を写して読む（確実に言えない形は検査不能）。
# 公開の事実・移行期間の長さ（Q-2026-10-30-19 未決）・変更記録は見ない（人の確認は docs/records/task-717-deprecation.md）。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、LIB-9 を確定にしない。
# 対象は本体の 4 crate。基準の木に無い crate は外し、数を出す。比べた数が足りなければ 2。外す・緩める引数や環境変数は作らない（DPOL-30〜32 の向き）。make check・CI には結線しない（未決）。
# 実行のたびに自己試験（workspace 外の見本 crate での陰性・陽性対照）を先に流す。作業ツリーは変えず、一時物は mktemp の下だけに置く。
# 出力は crate 名・規則 ID・lint 名・項目の経路・件数だけ（生の出力・絶対パスは出さない）。
# 終了コード: 0 違反も検査不能も無い / 1 違反（自己試験の異常を含む）/ 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
# shellcheck source=./lintcfg-lib.sh
source "${DIR}/lintcfg-lib.sh"
# shellcheck source=./deprecation-lib.sh
source "${DIR}/deprecation-lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-deprecation.sh" "$@"

TARGET_PKGS=(fandhe-auth-core fandhe-auth-secret fandhe-auth-db-tests fandhe-auth-client)

TMP=""
# lintcfg_guard が一時の worktree を作る間の記録（lintcfg-lib.sh。EXIT で後始末する）。
ACTIVE_REPO=""
ACTIVE_WT=""
cleanup() {
  if [ -n "${ACTIVE_WT}" ] && [ -n "${ACTIVE_REPO}" ]; then
    git -C "${ACTIVE_REPO}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
    git -C "${ACTIVE_REPO}" worktree prune >/dev/null 2>&1 || true
  fi
  [ -z "${TMP}" ] || rm -rf "${TMP}"
}
trap cleanup EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd git || exit 2
require_cmd cargo || exit 2
require_cmd cargo-semver-checks || exit 2
require_cmd awk || exit 2
require_cmd python3 || exit 2
python3 -I -c 'import tomllib' >/dev/null 2>&1 || die2 "python3 with tomllib (3.11+) is required to inspect lint-level configuration"
require_cmd sort || exit 2

REV_IN="${API_BASELINE_REV:-}"
if [ -z "${REV_IN}" ]; then
  echo "usage: API_BASELINE_REV=<rev> scripts/check-deprecation.sh (基準の rev を明示する。既定値は無い)" >&2
  exit 2
fi
case "${REV_IN}" in
  -*) die2 "API_BASELINE_REV must not start with '-'" ;;
esac
BASE_SHA="$(git rev-parse --verify --end-of-options "${REV_IN}^{commit}" 2>/dev/null)" || die2 "API_BASELINE_REV does not resolve to a commit"

TMP="$(d0="$(mktemp -d)" && cd "${d0}" && pwd -P)" || die2 "cannot create a temporary directory"
export CARGO_TARGET_DIR="${TMP}/target"
v="$(cargo semver-checks --version 2>/dev/null)" || die2 "cannot run: cargo semver-checks"
log "$(printf '%s' "${v%%$'\n'*}" | tr -cd "[:alnum:]. -")"

# lint の分類表（scripts/deprecation-lints.txt。cargo-semver-checks の版ごとに確かめた一覧）。版が違えば検査不能にする。
LINTS_FILE="${DIR}/deprecation-lints.txt"
LINTS_VER="$(sed -n '1s/^# cargo-semver-checks \([0-9][0-9.]*\)$/\1/p' "${LINTS_FILE}" 2>/dev/null)" || LINTS_VER=""
TOOL_VER="${v%%$'\n'*}"; TOOL_VER="${TOOL_VER##* }"
# lint_class <id>: R（削除。項目を読む）・O（削除ではない）・X（表に無い）を出す。読めなければ 2。
lint_class() {
  local rc=0
  grep -qxF "R $1" "${LINTS_FILE}" 2>/dev/null || rc=$?
  [ "${rc}" -eq 0 ] && { echo R; return 0; }
  [ "${rc}" -eq 1 ] || return 2
  rc=0
  grep -qxF "O $1" "${LINTS_FILE}" 2>/dev/null || rc=$?
  [ "${rc}" -eq 0 ] && { echo O; return 0; }
  [ "${rc}" -eq 1 ] || return 2
  echo X
}

# semver_items <出力> <基準の clone の絶対パスの始まり> <lint の id の出力先>: 見出し（--- failure・--- warning）の lint の id を出力先へ、その項目を「lint<TAB>項目<TAB>場所」で標準出力へ出す。
# 項目の行の形は lint ごとに違う（", previously in file "・" previously at "・" in file "・" in "）ので、絶対パスの始まりで項目と場所に分ける。
semver_items() {
  awk -v base="$2" -v lintsfile="$3" '
    BEGIN { printf "" > lintsfile }
    /^--- (failure|warning) / { lint = $3; sub(/:$/, "", lint); print lint >> lintsfile; inl = 0; next }
    /^Failed in:/ { inl = 1; next }
    /^$/ { inl = 0; next }
    inl && /^  / {
      l = substr($0, 3); i = index(l, base)
      if (i) { item = substr(l, 1, i - 1); loc = substr(l, i); sub(/(, previously in file | previously in file |, previously at | previously at | in file | in )$/, "", item) }
      else { item = l; loc = "" }
      print lint "\t" item "\t" loc
    }
  ' "$1"
}

# scan_crate <repo> <sha> <pkg>: 結果はグローバルへ置く。
#   S_VIOL 違反の数（DP0〜DP3）。 S_UNK 検査不能の数。 S_REMOVED 削除された項目の数。 S_COMPARED 比べた数（0 か 1）。 S_SKIPPED 基準なしで外した数。
# 途中の外部コマンド・関数（find・sort・dep_scan_static・dep_judge）の終了コードは一時ファイルへ受けて確かめ、0 以外なら検査不能に足す（fail-closed）。
S_VIOL=0 S_UNK=0 S_REMOVED=0 S_COMPARED=0 S_SKIPPED=0
scan_crate() {
  local repo="$1" sha="$2" pkg="$3" d out rc n vers checks lint item loc path line rel work rec f st sub rest kind cls id
  S_VIOL=0 S_UNK=0 S_REMOVED=0 S_COMPARED=0 S_SKIPPED=0
  d="crates/${pkg#fandhe-auth-}"
  if ! git -C "${repo}" cat-file -e "${sha}:${d}/Cargo.toml" 2>/dev/null; then
    S_SKIPPED=1
    return 0
  fi
  # 削除の lint を metadata で無効化できる（検出 0 のまま合格する）ので、設定があれば検査不能にする（LIB-9）。
  # 基準の木・今の木の両方で、cargo metadata の workspace のメンバーとルートの Cargo.toml を TOML として読む（lintcfg-lib.sh の lintcfg_guard。check-api-diff.sh と共有）。
  # 設定がある・読めない・シンボリックリンクは検査不能。
  if ! lintcfg_guard "${repo}" "${sha}"; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks metadata could disable removal lints or cannot be read (cannot inspect)"
    return 0
  fi
  if [ -z "${LINTS_VER}" ] || [ "${LINTS_VER}" != "${TOOL_VER}" ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: the lint table was checked for another cargo-semver-checks version (cannot inspect)"
    return 0
  fi
  work="$(mktemp -d "${TMP}/w.XXXXXX")"
  # DP0: 今の木。
  local files=()
  rc=0
  (cd "${repo}" && find "${d}/src" -type f -name '*.rs' | sort) >"${work}/files.txt" 2>"${work}/find.err" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    # find の診断は PR が決める名前を含み得るので、そのままは出さず行数だけ出す（検査不能にする）。
    n="$(wc -l <"${work}/find.err" | tr -cd '0-9')"
    S_UNK=$((S_UNK + 1)); log "${pkg}: cannot list the source files (exit ${rc}, ${n:-0} diagnostic line(s)) (cannot inspect)"
  fi
  # Cargo.toml の [lib] path が src の外を指すと、公開項目のソースが走査の対象外になる。素の src の中の相手以外は検査不能にする。
  if ! dep_lib_entry_ok "${repo}/${d}/Cargo.toml"; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: the library entry point in Cargo.toml is outside src or unreadable (cannot inspect)"
  fi
  # シンボリックリンク（src の外の .rs を指しうる。find -type f は辿らない）が 1 つでもあれば、その crate は検査不能にする。
  rc=0
  (cd "${repo}" && find "${d}/src" -type l) >"${work}/links.txt" 2>/dev/null || rc=$?
  if [ "${rc}" -ne 0 ] || [ -s "${work}/links.txt" ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: a symbolic link under src (or the check failed) cannot be inspected (cannot inspect)"
  fi
  while IFS= read -r f; do files+=("${f}"); done <"${work}/files.txt"
  if [ "${#files[@]}" -gt 0 ]; then
    rc=0
    (cd "${repo}" && dep_scan_static "${files[@]}") >"${work}/static.txt" || rc=$?
    if [ "${rc}" -ne 0 ]; then
      S_UNK=$((S_UNK + 1)); log "${pkg}: the DP0 scan failed (cannot inspect)"
    fi
    while IFS="$(printf '\t')" read -r st loc; do
      [ -n "${st}" ] || continue
      if [ "${st}" = "V" ]; then
        S_VIOL=$((S_VIOL + 1)); log "${pkg}: DP0 #[deprecated] needs since = \"X.Y.Z\" and a non-empty note: $(printf '%s' "${loc}" | tr -cd '[:alnum:]._/:-')"
      else
        S_UNK=$((S_UNK + 1)); log "${pkg}: deprecated form outside the strict allowlist or count mismatch, include!/include alias/path outside src or in macro args, control bytes, or unreadable source (cannot inspect): $(printf '%s' "${loc}" | tr -cd '[:alnum:]._/:-')"
      fi
    done <"${work}/static.txt"
  fi
  # 削除: cargo-semver-checks（版によらず --release-type minor）。基準の clone の場所を毎回作り直す。
  rm -rf "${CARGO_TARGET_DIR}/semver-checks"
  out="${work}/semver.txt"
  rc=0
  (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}" --release-type minor) >"${out}" 2>&1 || rc=$?
  n="$(grep -c '^ *Checking ' "${out}" || true)"
  vers="$(sed -n 's/^ *Checking [^ ]* v\([^ ]*\) -> v\([^ ]*\) (.*/\1 \2/p' "${out}")"
  checks="$(sed -n 's/^ *Checked \[[^]]*\] *\([0-9][0-9]*\) checks:.*/\1/p' "${out}")"
  if [ "${n}" -ne 1 ] || [ -z "${vers}" ] || [ -z "${checks}" ] || [ "${checks}" -lt 1 ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks did not run a readable comparison (cannot inspect)"
    rm -rf "${work}"; return 0
  fi
  if [ "${rc}" -ne 0 ] && ! grep -q 'semver requires new' "${out}"; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cargo-semver-checks failed (cannot inspect)"
    rm -rf "${work}"; return 0
  fi
  S_COMPARED=1
  rec="${work}/rec.txt"
  : >"${rec}"
  # 失敗した lint の id と、その項目を「lint<TAB>項目<TAB>場所」に直す。項目の行の形は lint ごとに違う
  # （", previously in file "・" previously at "・" in file "・" in "）ので、基準の clone の下の絶対パスの始まりで項目と場所に分ける。
  sub="${CARGO_TARGET_DIR}/semver-checks/"
  rc=0
  semver_items "${out}" "${sub}" "${work}/lints.txt" >"${work}/items.txt" || rc=$?
  if [ "${rc}" -ne 0 ] || [ ! -f "${work}/lints.txt" ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: cannot read the cargo-semver-checks output (cannot inspect)"
    rm -rf "${work}"; return 0
  fi
  # lint の分類。削除（R）だけ項目を読む。表に無い lint は検査不能。R の lint に項目が 1 つも無いのも読めない形。
  while IFS= read -r id; do
    id="$(printf '%s' "${id}" | tr -cd 'a-z0-9_')"
    rc=0
    cls="$(lint_class "${id}")" || rc=$?
    if [ "${rc}" -ne 0 ]; then
      S_UNK=$((S_UNK + 1)); log "${pkg}: cannot read the lint table (cannot inspect)"
    elif [ "${cls}" = "X" ]; then
      S_UNK=$((S_UNK + 1)); log "${pkg}: lint ${id} is not in the lint table (cannot inspect)"
    elif [ "${cls}" = "R" ] && ! grep -q "^${id}	" "${work}/items.txt"; then
      S_UNK=$((S_UNK + 1)); log "${pkg}: lint ${id} reported no item (cannot inspect)"
    fi
  done <"${work}/lints.txt"
  while IFS="$(printf '\t')" read -r lint item loc; do
    lint="$(printf '%s' "${lint}" | tr -cd 'a-z0-9_')"
    rc=0
    cls="$(lint_class "${lint}")" || rc=$?
    [ "${rc}" -eq 0 ] && [ "${cls}" = "R" ] || continue
    S_REMOVED=$((S_REMOVED + 1))
    st="unreadable"
    kind=""
    case "${lint}" in *field_missing) kind="field" ;; esac
    # 項目の名前に想定外の文字があれば、場所も読まない（log へ出す前に絞る）。
    if [ "${item}" != "$(printf '%s' "${item}" | tr -cd 'A-Za-z0-9_:.#[] ')" ]; then
      item="(unprintable item)"
      loc=""
    fi
    path="${loc%:*}"; line="${loc##*:}"
    case "${path}" in
      "${sub}"*)
        # 基準の clone の下の階層（版により 1〜2 段）は決め打ちせず、最初の /crates/ から後ろを相対パスにする。
        rest="${path#"${sub}"}"
        rel=""
        case "${rest}" in */crates/*) rel="crates/${rest#*/crates/}" ;; esac
        case "${rel}" in
          *..* | /* | "") rel="" ;;
          "${d}"/src/*.rs) ;;
          *) rel="" ;;
        esac
        if [ -n "${rel}" ] && [[ "${line}" =~ ^[0-9]+$ ]]; then
          f="${work}/src/${rel}"
          mkdir -p "${f%/*}"
          if [ -f "${f}" ] || git -C "${repo}" show "${sha}:${rel}" >"${f}" 2>/dev/null || { rm -f "${f}"; false; }; then
            st="$(dep_attr_at "${f}" "${line}" "${kind}")" || st="unreadable"
          fi
        fi
        ;;
    esac
    printf '%s\t%s\t%s\n' "${lint}" "${item}" "${st}" >>"${rec}"
  done <"${work}/items.txt"
  log "${pkg}: v${vers% *} -> v${vers#* } checks=${checks} removed-items=${S_REMOVED}"
  local jk code1 text
  rc=0
  dep_judge "${vers% *}" "${vers#* }" "${rec}" >"${work}/judge.txt" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    S_UNK=$((S_UNK + 1)); log "${pkg}: the DP1-DP3 judgement failed (cannot inspect)"
  fi
  while IFS="$(printf '\t')" read -r jk code1 text; do
    [ -n "${jk}" ] || continue
    if [ "${jk}" = "V" ]; then
      S_VIOL=$((S_VIOL + 1)); log "${pkg}: ${code1} ${text}"
    else
      S_UNK=$((S_UNK + 1)); log "${pkg}: cannot inspect: ${code1}"
    fi
  done <"${work}/judge.txt"
  rm -rf "${work}"
}

# 自己試験の見本。fixture_write <ケース> <repo>: 基準の版・基準のソース・今の版・今のソースを決め、基準をコミットして今を置く。
FIX_DEP1='#[deprecated(since = "1.0.0", note = "use keep")]'
fixture_write() {
  local c="$1" fx="$2" v0="1.0.0" v1="2.0.0" b="" n="pub fn keep() {}"
  case "${c}" in
    P1) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    P2) v0="0.1.0"; v1="0.2.0"; b="#[deprecated(since = \"0.1.0\", note = \"use keep\")]"$'\npub fn gone() {}\npub fn keep() {}' ;;
    P3) b=$'pub enum E {\n    A,\n    #[deprecated(since = "1.0.0", note = "n")]\n    B,\n}\npub trait T {\n    fn m(&self);\n    #[deprecated(since = "1.0.0", note = "n")]\n    fn old(&self) {}\n}\n/// doc\n#[deprecated(since = "1.0.0", note = "x")]\n#[must_use]\npub fn gone() -> u32 { 0 }\npub fn keep() {}'
      n=$'pub enum E {\n    A,\n}\npub trait T {\n    fn m(&self);\n}\npub fn keep() {}' ;;
    N1) b=$'pub fn gone() {}\npub fn keep() {}' ;;
    N2) v1="1.1.0"; b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    N3) b=$'pub enum E {\n    A,\n    B,\n}\npub fn keep() {}'; n=$'pub enum E {\n    A,\n}\npub fn keep() {}' ;;
    N4) v1="1.0.0"; b=$'#[deprecated]\npub fn old() {}\npub fn keep() {}'; n="${b}" ;;
    N5) b=$'#[deprecated(since = "2.0.0", note = "n")]\npub fn gone() {}\npub fn keep() {}' ;;
    N6) b="${FIX_DEP1}"$'\npub fn kept() {}\n/// doc\npub fn gone() {}\npub fn keep() {}'; n="${FIX_DEP1}"$'\npub fn kept() {}\npub fn keep() {}' ;;
    P4) b="${FIX_DEP1}"$'\n/* outer\n/* inner */\nstill outer */\npub fn gone() {}\npub fn keep() {}' ;;
    P5) b=$'pub trait T {\n    #[deprecated(since = "1.0.0", note = "n")]\n    type A;\n    fn m(&self);\n}\npub fn keep() {}'
      n=$'pub trait T {\n    fn m(&self);\n}\npub fn keep() {}' ;;
    N7) b="${FIX_DEP1} pub fn kept() {}"$'\npub fn gone() {}\npub fn keep() {}'; n="${FIX_DEP1} pub fn kept() {}"$'\npub fn keep() {}' ;;
    N8) b=$'pub enum E { A, #[deprecated(since = "1.0.0", note = "n")] B, C }\npub fn keep() {}'; n=$'pub enum E { A, C }\npub fn keep() {}' ;;
    N9) b=$'pub struct S {\n    #[deprecated(since = "1.0.0", note = "n")]\n    pub a: u32,\n    pub b: u32,\n}\npub fn keep() {}'
      n=$'pub struct S {\n    #[deprecated(since = "1.0.0", note = "n")]\n    pub a: u32,\n}\npub fn keep() {}' ;;
    N10) b=$'pub trait T {\n    type A;\n    fn m(&self);\n}\npub fn keep() {}'; n=$'pub trait T {\n    fn m(&self);\n}\npub fn keep() {}' ;;
    N11) b=$'#[r#deprecated]\npub fn gone() {}\npub fn keep() {}' ;;
    N12) b=$'pub fn gone() {\n    let deprecated = 1;\n}\npub fn keep() {}'; n=$'pub fn keep() {}' ;;
    N13) b=$'#[deprecated(\n    since = "1.0.0",\n    note = "n"\n)]\npub fn gone() {}\npub fn keep() {}' ;;
    N14) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'pub fn keep() {\n    let deprecated = 1;\n}' ;;
    N15) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    N16) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'include!("gen.rs");\npub fn keep() {}' ;;
    N17) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'#[path = "../x.rs"]\nmod x;\npub fn keep() {}' ;;
    N18) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'pub fn keep() {}' ;;
    N19) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'use core::include as inc;\ninc!("gen.rs");\npub fn keep() {}' ;;
    N20) b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}'; n=$'macro_rules! m { ($a:meta) => { #[$a] mod x; } }\nm!(path = "../x.rs");\npub fn keep() {}' ;;
    V1) v1="0.9.0"; b="${FIX_DEP1}"$'\npub fn gone() {}\npub fn keep() {}' ;;
    *) die2 "unknown fixture case" ;;
  esac
  rm -rf "${fx}"
  mkdir -p "${fx}/crates/fixture/src"
  printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v0}" >"${fx}/crates/fixture/Cargo.toml"
  printf '%s\n' "${b}" >"${fx}/crates/fixture/src/lib.rs"
  git -C "${fx}" init -q
  git -C "${fx}" add -A
  git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  FIX_SHA="$(git -C "${fx}" rev-parse HEAD)"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v1}" >"${fx}/crates/fixture/Cargo.toml"
  printf '%s\n' "${n}" >"${fx}/crates/fixture/src/lib.rs"
  # 今の木にだけ置く追加の入れ物（基準のコミットの後。src の外・生成物・リンクから取り込む形）。
  case "${c}" in
    N15) ln -s ../Cargo.toml "${fx}/crates/fixture/src/link.rs" ;;
    N16|N19) printf 'pub fn extra() {}\n' >"${fx}/crates/fixture/src/gen.rs" ;;
    N17|N20) printf 'pub fn x() {}\n' >"${fx}/crates/fixture/x.rs" ;;
    N18) printf 'pub fn keep() {}\n' >"${fx}/crates/fixture/lib2.rs"; printf '\n[lib]\npath = "lib2.rs"\n' >>"${fx}/crates/fixture/Cargo.toml" ;;
    *) : ;;
  esac
}
# result_code: scan_crate の後のグローバルから 0・1・2 を決める（違反が先、次に検査不能）。
result_code() {
  if [ "${S_VIOL}" -gt 0 ]; then echo 1; elif [ "${S_UNK}" -gt 0 ]; then echo 2; else echo 0; fi
}
# ケース:期待。P* は 0（削除が 1 件以上と数えられること）、N* は 1（違反の例。N8 は 2: 1 行の enum の variant は読めない。N11〜N20 も 2: 許可リストの外の deprecated の形・識別子 deprecated との数の不一致・src 内のリンク・include!・別名の include・マクロの括弧の中の path・src の外を指す path・[lib] path が src の外は検査不能）、V1 は 2（版を下げた）。
SELF_CASES="P1:0 P2:0 P3:0 P4:0 P5:0 N1:1 N2:1 N3:1 N4:1 N5:1 N6:1 N7:1 N8:2 N9:1 N10:1 N11:2 N12:2 N13:2 N14:2 N15:2 N16:2 N17:2 N18:2 N19:2 N20:2 V1:2"
self_test() {
  local fx="${TMP}/fixture" c exp got
  for c in ${SELF_CASES}; do
    exp="${c#*:}"; c="${c%%:*}"
    fixture_write "${c}" "${fx}"
    # 見本の log は静かにする（本走査の出力と混ぜない）。
    scan_crate "${fx}" "${FIX_SHA}" fandhe-auth-fixture >"${TMP}/st.log" 2>&1
    got="$(result_code)"
    log "self-test ${c}: violations=${S_VIOL} cannot-inspect=${S_UNK} removed=${S_REMOVED} result=${got} expected=${exp}"
    if [ "${S_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    case "${c}" in
      N4) ;;
      *) if [ "${S_REMOVED}" -lt 1 ]; then echo "error: self-test ${c}: no removed item was counted (detector abnormal)" >&2; exit 1; fi ;;
    esac
    if [ "${got}" != "${exp}" ]; then
      echo "error: self-test ${c} mismatch (detector abnormal)" >&2
      exit 1
    fi
  done
  rm -rf "${fx}"
}
# 出力の見出しの読み（failure と warning の両方・lint ごとの項目の行の形）。
parse_test() {
  local o="${TMP}/semver-sample.txt" base="/x/semver-checks/" items lints
  printf '%s\n' '--- failure function_missing: pub fn removed or renamed ---' '' 'Failed in:' "  function a::b, previously in file ${base}h/crates/c/src/lib.rs:3" '' \
    '--- warning trait_removed_associated_type: assoc type removed ---' '' 'Failed in:' "  associated type T::A, previously at ${base}h/crates/c/src/lib.rs:7" '' \
    '--- warning macro_no_longer_exported: macro ---' '' 'Failed in:' "  macro m in ${base}h/crates/c/src/lib.rs:9" '' >"${o}"
  semver_items "${o}" "${base}" "${TMP}/semver-lints.txt" >"${TMP}/semver-items.txt"
  items="$(tr '\t' '|' <"${TMP}/semver-items.txt" | tr '\n' ';')"
  lints="$(tr '\n' ';' <"${TMP}/semver-lints.txt")"
  [ "${lints}" = "function_missing;trait_removed_associated_type;macro_no_longer_exported;" ] || { echo "error: self-test output parse (lints) mismatch (detector abnormal)" >&2; exit 1; }
  [ "${items}" = "function_missing|function a::b|${base}h/crates/c/src/lib.rs:3;trait_removed_associated_type|associated type T::A|${base}h/crates/c/src/lib.rs:7;macro_no_longer_exported|macro m|${base}h/crates/c/src/lib.rs:9;" ] || { echo "error: self-test output parse (items) mismatch (detector abnormal)" >&2; exit 1; }
  log "self-test output parse (failure, warning and per-lint item forms): ok"
}
# 途中の失敗は検査不能（2）になること（find・sort・dep_scan_static・dep_judge が失敗を返す見本で、合格の見本 P1 に当てる）。
fault_test() {
  local fx="${TMP}/fixture" fn got
  for fn in find sort dep_scan_static dep_judge; do
    fixture_write P1 "${fx}"
    case "${fn}" in
      find) find() { return 3; } ;;
      sort) sort() { return 3; } ;;
      dep_scan_static) dep_scan_static() { return 3; } ;;
      dep_judge) dep_judge() { return 3; } ;;
    esac
    scan_crate "${fx}" "${FIX_SHA}" fandhe-auth-fixture >"${TMP}/st.log" 2>&1
    got="$(result_code)"
    unset -f "${fn}"
    case "${fn}" in
      dep_scan_static | dep_judge) source "${DIR}/deprecation-lib.sh" ;;
    esac
    log "self-test fault ${fn}: violations=${S_VIOL} cannot-inspect=${S_UNK} result=${got} expected=2"
    if [ "${got}" != 2 ]; then
      echo "error: self-test fault ${fn}: a failure in the middle did not give cannot-inspect (detector abnormal)" >&2
      exit 1
    fi
  done
  # lint の表に無い lint が失敗に出たとき・表の版が道具の版と違うときも検査不能（2）。
  local lf="${LINTS_FILE}" lv="${LINTS_VER}"
  fixture_write P1 "${fx}"
  grep -vxF 'R function_missing' "${lf}" >"${TMP}/lints.cut"
  LINTS_FILE="${TMP}/lints.cut"
  scan_crate "${fx}" "${FIX_SHA}" fandhe-auth-fixture >"${TMP}/st.log" 2>&1
  got="$(result_code)"; LINTS_FILE="${lf}"
  log "self-test fault unclassified lint: violations=${S_VIOL} cannot-inspect=${S_UNK} result=${got} expected=2"
  [ "${got}" = 2 ] || { echo "error: self-test fault unclassified lint did not give cannot-inspect (detector abnormal)" >&2; exit 1; }
  LINTS_VER="0.0.0"
  scan_crate "${fx}" "${FIX_SHA}" fandhe-auth-fixture >"${TMP}/st.log" 2>&1
  got="$(result_code)"; LINTS_VER="${lv}"
  log "self-test fault lint table version: violations=${S_VIOL} cannot-inspect=${S_UNK} result=${got} expected=2"
  [ "${got}" = 2 ] || { echo "error: self-test fault lint table version did not give cannot-inspect (detector abnormal)" >&2; exit 1; }
  rm -rf "${fx}"
}
self_test
parse_test
fault_test
log "self-test passed"

TOTAL_VIOL=0 TOTAL_UNK=0 COMPARED=0 SKIPPED=0
for pkg in "${TARGET_PKGS[@]}"; do
  scan_crate "${ROOT_DIR}" "${BASE_SHA}" "${pkg}"
  TOTAL_VIOL=$((TOTAL_VIOL + S_VIOL)); TOTAL_UNK=$((TOTAL_UNK + S_UNK))
  COMPARED=$((COMPARED + S_COMPARED)); SKIPPED=$((SKIPPED + S_SKIPPED))
done
EXPECT=$(( ${#TARGET_PKGS[@]} - SKIPPED ))
log "targets=${#TARGET_PKGS[@]} no-baseline=${SKIPPED} compared=${COMPARED} violations=${TOTAL_VIOL} cannot-inspect=${TOTAL_UNK}"
if [ "${TOTAL_VIOL}" -gt 0 ]; then
  log "LIB-9 rule violation(s) found (DP0-DP3, the writer's proposal; a human decides)"
  exit 1
fi
if [ "${TOTAL_UNK}" -gt 0 ] || [ "${COMPARED}" -lt "${EXPECT}" ] || [ "${EXPECT}" -lt 1 ]; then
  die2 "cannot inspect (compared ${COMPARED} of ${EXPECT} crate(s), cannot-inspect=${TOTAL_UNK})"
fi
log "no DP0-DP3 violation against the baseline (publication of the deprecated version, the migration period and the change log are not checked)"
