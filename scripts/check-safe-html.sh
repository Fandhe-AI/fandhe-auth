#!/usr/bin/env bash
# HTML の出力が SafeHtml に限られることを走査する（TASK-771 (2/8)・UISF-2・UISF-18）。
# `SafeHtml` の値は型で閉じているが、コンパイル時の定数は `html_literal!` の外の手書きの `impl Markup` と
# `SafeHtml::__from_markup` の直接の呼び出しからも入れられる。これは型では塞げないため、ソースを走査して数える。
# この走査は発見的で、人のレビュー（TASK-83）の代わりにならず、UISF-2 を「確定」にする根拠にもならない（CG-2・ACPT-7）。
# 本体は画面を描かない（LIB-1・LIB-3。描画は Hub）。Hub 側の描画・CSP の代わりにもならない。
# 検査を外す引数・環境変数・例外の許可リストは作らない（DPOL-30〜32）。呼び出し元: `make html-scan`。
# `make check`・CI への結線は TASK-771 (8/8)（#5802）。
#
# 走査の対象: `git ls-files --cached --others --exclude-standard -- crates/` の全ファイル（target/ などの無視された生成物は入らない）。
#   合否に入る範囲は本番メンバー（PROD_DIRS）。試験専用メンバー（TEST_ONLY_DIRS）の H1・H2・H3 は参考の警告（`T:` 付き）で、合否に入れない。
#   分類は scripts/check-crypto-primitives.sh の PROD_DIRS・TEST_ONLY_DIRS と同じ表に保つ。
#
# 規則（合否 = 1 件でも違反）:
#   H1: 定義のファイル（DEF_FILE）の外の `*.rs` に、識別子 `Markup` が出ること。マクロの展開はソースに現れないため、
#       定義の外の出現は SafeHtml の迂回の候補（複数行の impl・`use … as` の別名・`<M: Markup>` の束縛もこれで拾う）。コメントと試験の範囲も数える
#   H2: 同じく定義のファイルの外に、識別子 `__from_markup` が出ること
#   H0: 定義のファイルの指紋。コメント行を除き `Markup` または `__from_markup` を含む行が、下の EXPECT_DEF と完全一致で 1 回ずつであること。
#       これは opt-out の許可リストではなく定義の固定で、期待を変えるのは定義の変更を人がレビューしたときだけ。定義のファイルが無い・読めないときは 2
#   H3: 本番メンバーの `src/` の下の `*.rs`（tests/・benches/・examples/ は除く）に、SafeHtml を通さない HTML のタグの形のリテラルがあること。
#       対象は小文字のタグ名の表（TAGS。`<` または `</` の直後）、同じ行で `"` の後ろにある大小文字を問わないタグ名、`<!doctype`・`<!--`。
#       除外: コメント行（`//` で始まる行）、同じ行の 1 行の `html_literal!("…")`、列 0 の `#[cfg(test)]` の直後の行が列 0 の `mod 名前 {` のときのその範囲（次の列 0 の `}` まで）
# 境界: 利用者の値の挿入（`format!`・`push_str` 等）は 4/8（#5798）、インラインスクリプト・イベント属性は 5/8（#5799）、
#   エスケープの網羅は 3/8（#5797）で扱い、ここには足さない。
# 限界: マクロ（paste・concat_idents 等）で作った識別子、`include!`・`#[path]` で取り込む別拡張子のファイルは見えない。
#   H3: 複数行の・raw string の `html_literal!` の引数は取り除けず誤検出になる（fail-safe）。`/* */` のブロックコメントは除かない。
#   試験の範囲の除外は rustfmt の整形（列 0 の `#[cfg(test)]` と `mod`）が前提。表に無いタグ名・大小文字の混じった名前（`"` の前のもの）は拾わない。
#   小文字の 1 文字のタグ名（`<a`・`<b`・`<i`・`<p`）は `a<b {` のような式にも当たる（誤検出は名前を変えて直す方向で、fail-safe）。
#
# 実行のたびに自己試験を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は規則 ID・件数・相対パス:行だけ（絶対パス・行の中身は出さない）。終了コード: 0 = 合格、1 = 違反（または自己試験の失敗）、2 = 検査不能（fail-closed）。
# shellcheck disable=SC2016 # `$crate` は展開しない固定文字列（マクロの本文の照合用）
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
export LC_ALL=C

for c in git grep tr mktemp sed awk sort; do
  require_cmd "${c}" || exit 2
done
cd "${ROOT_DIR}"

# 本番対象・試験専用のディレクトリ（crates/<名前>）。scripts/check-crypto-primitives.sh と同じ分類に保つ。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(hub-stub console-stub it-harness e2e-harness load-harness trial-deps)

# Markup・__from_markup の定義のファイルと、そこに現れてよい行（行頭・行末の空白を除いた全文）。
DEF_FILE='crates/core/src/ui_safety.rs'
EXPECT_DEF=(
  'pub const fn __from_markup<M: Markup>() -> SafeHtml {'
  'pub trait Markup {'
  'impl $crate::ui_safety::Markup for M {'
  '$crate::ui_safety::SafeHtml::__from_markup::<M>()'
)

BL='(^|[^[:alnum:]_])'
BR='([^[:alnum:]_]|$)'
H1RE="${BL}Markup${BR}"
H2RE="${BL}__from_markup${BR}"
TAGS='html|head|body|form|input|button|script|style|div|span|p|a|img|iframe|frame|meta|link|title|ul|ol|li|table|tr|td|th|label|section|main|nav|header|footer|h[1-6]|br|hr|b|i|em|strong|svg|template|object|embed|base|textarea|select|option|noscript|pre|code'
H3_LOWER="<(/)?(${TAGS})([[:space:]/>]|\$)"
H3_ANY="\"[^\"]*<(/)?(${TAGS})([[:space:]/>]|\$)"
H3_DECL='<![dD][oO][cC][tT][yY][pP][eE]|<!--'

# run_grep <出力先> <規則> <file> <grep の引数>...: 標準入力を grep し、一致した行を `規則<TAB>file:行` で出力先へ足す。
# grep の終了コードが 0（一致）・1（なし）以外なら検査不能（2）で止める。
run_grep() {
  local out="$1" rule="$2" file="$3" rc=0 g
  shift 3
  g="${out}.grep"
  grep -n "$@" >"${g}" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    rm -f -- "${g}"
    log "error: grep failed (rule ${rule}); cannot inspect"
    exit 2
  fi
  # file は sed のプログラムへ展開しない。行番号だけを sed で取り出し、パスは引用付きの printf の引数で組み立てる。
  local ln
  while IFS= read -r ln || [ -n "${ln}" ]; do
    printf '%s\t%s:%s\n' "${rule}" "${file}" "${ln}" >>"${out}"
  done < <(sed 's/:.*//' "${g}")
  rm -f -- "${g}"
}

# has_match <grep の引数>... <file>: 0（一致）・1（なし）だけを通常として返す。2 以上は検査不能で、終了コード 2 で止める。
has_match() {
  local rc=0
  grep -q "$@" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    log "error: grep failed (exit ${rc}); cannot inspect"
    exit 2
  fi
  return "${rc}"
}

# count_lines <式> <file>: 行頭一致の件数を COUNT に入れる。grep -c の 1（0 件）は通常、2 以上は検査不能（2）。
COUNT=0
count_lines() {
  local rc=0
  COUNT="$(grep -c -- "$1" "$2")" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    log "error: grep failed (exit ${rc}); cannot inspect"
    exit 2
  fi
}

# show_lines <式> <file> <sed の式>: 行頭一致の行を整形して stderr へ出す。
show_lines() {
  local rc=0 g
  g="$(grep -- "$1" "$2")" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    log "error: grep failed (exit ${rc}); cannot inspect"
    exit 2
  fi
  [ -n "${g}" ] && printf '%s\n' "${g}" | sed "$3" >&2
  return 0
}

# in_list <値> <配列の要素>...
in_list() {
  local v="$1" x
  shift
  for x in "$@"; do
    [ "${x}" = "${v}" ] && return 0
  done
  return 1
}

# non_empty <件数>: 合否の範囲の対象が 0 件のまま合格にしない。
non_empty() { [ "$1" -gt 0 ]; }

# scan_ident <出力先> <file>: H1・H2（定義のファイルの外の識別子）。
# shellcheck disable=SC2094 # file は読む入力で、出力先とは別のファイル
scan_ident() {
  run_grep "$1" H1 "$2" -E -- "${H1RE}" <"$2"
  run_grep "$1" H2 "$2" -E -- "${H2RE}" <"$2"
}

# h3_filter <file>: コメント行・試験の mod の範囲を空行にし、行番号を保ったまま標準出力へ出す。
# 列 0 の `#[cfg(test)]` の直後の行が列 0 の `mod 名前 {` のときだけ、次の列 0 の `}` までを除く（1 行で閉じる mod は範囲にしない）。
h3_filter() {
  awk '
    BEGIN { cfg = 0; intest = 0 }
    {
      line = $0
      if (intest) { if (line ~ /^}/) { intest = 0 } ; print ""; next }
      if (cfg && line ~ /^mod [A-Za-z0-9_]+ \{/) {
        cfg = 0
        if (line !~ /\}[ \t]*$/) { intest = 1 }
        print ""; next
      }
      cfg = (line == "#[cfg(test)]")
      if (line ~ /^[ \t]*\/\//) { print ""; next }
      print line
    }
  ' "$1"
}

# scan_h3 <出力先> <file>: H3。
# shellcheck disable=SC2094 # file は読む入力で、出力先とは別のファイル
scan_h3() {
  local out="$1" f="$2" flt="${1}.h3f" raw="${1}.h3r"
  h3_filter "${f}" | sed -E 's/html_literal!\("([^"\\]|\\.)*"\)//g' >"${flt}" || {
    log "error: h3 filter failed; cannot inspect"
    exit 2
  }
  : >"${raw}"
  run_grep "${raw}" H3 "${f}" -E -- "${H3_LOWER}" <"${flt}"
  run_grep "${raw}" H3 "${f}" -E -i -- "${H3_ANY}" <"${flt}"
  run_grep "${raw}" H3 "${f}" -E -- "${H3_DECL}" <"${flt}"
  sort -u "${raw}" >>"${out}" || {
    log "error: sort failed; cannot inspect"
    exit 2
  }
  rm -f -- "${flt}" "${raw}"
}

# check_h0 <出力先> <file>: 定義のファイルの指紋を EXPECT_DEF と照合する。ファイルが読めなければ検査不能（2）。
check_h0() {
  local out="$1" f="$2" rc=0 a="${1}.h0a" b="${1}.h0b" ln n c i hit
  local seen=()
  [ -f "${f}" ] && [ -r "${f}" ] || {
    log "error: definition file not readable; cannot inspect"
    exit 2
  }
  grep -n -v -E '^[[:space:]]*//' "${f}" >"${a}" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    log "error: grep failed (rule H0); cannot inspect"
    exit 2
  fi
  rc=0
  grep -E 'Markup|__from_markup' "${a}" >"${b}" || rc=$?
  if [ "${rc}" -gt 1 ]; then
    log "error: grep failed (rule H0); cannot inspect"
    exit 2
  fi
  for i in "${!EXPECT_DEF[@]}"; do seen[i]=0; done
  while IFS= read -r ln || [ -n "${ln}" ]; do
    n="${ln%%:*}"
    c="${ln#*:}"
    c="${c#"${c%%[![:space:]]*}"}"
    c="${c%"${c##*[![:space:]]}"}"
    hit=0
    for i in "${!EXPECT_DEF[@]}"; do
      if [ "${seen[i]}" -eq 0 ] && [ "${c}" = "${EXPECT_DEF[i]}" ]; then
        seen[i]=1
        hit=1
        break
      fi
    done
    [ "${hit}" -eq 1 ] || printf 'H0\t%s:%s\n' "${f}" "${n}" >>"${out}"
  done <"${b}"
  for i in "${!EXPECT_DEF[@]}"; do
    [ "${seen[i]}" -eq 1 ] || printf 'H0\t%s:missing-%s\n' "${f}" "${i}" >>"${out}"
  done
  rm -f -- "${a}" "${b}"
}

ST_FAIL=0
fail_selftest() {
  log "FAIL selftest $1: $2"
  ST_FAIL=1
}

# expect_count <S 名> <規則> <pos|neg> <出力ファイル>: 規則の検出が 1 件以上（pos）・0 件（neg）であることを確かめる。
expect_count() {
  local n
  count_lines "^$2	" "$4"
  n="${COUNT}"
  case "$3" in
    pos) [ "${n}" -ge 1 ] || fail_selftest "$1" "$2 not detected" ;;
    neg) [ "${n}" -eq 0 ] || fail_selftest "$1" "$2 false positive" ;;
  esac
}

selftest() {
  local t out rc
  t="$(mktemp -d)" || {
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  }
  out="${t}/out"
  : >"${out}"
  # mk <名前> <行>...: fixture を作る（1 引数 1 行）。
  mk() {
    local name="$1"
    shift
    printf '%s\n' "$@" >"${t}/${name}" || { rm -rf -- "${t}"; log "error: cannot write fixture (${name}); cannot inspect"; exit 2; }
  }
  # 検出の確認 <S 名> <ident|h3> <規則> <pos|neg> <fixture>
  chk() {
    : >"${out}"
    case "$2" in
      ident) scan_ident "${out}" "${t}/$5" ;;
      h3) scan_h3 "${out}" "${t}/$5" ;;
    esac
    expect_count "$1" "$3" "$4" "${out}"
  }

  # 陽性対照
  mk p1.rs 'impl Markup for X { const TEXT: &'"'"'static str = "<p>"; }'
  chk S1 ident H1 pos p1.rs
  mk p2.rs 'use fandhe_auth_core::ui_safety::Markup as M;'
  chk S2 ident H1 pos p2.rs
  mk p3.rs 'impl<T> fandhe_auth_core::ui_safety::' '  Markup for T {'
  chk S3 ident H1 pos p3.rs
  mk p4.rs 'let h = SafeHtml::__from_markup::<X>();'
  chk S4 ident H2 pos p4.rs
  mk p5.rs 'let f = SafeHtml::__from_markup::<X>;'
  chk S5 ident H2 pos p5.rs
  mk p6.rs 'let f = SafeHtml::r#__from_markup::<X>;'
  chk S6 ident H2 pos p6.rs
  mk p7.rs 'let s = String::from("<form method=\"post\">");'
  chk S7 h3 H3 pos p7.rs
  mk p8.rs 'let s = "<SCRIPT>";'
  chk S8 h3 H3 pos p8.rs
  mk p9.rs 'let s = "<!DOCTYPE html>";'
  chk S9 h3 H3 pos p9.rs
  mk p10.rs 'let s = "</div>";'
  chk S10 h3 H3 pos p10.rs
  mk p11.rs 'let s = "<!-- x -->";'
  chk S11 h3 H3 pos p11.rs
  # 試験の範囲の遮蔽: #[cfg(test)] の直後が mod でなければ、その後ろの本番のコードは見える
  mk p12.rs '#[cfg(test)]' 'use std::fmt;' 'fn prod() -> &'"'"'static str {' '    "<p>"' '}'
  chk S12 h3 H3 pos p12.rs
  # 1 行で閉じる試験の mod は範囲にしない
  mk p13.rs '#[cfg(test)]' 'mod t {}' 'fn prod() -> &'"'"'static str {' '    "<p>"' '}'
  chk S13 h3 H3 pos p13.rs
  # 試験の範囲の後ろの本番のコードは見える
  mk p14.rs '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = "<p>"; }' '}' 'fn prod() -> &'"'"'static str {' '    "<div>"' '}'
  chk S14 h3 H3 pos p14.rs
  # 同じ行に html_literal! の外のタグがあれば検出する
  mk p15.rs 'let s = (html_literal!("<p>"), "<div>");'
  chk S15 h3 H3 pos p15.rs

  # H0: 期待どおり・余分・欠け
  mk d_ok.rs '// Markup の定義' '    pub const fn __from_markup<M: Markup>() -> SafeHtml {' '/// impl Markup for X' 'pub trait Markup {' '  impl $crate::ui_safety::Markup for M {  ' '$crate::ui_safety::SafeHtml::__from_markup::<M>()'
  : >"${out}"
  check_h0 "${out}" "${t}/d_ok.rs"
  expect_count S16 H0 neg "${out}"
  mk d_extra.rs 'pub const fn __from_markup<M: Markup>() -> SafeHtml {' 'pub trait Markup {' 'impl $crate::ui_safety::Markup for M {' '$crate::ui_safety::SafeHtml::__from_markup::<M>()' 'impl Markup for Evil {'
  : >"${out}"
  check_h0 "${out}" "${t}/d_extra.rs"
  expect_count S17 H0 pos "${out}"
  mk d_missing.rs 'pub const fn __from_markup<M: Markup>() -> SafeHtml {' 'pub trait Markup {' 'impl $crate::ui_safety::Markup for M {'
  : >"${out}"
  check_h0 "${out}" "${t}/d_missing.rs"
  expect_count S18 H0 pos "${out}"
  mk d_dup.rs 'pub const fn __from_markup<M: Markup>() -> SafeHtml {' 'pub trait Markup {' 'impl $crate::ui_safety::Markup for M {' '$crate::ui_safety::SafeHtml::__from_markup::<M>()' '$crate::ui_safety::SafeHtml::__from_markup::<M>()'
  : >"${out}"
  check_h0 "${out}" "${t}/d_dup.rs"
  expect_count S19 H0 pos "${out}"

  # 陰性対照
  mk n1.rs 'fn f() -> Vec<Option<B>> { Vec::new() }' 'impl<B> Foo<B> { }' 'let c = x < b;' 'let s = SecretString(<redacted>);'
  chk S20 h3 H3 neg n1.rs
  mk n2.rs 'let h = html_literal!("<p>");'
  chk S21 h3 H3 neg n2.rs
  mk n3.rs '/// <p> の例' '//! <div>' '    // "<form>"'
  chk S22 h3 H3 neg n3.rs
  mk n4.rs '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = "<p>"; }' '}'
  chk S23 h3 H3 neg n4.rs
  mk n5.rs 'struct MarkupLike;' 'fn my__from_markup_x() {}'
  : >"${out}"
  scan_ident "${out}" "${t}/n5.rs"
  expect_count S24 H1 neg "${out}"
  expect_count S24 H2 neg "${out}"
  mk n6.rs 'fn clean() -> u32 { 1 }'
  : >"${out}"
  scan_ident "${out}" "${t}/n6.rs"
  scan_h3 "${out}" "${t}/n6.rs"
  [ ! -s "${out}" ] || fail_selftest S25 "clean fixture produced findings"

  # 記号・空白を含むファイル名でも、名前が sed の式に入らず、そのまま報告される
  mk 'x|;e id;#&\1 y.rs' 'let s = "<div>";'
  : >"${out}"
  scan_h3 "${out}" "${t}/x|;e id;#&\\1 y.rs"
  count_lines '^H3	' "${out}"
  [ "${COUNT}" -eq 1 ] || fail_selftest S26 "special file name not reported once"

  # grep が 2 を返す（読み取り不能なファイル）場合は、未検出（1）に畳まず終了コード 2 で止まる
  rc=0
  (has_match -E 'x' "${t}/no-such-file" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S27 "has_match did not stop with 2 (got ${rc})"
  rc=0
  (count_lines 'x' "${t}/no-such-file" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S27 "count_lines did not stop with 2 (got ${rc})"
  rc=0
  (check_h0 "${out}" "${t}/no-such-file" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S28 "check_h0 on a missing file did not stop with 2 (got ${rc})"
  ! non_empty 0 || fail_selftest S29 "empty target accepted"
  non_empty 1 || fail_selftest S29 "non-empty target rejected"
  rm -rf -- "${t}"
  if [ "${ST_FAIL}" -ne 0 ]; then
    exit 1
  fi
  log "selftest ok"
}

selftest

# 分類の照合: 表の重複・ルート Cargo.toml の members の分類漏れは検査不能（2）。
for p in "${PROD_DIRS[@]}"; do
  if in_list "${p}" "${TEST_ONLY_DIRS[@]}"; then
    log "error: crate classified as both production and test-only: ${p}; cannot inspect"
    exit 2
  fi
done
MEMBERS="$(grep -o '"crates/[^"/]*"' Cargo.toml | tr -d '"')" || {
  log "error: cannot read workspace members; cannot inspect"
  exit 2
}
for m in ${MEMBERS}; do
  name="${m#crates/}"
  if ! in_list "${name}" "${PROD_DIRS[@]}" && ! in_list "${name}" "${TEST_ONLY_DIRS[@]}"; then
    log "error: workspace member not classified (add to PROD_DIRS or TEST_ONLY_DIRS): ${name}; cannot inspect"
    exit 2
  fi
done

# 一時ファイルは実行者専用の mktemp -d の中に置く（予測できる名前を共有の一時領域へ作らない。CWE-59）。
WORK="$(mktemp -d)" || {
  log "error: cannot create temp dir; cannot inspect"
  exit 2
}
LIST="${WORK}/list"
OUT="${WORK}/out"
TMP="${WORK}/tmp"
trap 'rm -rf -- "${WORK}"' EXIT
if ! { : >"${LIST}" && : >"${OUT}" && : >"${TMP}"; }; then
  log "error: cannot create temp files; cannot inspect"
  exit 2
fi
git ls-files -z --cached --others --exclude-standard -- crates/ >"${LIST}" || {
  log "error: git ls-files failed; cannot inspect"
  exit 2
}

# 定義のファイルは H0 で指紋を照合する（H1・H2 の対象からは外すが、除外ではなく固定）。
check_h0 "${OUT}" "${DEF_FILE}"
# NUL 区切りの一覧を read -d '' で読み、完全一致で所属を判定する（BSD grep は -z 非対応で可搬でない）。
def_found=0
while IFS= read -r -d '' p; do
  if [ "${p}" = "${DEF_FILE}" ]; then
    def_found=1
    break
  fi
done <"${LIST}"
if [ "${def_found}" -ne 1 ]; then
  log "error: definition file is not in the scan list; cannot inspect"
  exit 2
fi

prod_n=0
test_n=0
nonreg_n=0
while IFS= read -r -d '' p; do
  case "${p}" in
    *[[:cntrl:]]*)
      log "error: path with control characters; cannot inspect"
      exit 2
      ;;
  esac
  top="${p#crates/}"
  top="${top%%/*}"
  if in_list "${top}" "${PROD_DIRS[@]}"; then
    scope='prod'
  elif in_list "${top}" "${TEST_ONLY_DIRS[@]}"; then
    scope='test'
  else
    log "error: file under unclassified crates/${top}; cannot inspect"
    exit 2
  fi
  # `[ -f ]` が偽のパスは走査できない。本番の範囲の件数だけを警告で出す（合否は変えない）。
  if [ ! -f "${p}" ]; then
    [ "${scope}" != prod ] || nonreg_n=$((nonreg_n + 1))
    continue
  fi
  if [ "${scope}" = prod ]; then
    prod_n=$((prod_n + 1))
    case "${p}" in
      *.rs)
        [ "${p}" = "${DEF_FILE}" ] || scan_ident "${OUT}" "${p}"
        case "${p}" in
          crates/*/src/*) scan_h3 "${OUT}" "${p}" ;;
        esac
        ;;
    esac
  else
    test_n=$((test_n + 1))
    # 試験専用の範囲は参考。規則の結果を T: 付きに付け替えて、合否の集計に入れない。
    : >"${TMP}"
    case "${p}" in
      *.rs)
        scan_ident "${TMP}" "${p}"
        case "${p}" in
          crates/*/src/*) scan_h3 "${TMP}" "${p}" ;;
        esac
        ;;
    esac
    sed 's/^/T:/' "${TMP}" >>"${OUT}"
  fi
done <"${LIST}"

if [ "${nonreg_n}" -gt 0 ]; then
  log "warn: ${nonreg_n} non-regular tracked path(s) in production scope skipped"
fi

non_empty "${prod_n}" || {
  log "error: no files in the production scope; cannot inspect"
  exit 2
}

# 規則ごとの件数と検出の行を出す。
report() { # <規則名> <ラベル>
  count_lines "^$1	" "${OUT}"
  REPORTED="${COUNT}"
  log "$2: ${REPORTED}"
  show_lines "^$1	" "${OUT}" 's/^[^	]*	/  /'
}

fails=0
for r in H0 H1 H2 H3; do
  report "${r}" "${r}"
  fails=$((fails + REPORTED))
done
count_lines '^T:' "${OUT}"
tn="${COUNT}"
log "warning test-only crates (advisory, not counted): ${tn}"
show_lines '^T:' "${OUT}" 's/^T://;s/\t/ /g;s/^/  /'

log "scanned: production files ${prod_n}, test-only files ${test_n}; violations ${fails}"
if [ "${fails}" -gt 0 ]; then
  exit 1
fi
