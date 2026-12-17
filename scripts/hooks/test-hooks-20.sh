#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 20（TASK-717 (4/8)・LIB-9）。deprecation-lib.sh の判定を、道具を使わずに流す。
# 規則 DP0〜DP3 の違反の例が検出されること（陰性）と、正しい形が通ること（陽性対照）を確かめる。cargo は要らない。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"
# shellcheck source=../deprecation-lib.sh
source "${HOOKS_DIR}/../deprecation-lib.sh"
# shellcheck source=../lintcfg-lib.sh
source "${HOOKS_DIR}/../lintcfg-lib.sh"

cd "${work_dir}"
dp_dir="${work_dir}/deprecation"
mkdir -p "${dp_dir}"

# dp_eq <名前> <期待> <実際>
dp_eq() {
  if [ "$2" = "$3" ]; then
    pass "deprecation: $1 -> $2"
  else
    fail "deprecation: $1 -> $2" "got $3"
  fi
}

# dep_major_raised
for c in "1.0.0 2.0.0 major" "0.1.0 0.2.0 major" "0.0.1 0.0.2 major" "0.0.0 0.0.1 major" "0.1.0 1.0.0 major" \
  "1.0.0 1.1.0 no" "0.1.0 0.1.1 no" "1.0.0 1.0.0 no" "1.2.3 1.2.4 no" \
  "1.0.0 0.9.0 bad" "1.0.0 2.0.0-alpha bad" "1.0 2.0.0 bad" "unknown 1.0.0 bad" "1.0.0 2.0.0+x bad"; do
  # shellcheck disable=SC2086
  set -- ${c}
  dp_eq "major_raised $1 -> $2" "$3" "$(dep_major_raised "$1" "$2")"
done

# dep_attr_at: 属性の取り方
cat >"${dp_dir}/a.rs" <<'EOT'
/// doc
#[deprecated(since = "1.0.0", note = "use keep")]
pub fn single() {}
pub fn plain() {}
#[deprecated(
    since = "1.1.0",
    note = "x (y)"
)]
/// doc
#[must_use]
pub fn multi() -> u32 { 0 }

pub fn after_blank() {}
pub enum E { A, #[deprecated(since="1.0.0", note="n")] B, C }
#[deprecated]
pub fn bare() {}
#[deprecated = "x"]
pub fn namevalue() {}
#[deprecated(since = "1.0.0")]
pub fn nonote() {}
#[deprecated(since = "1.0.0", note = "")]
pub fn emptynote() {}
#[deprecated(since = "1.0", note = "n")]
pub fn badsince() {}
#[cfg_attr(feature = "x", deprecated(since = "1.0.0", note = "n"))]
pub fn cfgattr() {}
// #[deprecated]
pub fn commented() {}
#[deprecated(since = "1.0.0", note = "n")]

pub fn blankgap() {}
#[cfg_attr(
    feature = "x",
    deprecated(since = "1.0.0", note = "n")
)]
pub fn cfgmulti() {}
#[deprecated(since = "1.0.0")]
#[doc(note = "z")]
pub fn leak() {}
#[
    deprecated
]
pub fn splitbare() {}
#[
    deprecated(since = "1.0.0")
]
pub fn splitnonote() {}
EOT
dp_line() { grep -n -- "$1" "${dp_dir}/a.rs" | head -1 | cut -d: -f1; }
for c in "single ok:1.0.0" "plain none" "multi ok:1.1.0" "after_blank none" "bare bad" "namevalue bad" "nonote bad" "emptynote bad" "badsince bad" "cfgattr unknown" "commented none" "blankgap ok:1.0.0" "cfgmulti unknown" "leak bad" "splitbare bad" "splitnonote bad"; do
  # shellcheck disable=SC2086
  set -- ${c}
  dp_eq "attr_at $1" "$2" "$(dep_attr_at "${dp_dir}/a.rs" "$(dp_line "fn $1")")"
done
dp_eq "attr_at inline variant" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/a.rs" "$(dp_line "enum E")")"
dp_eq "attr_at out of range" "none" "$(dep_attr_at "${dp_dir}/a.rs" 9999)"

# dep_scan_static (DP0)
out="$(dep_scan_static "${dp_dir}/a.rs")"
dp_eq "scan_static violations" "8" "$(printf '%s\n' "${out}" | grep -c '^V' || true)"
dp_eq "scan_static unknown" "2" "$(printf '%s\n' "${out}" | grep -c '^U' || true)"
cat >"${dp_dir}/ok.rs" <<'EOT'
// #[deprecated]
#[deprecated(since = "1.0.0", note = "use x")]
pub fn a() {}
#[deprecated(
    since = "0.2.0",
    note = "y"
)]
pub fn b() {}
EOT
dp_eq "scan_static clean" "" "$(dep_scan_static "${dp_dir}/ok.rs")"

# 文字列・コメントの中の #[deprecated] は属性と読まない。raw 文字列の since・note は復号して判定する。
cat >"${dp_dir}/lit.rs" <<'EOT'
#[doc = "see #[deprecated] in the docs"]
pub fn instr() {}
#[doc = r#"literal #[deprecated] and "quotes""#]
pub fn inraw() {}
pub fn trailing() {} // #[deprecated]
/* #[deprecated] */
#[deprecated(since = "1.0.0", note = r"use keep")]
pub fn rawnote() {}
#[deprecated(since = r"1.0.0", note = r#"say "hi" (now)"#)]
pub fn rawhash() {}
EOT
dp_eq "scan_static strings and raw notes clean" "" "$(dep_scan_static "${dp_dir}/lit.rs")"
dp_eq "attr_at rawnote" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/lit.rs" "$(grep -n 'fn rawnote' "${dp_dir}/lit.rs" | cut -d: -f1)")"
dp_eq "attr_at inraw" "none" "$(dep_attr_at "${dp_dir}/lit.rs" "$(grep -n 'fn inraw' "${dp_dir}/lit.rs" | cut -d: -f1)")"
cat >"${dp_dir}/rawbad.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = r"")]
pub fn a() {}
#[deprecated(since = "1.0.0", note = r#"  "#)]
pub fn b() {}
#[deprecated(since = "1.0.0", note = " ")]
pub fn c() {}
EOT
dp_eq "scan_static empty raw notes" "3" "$(dep_scan_static "${dp_dir}/rawbad.rs" | grep -c '^V' || true)"

# トークン間の空白・改行を含む属性と、ブロックコメントを挟む属性（LIB-9）。
cat >"${dp_dir}/sp.rs" <<'EOT'
# [deprecated]
pub fn spbare() {}
#
[deprecated]
pub fn nlbare() {}
# [deprecated(since = "1.0.0", note = "n")]
/* block */
pub fn blkok() {}
#[deprecated(since = "1.1.0", note = "n")]
/**
 * multi-line
 * doc
 */
pub fn blkmulti() {}
#[deprecated(since = "1.2.0", note = "n")]
pub fn trailok() {} /* trailing */
pub fn trailnone() {}
#[deprecated(since = "1.3.0", note = "n")]
pub fn trailstart() {} /* multi
line */
pub fn trailnone2() {}
EOT
sp_out="$(dep_scan_static "${dp_dir}/sp.rs")"
dp_eq "scan_static spaced attrs" "2" "$(printf '%s\n' "${sp_out}" | grep -c '^V' || true)"
dp_eq "attr_at spaced bare" "bad" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn spbare' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at newline bare" "bad" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn nlbare' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at block comment gap" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn blkok' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at multi-line block comment gap" "ok:1.1.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn blkmulti' "${dp_dir}/sp.rs" | cut -d: -f1)")"
# 末尾ブロックコメント付きの宣言の属性を、直後の属性の無い項目へ継がせない。
dp_eq "attr_at trailing comment decl keeps own attr" "ok:1.2.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailok' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at no inherit after trailing comment decl" "none" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailnone()' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at no inherit after multi-line trailing comment decl" "none" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailnone2' "${dp_dir}/sp.rs" | cut -d: -f1)")"

# 複数行のブロックコメント（入れ子を含む）の中の #[deprecated] は違反にしない。コメントの後の本物の属性は読む。エスケープ入りの since・note は復号して判定する。
cat >"${dp_dir}/cm.rs" <<'EOT'
/*
#[deprecated]
/* nested
#[deprecated]
 */
#[deprecated]
*/
pub fn incomment() {}
#[deprecated(since = "1.0.0", note = "n")]
pub fn after() {}
#[deprecated(since = "\x31.0.0", note = "a\u{20}b\n")]
pub fn esc() {}
#[deprecated(since = "1.\u{30}.0", note = "q\"q\\")]
pub fn esc2() {}
EOT
dp_eq "scan_static multi-line comments and escapes clean" "" "$(dep_scan_static "${dp_dir}/cm.rs")"
cat >"${dp_dir}/cmbad.rs" <<'EOT'
/* c
*/
#[deprecated]
pub fn bare() {}
#[deprecated(since = "\x78.0.0", note = "n")]
pub fn badesc() {}
#[deprecated(since = "1.0.0", note = "\u{20}")]
pub fn blanknote() {}
EOT
# 文字列の内部の改行（複数行の note・行継続の since）は Rust の値として復号し、トークン間の改行だけを空白にする。
cat >"${dp_dir}/ml.rs" <<'EOT'
#[deprecated(
    since = "1.\
            0.0",
    note = "line one
line two"
)]
pub fn mlok() {}
#[deprecated(since = "1.0.0", note = "\
    ")]
pub fn mlblank() {}
EOT
dp_eq "scan_static multi-line note and continued since" "V	${dp_dir}/ml.rs:8" "$(dep_scan_static "${dp_dir}/ml.rs")"
dp_eq "attr_at multi-line string note" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/ml.rs" "$(grep -n 'fn mlok' "${dp_dir}/ml.rs" | cut -d: -f1)")"
dp_eq "scan_static violations after comments and escapes" "3" "$(dep_scan_static "${dp_dir}/cmbad.rs" | grep -c '^V' || true)"
dp_eq "scan_static violation line after comment" "V	${dp_dir}/cmbad.rs:3" "$(dep_scan_static "${dp_dir}/cmbad.rs" | head -1)"

# dep_judge (DP1〜DP3)。記録は lint<TAB>項目<TAB>状態。
dp_judge() {
  local rec="${dp_dir}/rec.txt" base="$2" now="$3" exp="$4" out
  if [ -n "$5" ]; then printf '%b\n' "$5" >"${rec}"; else : >"${rec}"; fi
  out="$(dep_judge "${base}" "${now}" "${rec}")"
  dp_eq "judge $1" "${exp}" "$(printf '%s\n' "${out}" | awk -F '\t' 'NF { printf "%s%s", (n++ ? "," : ""), ($1 == "V" ? $2 : $1) } END { if (!n) printf "-" }')"
}
dp_judge "deprecated then major removal" 1.0.0 2.0.0 "-" 'function_missing\tf\tok:1.0.0'
dp_judge "no deprecated, major (DP1)" 1.0.0 2.0.0 "DP1" 'function_missing\tf\tnone'
dp_judge "deprecated, minor raise (DP3)" 1.0.0 1.1.0 "DP3" 'function_missing\tf\tok:1.0.0'
dp_judge "same version removal (DP3)" 1.0.0 1.0.0 "DP3" 'function_missing\tf\tok:1.0.0'
dp_judge "since newer than baseline (DP2)" 1.0.0 2.0.0 "DP2" 'function_missing\tf\tok:2.0.0'
dp_judge "bad attr in baseline (DP1)" 1.0.0 2.0.0 "DP1" 'function_missing\tf\tbad'
dp_judge "no removal" 1.0.0 1.0.0 "-" ''
dp_judge "unreadable location" 1.0.0 2.0.0 "U" 'function_missing\tf\tunreadable'
dp_judge "cfg_attr in baseline" 1.0.0 2.0.0 "U" 'function_missing\tf\tunknown'
dp_judge "version lowered" 1.0.0 0.9.0 "U" 'function_missing\tf\tok:1.0.0'
dp_judge "pre-release version" 0.0.0 0.0.1-alpha "U" 'function_missing\tf\tok:0.0.0'
dp_judge "version lowered, no removal" 1.0.0 0.9.0 "U" ''
dp_judge "pre-release version, no removal" 0.0.0 0.0.1-alpha "U" ''
dp_judge "0.x major raise" 0.1.0 0.2.0 "-" 'function_missing\tf\tok:0.1.0'

# lintcfg_count_stdin: lint の設定の検出（引用キーの Unicode エスケープを含む）。期待の E は 2（検査不能）。
dp_lint() {
  local out rc=0
  out="$(printf '%b' "$3" | lintcfg_count_stdin)" || rc=$?
  if [ "${rc}" -ne 0 ]; then out="E"; fi
  dp_eq "lintcfg $1" "$2" "${out}"
}
dp_lint "plain package" 0 '[package]\nname = "x"\n'
dp_lint "metadata table" 1 '[package.metadata.cargo-semver-checks.lints]\nfunction_missing = "allow"\n'
dp_lint "escaped quoted key" 1 '[package.metadata."cargo-\\u0073emver-checks".lints]\nfunction_missing = "allow"\n'
dp_lint "underscore and case" 1 '[workspace.metadata.Cargo_Semver_Checks]\nx = 1\n'
dp_lint "invalid toml" E '[package\n'

finish "part 20"
