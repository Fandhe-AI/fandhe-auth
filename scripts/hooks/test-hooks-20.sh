#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 20（TASK-717 (4/8)・LIB-9）。deprecation-lib.sh の判定を、道具を使わずに流す。
# 規則 DP0〜DP3 の違反の例が検出されること（陰性）と、正しい形が通ること（陽性対照）を確かめる。cargo は要らない。期待は緩めない（AUDB-6）。
# shellcheck disable=SC2016  # 見本は Rust のソースで、$ を展開しない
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
// #[deprecated]
pub fn commented() {}
#[deprecated(since = "1.0.0", note = "n")]

pub fn blankgap() {}
#[deprecated(since = "1.0.0")]
#[doc(note = "z")]
pub fn leak() {}
EOT
# 許可リストの外の形（cfg_attr・行をまたぐ形）。ファイルごと検査不能（unknown・U）になる。
cat >"${dp_dir}/b.rs" <<'EOT'
#[deprecated(
    since = "1.1.0",
    note = "x (y)"
)]
pub fn multi() -> u32 { 0 }
#[cfg_attr(feature = "x", deprecated(since = "1.0.0", note = "n"))]
pub fn cfgattr() {}
#[cfg_attr(
    feature = "x",
    deprecated(since = "1.0.0", note = "n")
)]
pub fn cfgmulti() {}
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
for c in "single ok:1.0.0" "plain none" "multi none" "after_blank none" "bare bad" "namevalue bad" "nonote bad" "emptynote bad" "badsince bad" "commented none" "blankgap ok:1.0.0" "leak bad"; do
  # shellcheck disable=SC2086
  set -- ${c}
  dp_eq "attr_at $1" "$2" "$(dep_attr_at "${dp_dir}/a.rs" "$(dp_line "fn $1")")"
done
for c in multi cfgattr cfgmulti splitbare splitnonote; do
  dp_eq "attr_at outside the allowlist: ${c}" "unknown" "$(dep_attr_at "${dp_dir}/b.rs" "$(grep -n -- "fn ${c}" "${dp_dir}/b.rs" | head -1 | cut -d: -f1)")"
done
dp_eq "scan_static outside the allowlist is one cannot-inspect per file" "U	${dp_dir}/b.rs:1" "$(dep_scan_static "${dp_dir}/b.rs")"
# 同じ行に別の属性がある 1 行の enum は、削除された項目が enum 自身か variant か決められないので検査不能（以前は ok:1.0.0 と読んで誤合格しうる形だった）。
dp_eq "attr_at inline variant (cannot tell which item)" "unreadable" "$(dep_attr_at "${dp_dir}/a.rs" "$(dp_line "enum E")")"
dp_eq "attr_at out of range" "none" "$(dep_attr_at "${dp_dir}/a.rs" 9999)"

# dep_scan_static (DP0)
out="$(dep_scan_static "${dp_dir}/a.rs")"
dp_eq "scan_static violations" "6" "$(printf '%s\n' "${out}" | grep -c '^V' || true)"
dp_eq "scan_static unknown" "0" "$(printf '%s\n' "${out}" | grep -c '^U' || true)"
cat >"${dp_dir}/ok.rs" <<'EOT'
// #[deprecated]
#[deprecated(since = "1.0.0", note = "use x")]
pub fn a() {}
#[deprecated(since = "0.2.0", note = "y")]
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
#[deprecated(since = "1.0.0", note = "use keep")]
pub fn rawnote() {}
EOT
# raw 文字列の since・note は許可リストの外（ファイルごと検査不能）。
cat >"${dp_dir}/rawdep.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = r"use keep")]
pub fn rawnote() {}
#[deprecated(since = r"1.0.0", note = r#"say "hi" (now)"#)]
pub fn rawhash() {}
EOT
dp_eq "scan_static raw string note is outside the allowlist" "U	${dp_dir}/rawdep.rs:1" "$(dep_scan_static "${dp_dir}/rawdep.rs")"
dp_eq "attr_at raw string note is outside the allowlist" "unknown" "$(dep_attr_at "${dp_dir}/rawdep.rs" 2)"
dp_eq "scan_static strings and raw notes clean" "" "$(dep_scan_static "${dp_dir}/lit.rs")"
dp_eq "attr_at rawnote" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/lit.rs" "$(grep -n 'fn rawnote' "${dp_dir}/lit.rs" | cut -d: -f1)")"
dp_eq "attr_at inraw" "none" "$(dep_attr_at "${dp_dir}/lit.rs" "$(grep -n 'fn inraw' "${dp_dir}/lit.rs" | cut -d: -f1)")"
cat >"${dp_dir}/rawbad.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = " ")]
pub fn c() {}
EOT
dp_eq "scan_static blank note" "1" "$(dep_scan_static "${dp_dir}/rawbad.rs" | grep -c '^V' || true)"
cat >"${dp_dir}/rawbad2.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = r"")]
pub fn a() {}
#[deprecated(since = "1.0.0", note = r#"  "#)]
pub fn b() {}
EOT
dp_eq "scan_static empty raw notes are outside the allowlist" "U	${dp_dir}/rawbad2.rs:1" "$(dep_scan_static "${dp_dir}/rawbad2.rs")"

# トークン間の空白・改行を含む属性と、ブロックコメントを挟む属性（LIB-9）。
cat >"${dp_dir}/sp.rs" <<'EOT'
# [deprecated]
pub fn spbare() {}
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
dp_eq "scan_static spaced attrs" "1" "$(printf '%s\n' "${sp_out}" | grep -c '^V' || true)"
dp_eq "attr_at spaced bare" "bad" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn spbare' "${dp_dir}/sp.rs" | cut -d: -f1)")"
printf '#\n[deprecated]\npub fn nlbare() {}\n' >"${dp_dir}/nl.rs"
dp_eq "attr_at newline between hash and bracket is outside the allowlist" "unknown" "$(dep_attr_at "${dp_dir}/nl.rs" 3)"
dp_eq "scan_static newline between hash and bracket is outside the allowlist" "U	${dp_dir}/nl.rs:2" "$(dep_scan_static "${dp_dir}/nl.rs")"
dp_eq "attr_at block comment gap" "ok:1.0.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn blkok' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at multi-line block comment gap" "ok:1.1.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn blkmulti' "${dp_dir}/sp.rs" | cut -d: -f1)")"
# 末尾ブロックコメント付きの宣言の属性を、直後の属性の無い項目へ継がせない。
dp_eq "attr_at trailing comment decl keeps own attr" "ok:1.2.0" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailok' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at no inherit after trailing comment decl" "none" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailnone()' "${dp_dir}/sp.rs" | cut -d: -f1)")"
dp_eq "attr_at no inherit after multi-line trailing comment decl" "none" "$(dep_attr_at "${dp_dir}/sp.rs" "$(grep -n 'fn trailnone2' "${dp_dir}/sp.rs" | cut -d: -f1)")"

# 属性の誤継承（直前の宣言と同じ行の属性を次の項目へ当てない）と入れ子のコメント・文字列・文字リテラル。ファイル全体を 1 回写して前から読む。
cat >"${dp_dir}/p1.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = "n")] pub fn kept() {}
pub fn gone() {}
#[deprecated(since = "1.1.0", note = "n")] pub fn kept2() {}
/// doc
pub fn gone2() {}
#[deprecated(since = "1.2.0", note = "n")]
/* a /* b */ still comment */
pub fn nested() {}
/* /* #[deprecated(since = "9.0.0", note = "n")] */ */
pub fn hidden() {}
#[deprecated(since = "1.3.0", note = "see /* x")]
pub fn strblock() {}
pub fn afterstr() {}
#[doc = r#"a /* b"#]
pub fn rawblock() {}
pub fn afterraw() {}
#[deprecated(since = "1.5.0", note = "http://x")]
pub fn slashes() {}
pub fn afterslashes() {}
pub fn chq() -> char { '"' }
pub fn chs() -> char { '/' }
pub fn afterchars() {}
/// doc line
#[deprecated(since = "1.7.0", note = "n")]
pub fn docd() {}
#[deprecated(since = "2.0.0", note = "n")]
/* outer
/* inner */
still outer */
pub fn nestedml() {}
/* outer
#[deprecated(since = "9.0.0", note = "n")]
/* inner */
#[deprecated(since = "9.1.0", note = "n")]
still outer */
pub fn hiddenml() {}
#[deprecated(since = "1.8.0", note = "n")] /* a */ /* b /* c */ */ pub fn samemulti() {}
pub fn aftersamemulti() {}
EOT
dp_at() { dp_eq "attr_at $3" "$2" "$(dep_attr_at "${dp_dir}/$4" "$(grep -n -F -- "$1" "${dp_dir}/$4" | head -1 | cut -d: -f1)")"; }
for c in "fn kept()|ok:1.0.0|same-line own attr" "fn gone()|none|no inherit from same-line attr and decl" "fn kept2()|ok:1.1.0|same-line own attr 2" "fn gone2()|none|no inherit across doc" \
  "fn nested()|ok:1.2.0|nested block comment gap" "fn hidden()|none|attr only inside nested comment" "fn strblock()|ok:1.3.0|slash-star inside string" "fn afterstr()|none|after slash-star in string" \
  "fn rawblock()|none|slash-star inside raw string" "fn afterraw()|none|after slash-star in raw string" "fn slashes()|ok:1.5.0|double slash inside string" "fn afterslashes()|none|after double slash in string" \
  "fn afterchars()|none|after char literals" "fn nestedml()|ok:2.0.0|multi-line nested block comment gap" "fn hiddenml()|none|attrs only inside multi-line nested comment" "fn docd()|ok:1.7.0|doc before attr" "fn samemulti()|ok:1.8.0|same-line attr, nested comments, decl" "fn aftersamemulti()|none|no inherit after same-line multi comment decl"; do
  IFS='|' read -r pat exp nm <<EOC
${c}
EOC
  dp_at "${pat}" "${exp}" "${nm}" p1.rs
done
dp_eq "attr_at doc comment line targets its item" "ok:1.7.0" "$(dep_attr_at "${dp_dir}/p1.rs" "$(grep -n -F -- '/// doc line' "${dp_dir}/p1.rs" | cut -d: -f1)")"
dp_eq "attr_at p1.rs scan_static clean" "" "$(dep_scan_static "${dp_dir}/p1.rs")"

# 確実に 1 つの項目と言えない形・読めない形は unreadable（検査不能。fail-closed）。合格にも違反にもしない。
cat >"${dp_dir}/ur.rs" <<'EOT'
pub fn a1() {} pub fn two1() {}
#[deprecated(since = "1.0.0", note = "n")] pub fn b1() {} pub fn c1() {}
my_macro! { pub fn m1() {} }
pub enum F1 { A, B }
pub struct S1 { pub a: u32 }
pub struct Unit1;
pub fn g1<T, U>(x: T, y: U) where T: A, U: B {}
#[deprecated(since = "1.0.0", note = "n")]
pub fn gen1<T, U>() {}
pub struct M1(u32);
pub enum G1 {
    A1,
    #[deprecated(since = "1.0.0", note = "n")] B1,
    C1,
    D1, E1,
}
#[deprecated(since = "1.0.0", note = "n")] X1 = 1 << 2, Y1 = 3,
pub map1: HashMap<K, V>,
pub fn braces1() -> char { '}' }
pub fn brackets1() -> char { '[' }
pub fn quote1() -> char { '\'' }
pub fn bslash1() -> char { '\\' }
pub fn life1<'a, 'b>(x: &'a str) -> &'a str { x }
pub fn afterlits1() {}
) -> u32 { 0 } pub fn tail1() {}

pub fn f1() -> u32 { 0 }
macro_rules! mk { () => { pub fn $name() {} } }
pub fn last1() {}
EOT
for c in "fn two1()|unreadable|two decls on one line" "fn b1()|unreadable|attr, two decls on one line" "my_macro!|unreadable|macro invocation line" "enum F1|unreadable|inline enum members" \
  "struct S1|unreadable|inline struct members" "struct Unit1|none|unit struct" "fn g1<|none|generics and where commas" "fn gen1<|ok:1.0.0|generics with attr" "struct M1|none|tuple struct" \
  "    A1,|none|variant without attr" "B1,|ok:1.0.0|same-line attr then variant" "    C1,|none|no inherit to next variant" "D1, E1|unreadable|two variants on one line" \
  "X1 = 1 << 2|unreadable|shift then two members on one line" "pub map1|none|generic comma in a field" "fn braces1|none|brace char literal" "fn brackets1|none|bracket char literal" "fn quote1|none|escaped quote char literal" "fn bslash1|none|backslash char literal" "fn life1|none|lifetimes" "fn afterlits1|none|after char literals and lifetimes" \
  "fn tail1()|unreadable|closer then decl on one line" "macro_rules!|unreadable|macro_rules line" "fn last1()|none|plain decl"; do
  IFS='|' read -r pat exp nm <<EOC
${c}
EOC
  dp_at "${pat}" "${exp}" "${nm}" ur.rs
done
dp_eq "attr_at blank line" "unreadable" "$(dep_attr_at "${dp_dir}/ur.rs" "$(grep -n '^$' "${dp_dir}/ur.rs" | head -1 | cut -d: -f1)")"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn a() {}\n/* never closed\n' >"${dp_dir}/unc1.rs"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn a() {}\n/* /* nested but one close */\n' >"${dp_dir}/unc2.rs"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn a() { let _ = "abc; }\n' >"${dp_dir}/unc3.rs"
printf '#[deprecated(since = "1.0.0", note = "n")\npub fn a() {}\n' >"${dp_dir}/unc4.rs"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn a() { let _ = r#"abc; }\n' >"${dp_dir}/unc5.rs"
for n in 1 2 3 4 5; do
  dp_eq "attr_at unreadable source ${n}" "$([ "${n}" = 4 ] && echo unknown || echo unreadable)" "$(dep_attr_at "${dp_dir}/unc${n}.rs" 2)"
done
dp_eq "scan_static unclosed attribute is cannot-inspect" "U	${dp_dir}/unc4.rs:1" "$(dep_scan_static "${dp_dir}/unc4.rs")"
for n in 1 2 3 5; do
  dp_eq "scan_static unreadable source ${n} is cannot-inspect" "U	${dp_dir}/unc${n}.rs:1" "$(dep_scan_static "${dp_dir}/unc${n}.rs")"
done

# 複数行のマクロ呼び出し・macro_rules! の括弧の中の行は、通常の項目として読まず unreadable。括弧の外は影響を受けない。
cat >"${dp_dir}/mac.rs" <<'EOT'
#[deprecated(since = "1.0.0", note = "n")]
my_mac! {
    pub fn inmacro1() {}
}
pub fn aftermacro1() {}
macro_rules! mr2 {
    () => {
        #[deprecated(since = "1.0.0", note = "n")]
        pub fn inmr2() {}
    };
}
pub fn aftermr2() {}
const V: [u32; 2] = vec![
    1,
    2,
];
pub fn aftervec() {}
EOT
for c in "fn inmacro1()|unreadable|inside multi-line macro call" "fn aftermacro1()|none|after macro call" "fn inmr2()|unreadable|inside macro_rules body" "fn aftermr2()|none|after macro_rules" "fn aftervec()|none|after bracket macro"; do
  IFS='|' read -r pat exp nm <<EOC
${c}
EOC
  dp_at "${pat}" "${exp}" "${nm}" mac.rs
done
# フィールドの削除の lint では、容器の 1 行の形（タプル構造体・タプル型や波括弧の variant）は読まない。単独の行のフィールドは読む。
cat >"${dp_dir}/fld.rs" <<'EOT'
pub struct T1(pub u32, pub u32);
pub enum V1 {
    B1(u32, u32),
    C1 { x: u32 },
    #[deprecated(since = "1.0.0", note = "n")]
    D1,
}
pub struct N1 {
    #[deprecated(since = "1.0.0", note = "n")]
    pub a1: u32,
    pub b1: u32,
}
pub struct P1(
    #[deprecated(since = "1.0.0", note = "n")]
    pub u32,
    pub u64,
);
EOT
for c in "struct T1|unreadable|tuple struct fields on one line" "B1(u32|unreadable|tuple variant fields" "C1 {|unreadable|struct variant fields on one line" "pub a1|ok:1.0.0|field with attr" "pub b1|none|field without attr" "    pub u32,|ok:1.0.0|tuple field on its own line" "    pub u64,|none|next tuple field"; do
  IFS='|' read -r pat exp nm <<EOC
${c}
EOC
  dp_eq "attr_at field kind: ${nm}" "${exp}" "$(dep_attr_at "${dp_dir}/fld.rs" "$(grep -n -F -- "${pat}" "${dp_dir}/fld.rs" | head -1 | cut -d: -f1)" field)"
done
dp_eq "attr_at non-field kind keeps the container reading" "none" "$(dep_attr_at "${dp_dir}/fld.rs" "$(grep -n -F -- 'struct T1' "${dp_dir}/fld.rs" | cut -d: -f1)")"
# 版の各桁は 9 桁まで（算術の回り込みを避ける）。
dp_eq "version digits within limit" "major" "$(dep_major_raised 1.0.0 999999999.0.0)"
dp_eq "version digits over limit (major)" "bad" "$(dep_major_raised 1.0.0 9999999999.0.0)"
dp_eq "version digits over limit (cmp)" "bad" "$(dep_ver_cmp 18446744073709551616.0.0 1.0.0)"
dp_eq "version digits over limit (patch)" "bad" "$(dep_ver_cmp 1.0.0 1.0.99999999999999999999)"
# ASCII 以外の文字リテラル（多バイト）は、バイト単位の走査でも 1 つの文字リテラルとして潰す。後ろのコメント・文字列の読みをずらさない。
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn mb1() -> char { \047\303\251\047 } /* c */\npub fn mb2() -> [char; 2] { [\047\343\203\273\047, \047\360\237\230\200\047] }\npub fn mb3() -> &\047static str { "/*" }\n' >"${dp_dir}/mb.rs"
dp_eq "attr_at non-ASCII char literal keeps the attr" "ok:1.0.0" "$(LC_ALL=C dep_attr_at "${dp_dir}/mb.rs" 2)"
dp_eq "attr_at after 4-byte char literals" "none" "$(LC_ALL=C dep_attr_at "${dp_dir}/mb.rs" 3)"
dp_eq "attr_at after non-ASCII literals and a string" "none" "$(LC_ALL=C dep_attr_at "${dp_dir}/mb.rs" 4)"
dp_eq "scan_static non-ASCII char literals clean" "" "$(LC_ALL=C dep_scan_static "${dp_dir}/mb.rs")"
# \u{...} の文字リテラルは _ で長くなっても閉じ括弧まで読む。閉じないものは読めない。
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn u1() -> char { \047\\u{0_0_0_0_0_41}\047 }\npub fn u2() -> &\047static str { "/* x" }\npub fn u3() -> char { \047\\u{41}\047 }\n#[deprecated(since = "1.1.0", note = "n")]\npub fn u5() -> [char; 2] { [\047\\u{0_0_0_0_0_41}\047,\047"\047] }\npub fn u6() {}\n' >"${dp_dir}/uni.rs"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn u4() -> char { \047\\u{41\047 }\n' >"${dp_dir}/uni2.rs"
dp_eq "attr_at long unicode escape literal" "ok:1.0.0" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni.rs" 2)"
dp_eq "attr_at string after long unicode escape" "none" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni.rs" 3)"
dp_eq "attr_at plain unicode escape" "none" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni.rs" 4)"
dp_eq "attr_at literals after a long unicode escape" "ok:1.1.0" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni.rs" 6)"
dp_eq "attr_at decl after a long unicode escape and a quote literal" "none" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni.rs" 7)"
dp_eq "scan_static long unicode escape clean" "" "$(LC_ALL=C dep_scan_static "${dp_dir}/uni.rs")"
dp_eq "attr_at unclosed unicode escape" "unreadable" "$(LC_ALL=C dep_attr_at "${dp_dir}/uni2.rs" 2)"
dp_eq "scan_static unclosed unicode escape" "U	${dp_dir}/uni2.rs:1" "$(LC_ALL=C dep_scan_static "${dp_dir}/uni2.rs")"
# DP0: 括弧が閉じないまま EOF の属性は U。inner 属性（#![deprecated]）も読む。
printf '#[deprecated(since = "1.0.0", note = "n"\n' >"${dp_dir}/eof1.rs"
printf '#![deprecated]\n' >"${dp_dir}/inner1.rs"
printf '#![deprecated(since = "1.0.0", note = "n")]\n#![forbid(unsafe_code)]\n' >"${dp_dir}/inner2.rs"
dp_eq "scan_static attribute unclosed at EOF" "U	${dp_dir}/eof1.rs:1" "$(dep_scan_static "${dp_dir}/eof1.rs")"
dp_eq "scan_static bare inner deprecated" "V	${dp_dir}/inner1.rs:1" "$(dep_scan_static "${dp_dir}/inner1.rs")"
# # や #! の直後で改行してから [deprecated] が来る形も属性の開始として読む。
printf '#!\n[deprecated]\n' >"${dp_dir}/inner3.rs"
printf '#\n![deprecated]\n' >"${dp_dir}/inner4.rs"
printf '#!\n[deprecated(since = "1.0.0", note = "n")]\n' >"${dp_dir}/inner5.rs"
dp_eq "scan_static newline between hash-bang and bracket is outside the allowlist" "U	${dp_dir}/inner3.rs:2" "$(dep_scan_static "${dp_dir}/inner3.rs")"
dp_eq "scan_static newline between hash and bang is outside the allowlist" "U	${dp_dir}/inner4.rs:2" "$(dep_scan_static "${dp_dir}/inner4.rs")"
dp_eq "scan_static split inner deprecated is outside the allowlist" "U	${dp_dir}/inner5.rs:2" "$(dep_scan_static "${dp_dir}/inner5.rs")"
# 属性の開始（# や #!）と [ の間の空行・コメント、同じ行の 2 つ目以降の属性も 1 つずつ判定する。
printf '#\n\n/* c */\n\n[deprecated]\npub fn gap1() {}\n' >"${dp_dir}/gap1.rs"
printf '#[deprecated(since = "1.0.0", note = "n")] pub fn s1() {} #[deprecated] pub fn s2() {}\n' >"${dp_dir}/same1.rs"
printf '#[deprecated(since = "1.0.0", note = "n")] pub fn s1() {} #[deprecated(since = "1.0.0", note = "m")] pub fn s2() {}\n' >"${dp_dir}/same2.rs"
printf 'pub fn x() {} #[deprecated] pub fn s3() {}\n#[derive(Debug)] #[deprecated(since = "1.0.0")] pub struct S4;\n' >"${dp_dir}/same3.rs"
dp_eq "scan_static blank lines and comment between hash and bracket are outside the allowlist" "U	${dp_dir}/gap1.rs:5" "$(dep_scan_static "${dp_dir}/gap1.rs")"
dp_eq "scan_static second attribute on one line" "V	${dp_dir}/same1.rs:1" "$(dep_scan_static "${dp_dir}/same1.rs")"
dp_eq "scan_static two valid attributes on one line" "" "$(dep_scan_static "${dp_dir}/same2.rs")"
dp_eq "scan_static violations after a decl and among attrs on one line" "2" "$(dep_scan_static "${dp_dir}/same3.rs" | grep -c '^V' || true)"
# キーと = の間・= と値の間のコメントがあっても、since・note の値を元の文字列から正しく取る。
printf '#[deprecated(since /* c */ = /* d */ "1.0.0", note /* /* n */ */ = r#"use x"#)]\npub fn kc1() {}\n#[deprecated(since /* c */ = "1.0.0", note /* e */ = " ")]\npub fn kc2() {}\n' >"${dp_dir}/kc.rs"
dp_eq "scan_static comments between key, equals and value are outside the allowlist" "U	${dp_dir}/kc.rs:1" "$(dep_scan_static "${dp_dir}/kc.rs")"
dp_eq "attr_at comments between key, equals and value" "unknown" "$(dep_attr_at "${dp_dir}/kc.rs" 2)"
dp_eq "attr_at blank note with comments" "unknown" "$(dep_attr_at "${dp_dir}/kc.rs" 4)"
dp_eq "scan_static valid inner deprecated" "" "$(dep_scan_static "${dp_dir}/inner2.rs")"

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
dp_eq "scan_static multi-line note and continued since are outside the allowlist" "U	${dp_dir}/ml.rs:1" "$(dep_scan_static "${dp_dir}/ml.rs")"
dp_eq "attr_at multi-line string note" "unknown" "$(dep_attr_at "${dp_dir}/ml.rs" "$(grep -n 'fn mlok' "${dp_dir}/ml.rs" | cut -d: -f1)")"
dp_eq "scan_static violations after comments and escapes" "3" "$(dep_scan_static "${dp_dir}/cmbad.rs" | grep -c '^V' || true)"
dp_eq "scan_static violation line after comment" "V	${dp_dir}/cmbad.rs:3" "$(dep_scan_static "${dp_dir}/cmbad.rs" | head -1)"

# 厳格な形の許可リストと数の照合: 識別子トークン deprecated の数が、許可リストの形の属性の数と一致しないファイルは検査不能（DP0 は U、attr_at は unknown）。
# 1 件 1 ファイル。形 | 期待（clean は照合が通る・U<行> は検査不能・V は違反）| 本文（printf の書式）。
al_n=0
# al_case <形> <scan の期待: clean・V・U<行>> <attr_at の期待（2 行目）> <本文（printf %b）>
al_case() {
  al_n=$((al_n + 1))
  local f="${dp_dir}/al${al_n}.rs" out
  printf '%b' "$4" >"${f}"
  out="$(dep_scan_static "${f}")"
  case "$2" in
    clean) dp_eq "allowlist $1 (scan)" "" "${out}" ;;
    V) dp_eq "allowlist $1 (scan)" "V	${f}:1" "${out}" ;;
    U*) dp_eq "allowlist $1 (scan)" "U	${f}:${2#U}" "${out}" ;;
  esac
  dp_eq "allowlist $1 (attr_at)" "$3" "$(dep_attr_at "${f}" 2)"
}
al_case "bare" V bad '#[deprecated]\npub fn f() {}\n'
al_case "name-value" V bad '#[deprecated = "x"]\npub fn f() {}\n'
al_case "since and note" clean ok:1.0.0 '#[deprecated(since = "1.0.0", note = "n")]\npub fn f() {}\n'
al_case "note and since (any order)" clean ok:1.0.0 '#[deprecated(note = "n", since = "1.0.0")]\npub fn f() {}\n'
al_case "tabs and spaces only" clean ok:1.0.0 '#[ \tdeprecated\t( since\t=\t"1.0.0" ,\tnote = "n" ) ]\npub fn f() {}\n'
al_case "inner attribute (not bound to the item)" clean none '#![deprecated(since = "1.0.0", note = "n")]\npub fn f() {}\n'
al_case "bare inner attribute (not bound to the item)" V none '#![deprecated]\npub fn f() {}\n'
al_case "raw identifier" U1 unknown '#[r#deprecated]\npub fn f() {}\n'
al_case "raw identifier key" U1 unknown '#[deprecated(r#since = "1.0.0", note = "n")]\npub fn f() {}\n'
al_case "comment before the paren" U1 unknown '#[deprecated /*c*/ (since = "1")]\npub fn f() {}\n'
al_case "comment before since" U1 unknown '#[deprecated(/*c*/ since = "1.0.0", note = "n")]\npub fn f() {}\n'
al_case "cfg_attr" U1 unknown '#[cfg_attr(x, deprecated)]\npub fn f() {}\n'
al_case "allow(deprecated) is also counted (over-detection, safe side)" U1 unknown '#[allow(deprecated)]\npub fn f() {}\n'
al_case "variable named deprecated (over-detection, safe side)" U2 unknown 'pub fn f() {\n    let deprecated = 1;\n}\n'
al_case "trailing comma" U1 unknown '#[deprecated(since = "1.0.0", note = "n",)]\npub fn f() {}\n'
al_case "duplicate key" U1 unknown '#[deprecated(since = "1.0.0", since = "2.0.0")]\npub fn f() {}\n'
al_case "unknown key" U1 unknown '#[deprecated(since = "1.0.0", note = "n", reason = "r")]\npub fn f() {}\n'
al_case "empty parens" U1 unknown '#[deprecated()]\npub fn f() {}\n'
al_case "raw string value" U1 unknown '#[deprecated(since = "1.0.0", note = r"n")]\npub fn f() {}\n'
al_case "nested attribute argument" U1 unknown '#[foo(#[deprecated])]\npub fn f() {}\n'
al_case "second attribute on the line is outside" U1 unknown '#[deprecated(since = "1.0.0", note = "n")] pub fn a() {} #[deprecated /*c*/] pub fn b() {}\npub fn c() {}\n'
al_case "word inside a string and a comment is not counted" clean none '#[doc = "deprecated"]\n// deprecated\n/* deprecated */\npub fn f() {}\n'
al_case "longer identifiers are not counted" clean none 'pub fn deprecated_fn() {}\npub fn is_deprecated() {}\npub fn f() {}\n'
al_case "escaped quote in the value" clean ok:1.0.0 '#[deprecated(since = "1.0.0", note = "say \\"hi\\"")]\npub fn f() {}\n'
# 属性・マクロが src の外・生成物から取り込まれる形（取り込み先を読めない）は検査不能。
al_case "path attribute outside src (..)" U1 none '#[path = "../x.rs"]\nmod x;\n'
al_case "path attribute with an absolute path" U1 none '#[path = "/etc/x.rs"]\nmod x;\n'
al_case "path attribute with a backslash" U1 none '#[path = "a\\\\b.rs"]\nmod x;\n'
al_case "path attribute that is not a plain string" U1 none '#[path = concat!("a", ".rs")]\nmod x;\n'
al_case "path attribute inside cfg_attr outside src" U1 none '#[cfg_attr(unix, path = "../x.rs")]\nmod x;\n'
al_case "raw identifier path attribute outside src" U1 none '#[r#path = "../x.rs"]\nmod x;\n'
al_case "raw identifier path attribute inside src is still cannot-inspect" U1 none '#[r#path = "sub/x.rs"]\nmod x;\n'
al_case "path attribute to a non-rs file" U1 none '#[path = "sub/x.txt"]\nmod x;\n'
al_case "cfg_attr path hidden behind an earlier raw string" U1 none '#[cfg_attr(all(), doc = r#"path = \"a.rs\""#, path = "../b.rs")]\nmod x;\n'
al_case "second path in a plain-looking group" U1 none '#[path = "sub/x.rs", path = "../b.rs"]\nmod x;\n'
al_case "path attribute inside src is read normally" clean none '#[path = "sub/x.rs"]\nmod x;\n'
al_case "include! of a source file" U1 none 'include!("gen.rs");\npub fn f() {}\n'
al_case "include! from OUT_DIR" U1 none 'core::include!(concat!(env!("OUT_DIR"), "/x.rs"));\npub fn f() {}\n'
al_case "include! of a non-rs file" U1 none 'include ! ("x.txt");\npub fn f() {}\n'
al_case "include! on a later line" U3 unreadable 'pub fn f() {}\n\ninclude!("gen.rs");\n'
al_case "include_str! only reads a string" clean none 'pub const S: &str = include_str!("x.txt");\npub fn f() {}\n'
al_case "include! in a comment or a string is not counted" clean none '// include!("x.rs")\npub const S: &str = "include!(x)";\npub fn include_all() {}\n'
al_case "include aliased by use ... as" U1 unreadable 'use core::include as inc;\ninc!("gen.rs");\npub fn f() {}\n'
al_case "include aliased inside a use group" U1 unreadable 'use std::{include as inc2};\ninc2!("gen.rs");\npub fn f() {}\n'
al_case "include imported without a rename (over-detection, safe side)" U2 none 'pub fn f() {}\nuse core::include;\n'
al_case "use of include_str as an alias is not counted" clean none 'use core::include_str as s;\npub fn f() {}\n'
al_case "alias text in a comment or a string is not counted" clean none '// use core::include as inc;\npub const S: &str = "use core::include as inc";\npub fn f() {}\n'
al_case "macro argument builds a path attribute" U3 none 'macro_rules! m { ($a:meta) => { #[$a] mod x; } }\npub fn f() {}\nm!(path = "../x.rs");\n'
al_case "macro argument key and value split" U3 none 'macro_rules! m2 { ($k:ident, $v:literal) => { #[$k = $v] mod y; } }\npub fn f() {}\nm2!(path, "../y.rs");\n'
al_case "macro argument spliced as tokens" U3 none 'macro_rules! m3 { ($($t:tt)*) => { #[$($t)*] mod z; } }\npub fn f() {}\nm3!(path = "../z.rs");\n'
al_case "macro argument inside cfg_attr" U3 none 'macro_rules! m4 { ($a:meta) => { #[cfg_attr(all(), $a)] mod w; } }\npub fn f() {}\nm4!(path = "../w.rs");\n'
al_case "macro argument with brackets passed whole" U3 none 'macro_rules! m5 { ($($t:tt)*) => { # $($t)* mod q; } }\npub fn f() {}\nm5!([path = "../q.rs"]);\n'
al_case "macro hash and brackets passed separately" U3 none 'macro_rules! m6 { ($h:tt $b:tt) => { $h $b mod r; } }\npub fn f() {}\nm6!(# [path = "../r.rs"]);\n'
al_case "path argument of format! (over-detection, safe side)" U2 none 'pub fn f(path: &str) {\n    let _ = format!("{}", path);\n}\n'
al_case "macro with an unclosed bracket" U1 unreadable 'pub fn f() {}\nm!(path = "../x.rs";\n'
al_case "macro fragment specifier path in a definition (over-detection, safe side)" U1 none 'macro_rules! m { ($t:ty, $tr:path) => { impl $tr for $t {} } }\npub fn f() {}\n'
al_case "fragment-like path in call arguments rebuilds an attribute name" U2 unreadable 'pub fn f() {}\nm!($x:path);\n'
al_case "bare path in an attribute-like form inside a macro" U2 unreadable 'pub fn f() {}\nm!(#[path, "../x.rs"]);\n'
al_case "macro with a Unicode name" U2 unreadable 'pub fn f() {}\n名前!(path = "../x.rs");\n'
al_case "macro_rules with a Unicode name" U1 none 'macro_rules! 名前 { ($a:path) => { #[$a] mod x; } }\npub fn f() {}\n'
al_case "macro_rules with a raw identifier name" U1 none 'macro_rules! r#m { ($a:path) => { #[$a] mod x; } }\npub fn f() {}\n'
al_case "derive-style macro without path is not counted" clean unreadable 'macro_rules! m { ($(#[$m:meta])* $name:ident) => { $(#[$m])* pub struct $name; } }\nm! { #[doc = "x"] Foo }\npub fn f() {}\n'
al_case "path identifier outside macros is not counted" clean none 'pub fn f() {\n    let path = 1;\n    let _ = path;\n}\n'
al_case "path attribute inside src within a macro body is read normally" clean none 'm! { #[path = "sub/x.rs"] mod x; }\npub fn f() {}\n'
al_case "path attribute outside src within a macro body" U1 none 'm! { #[path = "../x.rs"] mod x; }\npub fn f() {}\n'
# [lib] path が src の外を指すライブラリの入口は検査不能（dep_lib_entry_ok）。
le_case() { # <名前> <期待 0|1> <Cargo.toml の本文>
  printf '%b' "$3" >"${dp_dir}/le.toml"
  local rc=0
  dep_lib_entry_ok "${dp_dir}/le.toml" || rc=$?
  dp_eq "lib entry ${1}" "$2" "${rc}"
}
le_case "no lib table" 0 '[package]\nname = "a"\n'
le_case "lib without path" 0 '[lib]\nname = "a"\n'
le_case "lib path inside src" 0 '[lib]\npath = "src/other.rs"\n'
le_case "lib path with .." 1 '[lib]\npath = "../x.rs"\n'
le_case "lib path src/../x" 1 '[lib]\npath = "src/../x.rs"\n'
le_case "lib path absolute" 1 '[lib]\npath = "/etc/x.rs"\n'
le_case "lib path outside src (relative)" 1 '[lib]\npath = "lib2.rs"\n'
le_case "lib path to a non-rs file" 1 '[lib]\npath = "src/x.txt"\n'
le_case "lib path not a string" 1 '[lib]\npath = 1\n'
le_case "lib path via dotted key" 1 'lib.path = "../x.rs"\n'
le_case "lib path with a backslash" 1 '[lib]\npath = "src\\\\x.rs"\n'
le_case "lib is not a table" 1 'lib = 1\n'
le_case "unreadable toml" 1 '[lib\n'
dp_eq "lib entry missing file" "1" "$(dep_lib_entry_ok "${dp_dir}/none-such.toml" && echo 0 || echo 1)"
# NUL・制御バイト（タブ・改行・CR を除く）を含むファイルは、awk に渡す前に検査不能にする。
for cb in '\000' '\001' '\177' '\014'; do
  printf '#[deprecated]\npub fn a() {}\n%b\npub fn b() {}\n' "${cb}" >"${dp_dir}/ctl.rs"
  dp_eq "scan_static control byte ${cb} is cannot-inspect" "U	${dp_dir}/ctl.rs:1" "$(dep_scan_static "${dp_dir}/ctl.rs")"
  dp_eq "attr_at control byte ${cb} is unreadable" "unreadable" "$(dep_attr_at "${dp_dir}/ctl.rs" 2)"
done
printf '#[deprecated]\r\npub fn a() {}\t// tab\r\n' >"${dp_dir}/crlf.rs"
dp_eq "scan_static tab and CRLF are ordinary" "V	${dp_dir}/crlf.rs:1" "$(dep_scan_static "${dp_dir}/crlf.rs")"
printf '#[deprecated(since = "1.0.0", note = "n")]\npub fn a() {}\n' >"${dp_dir}/clean.rs"
printf '#[deprecated]\npub fn a() {}\n\000' >"${dp_dir}/nulend.rs"
dp_eq "scan_static a clean file next to a NUL file is still read" "U	${dp_dir}/nulend.rs:1" "$(dep_scan_static "${dp_dir}/clean.rs" "${dp_dir}/nulend.rs")"
dp_eq "scan_static a missing file is cannot-inspect" "U	${dp_dir}/none-such.rs:1" "$(dep_scan_static "${dp_dir}/none-such.rs")"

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
