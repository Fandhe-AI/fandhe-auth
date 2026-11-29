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
#       定義の外の出現は SafeHtml の迂回の候補（複数行の impl・`use … as` の別名・`<M: Markup>` の束縛もこれで拾う）。コメントと試験の範囲も数える。
#       同じ規則で、定義のファイルの外にある `html_literal` は「許した形以外すべて」を数える。許す形は
#       行頭の `use fandhe_auth_core::html_literal;` と、左が行頭・空白・`(`・`,`・`=`・`{`・`;`・`[`・`&`・`|` のいずれかである
#       `html_literal!(` または `fandhe_auth_core::html_literal!(` の呼び出しだけ。それ以外（`macro_rules!`・`macro`・`as` の別名・`use dep::html_literal`・
#       `pub use`・`crate::`・`$crate::` の接頭辞・左が非 ASCII のバイトなど）は H1。`macro_rules!` の名前が次の行に分かれる形、
#       `as fandhe_auth_core` の別名（`use dep as fandhe_auth_core;`・`extern crate dep as fandhe_auth_core;`）、`#[macro_use]`、
#       `super`・`self` 以外の glob の import（`use x::*;`）も数える
#   H2: 同じく定義のファイルの外に、識別子 `__from_markup` が出ること
#   H0: 定義のファイルの指紋。コメント行を除き、`Markup`・`__from_markup`・`inner`・`pub`・`impl`・`derive`・`macro_rules`・`mod`・`TEXT`・
#       `SafeHtml {` の構造体リテラル・`-> SafeHtml`/`-> Self` の署名・`for SafeHtml`・`$` を含む行すべて（マクロの matcher・変数。`($markup` と `:expr) => {{` のように行を分けても、`$` の行が期待に無ければ違反）・
#       `stringify`（`stringify!(` の中に期待の行を置く囮を拾う）・`#[path`・`include` を含む行が、
#       下の EXPECT_DEF と完全一致で 1 回ずつであること（定義のファイルの中の新しい構築子・フィールドの可視性・変更の口・trait の実装・matcher の変更を拾う。
#       定義のファイルの外で定義したマクロ（`#[macro_export]`・字句の範囲で見える `macro_rules!`・`pub(crate) use` の再公開・外部の crate のもの）を定義のファイルから呼び、
#       構築子や `inner` を変える口・取り出す口を作る形は拾えない（マクロ呼び出しの行は H0 の照合に当たらない）。下の限界の節を参照）。
#       matcher は `$` の後の空白・大文字の名前（`$ m:expr`・`$M:expr`）も拾う。字句の状態は追わないため、定義のファイル（`//` で始まる行を除く）に
#       `/*`・raw string の開き（`[bc]?r#*"`）・行末で閉じない `"` の文字列（文字リテラルの `'"'` は読み飛ばす）があれば、それだけで H0 の違反にする（fail-closed。
#       ファイル全体の hash の固定は運用の決定が要るため入れない）。
#       これは opt-out の許可リストではなく定義の固定で、期待を変えるのは定義の変更を人がレビューしたときだけ。定義のファイルが無い・読めないときは 2。
#       定義のファイルの子 module（`crates/core/src/ui_safety/` の下のファイル。private の `inner` に触れる）が追跡に 1 件でもあれば H0 の違反
#   H3: 本番メンバーの全 `*.rs`（`build.rs` を含む。メンバー直下の tests/・benches/・examples/ だけ除く。`src/tests/` のような深い位置は除かない）に、SafeHtml を通さない HTML のタグの形のリテラルがあること。
#       対象は小文字のタグ名の表（TAGS。`<` または `</` の直後）、同じ行で `"` の後ろにある大小文字を問わないタグ名、`<!doctype`・`<!--`。
#       文字エスケープの `<`（`\x3c`・`\u{3c}` の形。0 埋めを含む）も同じ H3 で数える。
#       取り込み: 本番メンバーの全 `*.rs`（`build.rs`・tests/ を含む）の `include!`・`include_str!`・`include_bytes!`・`env!`・`option_env!`・`#[path` の出現と、
#       本番メンバーの下の `*.html`・`*.htm`・`*.xhtml`（大小文字を問わない）の追跡ファイルは、SafeHtml を通さない HTML の入口として H3 に数える。
#       取り込みの計数は試験の範囲を除き（範囲の中は参考の `T:H3i`）、コメント行（`//` で始まる行）は除かない
#       除外: コメント行（`//` で始まる行）、同じ行の 1 行の `html_literal!("…")`（左が行頭・空白・`(`・`,`・`=`・`{`・`;`・`[`・`&`・`|` のもの。
#       `xhtml_literal!`・`évil` のような非 ASCII のバイトが左のもの・`evil::` の接頭辞は除かない。`r"`・`r#"`・`stringify!` を含む行は除外しない）、
#       列 0 の `#[cfg(test)]` の直後の行が列 0 の `mod 名前 {`（行末まで）に完全一致するときのその範囲（次の列 0 の `}` まで）。
#       範囲で空にした行のうちタグの形を含むものは、合否に入れない参考（`T:H3t`）として出す（範囲の開始が文字列・コメントの中のときの見落としを人が見る）
#   Cargo.toml: 本番メンバーの Cargo.toml は手で読み（cargo には依存しない）、読めない形・外を指す入口は検査不能（2。H3 にはしない。fail-closed）。
#     引用符の中の `#`・`\`・閉じない引用符・複数行の文字列・CR などの制御文字、引用符付きのキー・見出し、`lib`・`bin` の inline table・dotted key・`[lib.x]`、
#     `[`・`{` の対応の崩れ、本番の target（`[lib]`・`[[bin]]`）の `path` が 1 行の文字列で `src/` の下の相対パス（`..` なし）でないもの。
#     試験の target（`[[test]]`・`[[bench]]`・`[[example]]`）の `path` は `src/`・`tests/`・`benches/`・`examples/` の下（`..` なし）なら通す。
#     引用符の外の 0x80 以上のバイト（非 ASCII。1 行目の UTF-8 BOM を含む。引用符の中の文字列・`#` の後ろのコメントは通す）、深さ 0 で見出しでも `key =` でもない行（許可リスト）も 2。
#     ルートの `members` の値の中の `#`・`'` の引用符・制御文字・引用符の外の非 ASCII・1 行目の BOM も 2。本番メンバーの下（tests/・benches/・examples/ を含む）の別の `Cargo.toml`（大小違いを含む）も 2
# 境界: 利用者の値の挿入（`format!`・`push_str` 等）は 4/8（#5798）、インラインスクリプト・イベント属性は 5/8（#5799）、
#   エスケープの網羅は 3/8（#5797）で扱い、ここには足さない。
# 限界: マクロ（paste・concat_idents 等）で作った識別子は見えない。`#[path]` は出現を H3 に数える（`# [path`・`#![ path`・`cfg_attr` の行の `path` の語・
#   行頭の `path =` も数える。`path = …;` の代入のような行も当たる誤検出は安全側）が、取り込み先のファイルの追跡は追わない（出現だけを数える）。
#   `.gitignore` で無視された本番メンバーの `*.rs`（`git ls-files --others --ignored --exclude-standard`）が 1 件でもあれば検査不能（2。走査の一覧に入らないため。
#   手元の `target/` などは `crates/<メンバー>/` の下には無い前提で、あれば 2 になる）。試験専用メンバー・本番の `.rs` 以外の無視されたファイルは見ない。
#   `members` の読み取りは `members = [` から最初の `]` まで（引用符の外の `#` から行末は除く）で、`[workspace]` の外・複数の `members` の記述は区別しない。
#   Cargo.toml の手読みは `[package]` の `build = "…"`・`autolib`・`autobins` 等を照合しない（`build.rs` は本番メンバーの `*.rs` として H3 の対象だが、
#   メンバーの外を指す `build =` は走査の外）。試験の target の `lib`・`bin` 以外の inline table（`test = [{ path = … }]`）も照合しない。
#   `lib`・`bin` という名前そのもののキー（`lib =`・`bin.`）は上位の記法として 2 にするため、依存・feature の名前がちょうど `lib`・`bin` のときは誤検出になる（安全側。`libc =` は当たらない）。
#   本番メンバーの下の入れ子の `Cargo.toml` は追跡・未追跡（無視されないもの）の範囲だけで、`.gitignore` で無視された manifest は見えない。
#   `#[path]` の検出は行ごとの式で、`#[path`・`#` だけの行・`:meta`・`#[$` を行のどこにあっても数え、`path` は後に `=`・コメントの開き（`/*`・`//`）・行末が続く形と、
#   `cfg_attr` を含む行の `path` を数える（行をつないでは読まない）。
#   `path` と `=` の間に別の行・`/* */` を挟む形は `path` の語が行末か `/*`・`//` の前にあるものだけ数える（`path` と `=` が離れて `#[` の後でもない形は、
#   間に属性の引数を置かれると見落とす余地が残る）。`let path = …` などの誤検出は安全側で、直す方向。
#   H0 は `macro_rules!` の区画を行をつないで期待の全文と比べない（`$` の行・`stringify` を数える行ごとの照合）。
#   Cargo.toml の手読みは UTF-8 BOM・引用符の外の非 ASCII・深さ 0 の読めない行を 2 にするが、`[package]` の `build =`・`autolib` 等は照合しない（上のとおり）。
#   Cargo.toml の手読みの NUL は、mawk・gawk では制御文字として 2 になるが、busybox awk は入力を NUL で切り捨てるため見えない（限界。NUL を含む `*.rs` は check_no_nul が別に 2 にする）。
#   BSD の sed・awk・bash 3.2 での実行は CI で未確認（#5802 の結線の後に確かめる）。`.html` 以外の拡張子のテンプレート（`.hbs`・`.tera` 等）は拾わない。
#   H3 は生の `<` の文字・`\x3c`・`\u{3c}` の形だけを見る。`concat!`・`'<'` を 1 文字ずつ足す書き方（`push('<')`）・`char::from(60)`・
#   複数行の文字列で `<` が行頭から始まらず `//` で始まる続きの行（行ごとにコメントとみなして飛ばす）は見逃す。
#   H3: 複数行の・raw string の `html_literal!` の引数は取り除けず誤検出になる（fail-safe）。`/* */` のブロックコメントは除かない。
#   H3 の除外は 1 行の中しか見ない（既知の限界。字句の状態・複数行の追跡は入れない。判断: 2026-11-29）。次の形は除外に当たらず、または逆に見落とす:
#     複数行の raw string（`r#"` の次の行以降）・複数行の `stringify!(…)` の中の `html_literal!("<…>")` は、行ごとに除外が当たって見落とす。
#     `cr"…"`（C 文字列）は raw string の判定（`r"`・`r#"`・`br`）に入らず、`html_literal!` を包むマクロ（`steal!(html_literal!("<p>"))`）は
#     左が `(` のため除外され、どちらも見落とす（自己試験 S110〜S112 が見落としを期待として固定している。直したら期待を逆にする）。
#   試験の範囲の除外は rustfmt の整形（列 0 の `#[cfg(test)]` と `mod`）が前提で、字句の状態を見ない（既知の限界。同じ判断）。複数行の文字列
#   （ふつうの文字列・raw string）・ブロックコメントの中に列 0 の `#[cfg(test)]`・`mod x {` を置かれると、次の列 0 の `}` までの本番のコードを
#   空にして見落とす（自己試験 S79・S101 が固定している）。空にした行のタグの形は `T:H3t` の参考で出すのみで、合否に入れない。
#   この試験の範囲の除外は取り込みの計数（`include!`・`include_str!`・`include_bytes!`・`env!`・`option_env!`・`#[path` 系）にも及ぶ。範囲の中の取り込みは
#   合否に数えず、参考の `T:H3i` に出す（範囲の判定は `h3_filter` の range と同じ規則。判断: 2026-11-29。自己試験 S197〜S203）。`#[cfg(test)] mod` の中の
#   `include_str!("screen_access.rs")` のような試験の取り込みを本番の違反にしないため。範囲の外の取り込みは今までどおり H3。
#   範囲の中の `//` で始まる行は参考（`T:H3t`・`T:H3i`）にも出ない。
#   6 巡目の指摘（次の 1〜8 は既知の限界として受け入れた。判断: 2026-11-29）:
#     1. Rust が空白として扱う U+0085・U+200E・U+200F・U+2028・U+2029 は `LC_ALL=C` の `[[:space:]]` に入らない。これを区切りに使った
#        `#[`・`path`・`include_str`・`!`・`use`・`as` の形は H1・H3 を抜ける。
#     2. マクロの `:ident`・`:tt`・`:path` などの断片で `path` を渡す形（`macro_rules!` の matcher に `$p:ident` を置き、本体の `#[cfg_attr(all(), $p = "…")] mod o;` へ
#        入れて `m!(path);` と呼ぶもの）は数えない。
#     3. `include!`・`include_str!`・`include_bytes!`・`env!`・`option_env!` の別名（`use core::include_str as grab;` など）を通した取り込み（`grab!(…)`）は数えない。
#     4. 定義のファイルの外で定義したマクロ（`#[macro_export]`・字句の範囲で見える `macro_rules!`・`pub(crate) use` の再公開・外部の crate のもの）を定義のファイルから呼び、
#        構築子や `inner` を変える口・取り出す口を作る形は H0 で拾えない（定義のファイルの中のマクロ呼び出しの行は H0 の照合に当たらない）。
#     5. 試験の範囲は列 0 の `}` で始まる行で終わり、その行を丸ごと空にする（列 0 の `}` が無ければファイルの末尾まで）。mod を閉じる `}` の置き方を問わず、
#        列 0 の `}` の行に続く本番のコード（`} pub fn …`）、字下げした `}` の行、同じ行で閉じて続ける形（`fn t() {} } pub const P: &str = include_str!("p.html");`）、
#        `rustfmt` の整形を外した mod・ファイル（`#[rustfmt::skip]`・`#![rustfmt::skip]`）で字下げした `}` で閉じた後のコードは、本番のコード（取り込み・タグのリテラル）として見落とす
#        （参考の `T:H3t`〔タグ〕・`T:H3i`〔取り込み〕に出るだけ。自己試験 S206 が取り込みとタグの両方を固定している）。
#        rustfmt が整形しない場所（`{}` で囲んだマクロ呼び出しの本体〔`items! { … }`〕・`macro_rules!` の本体など）の中に、列 0 の `#[cfg(test)]`・`mod x {`・
#        字下げした `}`・本番の取り込み・列 0 の `}` を置く形も同じく見落とす（自己試験 S206 が固定している。直したら期待を逆にする。判断: 2026-11-29）。
#        なお `/*` の次の行の `// */ <本番のコード>` は、取り込みの走査（S204）とタグの走査（S207）の両方で残す（`//` で始まる行のうち `*/` を含む行は空にしない）。
#     6. `.gitignore` で無視した入れ子の git repo（一覧にディレクトリとして出る）の中の `*.rs` は走査に入らない（手元だけ。CI の新しい clone には無い）。
#     7. 拡張子は小文字の `.rs` だけを見る。大小を区別しないファイルシステム（macOS・Windows など）では、小文字の `.rs` 以外の拡張子（`A.RS`・`a.Rs`）を `mod a;` で読める。
#     8. `path` は、後に `=`・コメントの開き・行末が続く形と、`cfg_attr` を含む行の `path` を数える（`let path = …` などの誤検出は安全側）。
#     置き換えの方向: 行ごとの正規表現の走査では収束しないため、構文を読む走査への置き換えを #5796 で検討する（決まっていない。決める人は利用者）。
#   NUL（0x00）を含む本番メンバーの `*.rs` は検査不能（2）。GNU grep は NUL を含む入力の一致行を出さず終了コード 0 になり、H3 が 0 件のまま素通りするため
#   （判定は `wc -c` と `tr -d '\000'` の後の長さの比較。自己試験 S205。試験専用メンバーは参考のみで、この検査をしない）。
#   H1 の誤検出（安全側。許す形は作らない）: `crate::html_literal!(`・`use crate::html_literal;`・定義の外の doc コメントの `` `html_literal!` ``・
#   `Markup` の語を含むコメント、H3 の誤検出: `env!("CARGO_PKG_VERSION")` のような `env!` の使用（本番メンバーでは 1 件でも H3）。
#   `use` の glob（`*`）は、行をまたぐ形を行ごとの形（行頭の `*,`・`a::*,`・行末の `x, *`）で数えるのみ。`use dep::{`〜`}` をつないでは判定しない。
#   表に無いタグ名・大小文字の混じった名前（`"` の前のもの）は拾わない。大文字のタグは同じ行で `"` の後ろにあるものだけ拾う
#   （複数行の文字列の `"` の無い続きの行の `<SCRIPT>` は拾わない。照合は変えない）。
#   `html_literal` の別名は、外部の crate の再公開・Cargo の `package =` による改名で入る分を追わない（依存監査の側に頼る）。
#   `env!`・`option_env!` は本番メンバーでは 1 件でも H3（許可の形は作らない）。
#   ただし試験の範囲（列 0 の `#[cfg(test)]` と `mod x {` から列 0 の `}` まで）の中の取り込みは H3 に数えず、参考の `T:H3i` に出す（判断: 2026-11-29）。
#   範囲の中の `//` で始まる行は参考にも出ない。
#   エスケープの本体（`push_text` の match の腕）は H0 の外。#5797 の試験で見る。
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

for c in git grep tr wc mktemp sed awk sort; do
  require_cmd "${c}" || exit 2
done
cd "${ROOT_DIR}"

# 本番対象・試験専用のディレクトリ（crates/<名前>）。scripts/check-crypto-primitives.sh と同じ分類に保つ。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(hub-stub console-stub it-harness e2e-harness load-harness trial-deps)

# SafeHtml・Markup・__from_markup の定義のファイルと、そこに現れてよい行（H0RE に当たる、コメント以外の行。行頭・行末の空白を除いた全文）。
# 定義の変更を人がレビューしたときだけ書き換える（opt-out の許可リストではない）。
DEF_FILE='crates/core/src/ui_safety.rs'
DEF_CHILD_DIR='crates/core/src/ui_safety/'
EXPECT_DEF=(
  '#[derive(Clone, PartialEq, Eq)]'
  'pub struct SafeHtml {'
  "inner: Cow<'static, str>,"
  'impl SafeHtml {'
  'pub fn escape_text(text: &str) -> SafeHtml {'
  'let mut out = SafeHtml {'
  'inner: Cow::Owned(String::with_capacity(text.len())),'
  'pub fn push(&mut self, other: SafeHtml) {'
  'self.inner.to_mut().push_str(&other.inner);'
  'pub fn push_text(&mut self, text: &str) {'
  'let buf = self.inner.to_mut();'
  'pub fn as_str(&self) -> &str {'
  '&self.inner'
  'pub fn into_string(self) -> String {'
  'self.inner.into_owned()'
  'pub const fn __from_markup<M: Markup>() -> SafeHtml {'
  'SafeHtml {'
  'inner: Cow::Borrowed(M::TEXT),'
  'pub trait Markup {'
  "const TEXT: &'static str;"
  'impl fmt::Debug for SafeHtml {'
  'macro_rules! html_literal {'
  '($markup:literal) => {{'
  'impl $crate::ui_safety::Markup for M {'
  "const TEXT: &'static str = \$markup;"
  '$crate::ui_safety::SafeHtml::__from_markup::<M>()'
  'mod tests {'
)

BL='(^|[^[:alnum:]_])'
BR='([^[:alnum:]_]|$)'
H1RE="${BL}Markup${BR}"
H2RE="${BL}__from_markup${BR}"
TAGS='html|head|body|form|input|button|script|style|div|span|p|a|img|iframe|frame|meta|link|title|ul|ol|li|table|tr|td|th|label|section|main|nav|header|footer|h[1-6]|br|hr|b|i|em|strong|svg|template|object|embed|base|textarea|select|option|noscript|pre|code'
H3_LOWER="<(/)?(${TAGS})([[:space:]/>]|\$)"
H3_ANY="\"[^\"]*<(/)?(${TAGS})([[:space:]/>]|\$)"
H3_DECL='<![dD][oO][cC][tT][yY][pP][eE]|<!--'
# 文字エスケープの `<`（\x3c・\u{3c}・\u{003c}）
H3_ESC='\\x3c|\\u\{[0_]*3_*c_*\}'
# `html_literal` の影の定義（H1 に数える）。`macro_rules!` の名前が次の行に分かれる形（行末が `!`）も含む。
H1_SHADOW="${BL}macro_rules[[:space:]]*!([[:space:]]*(r#)?html_literal${BR}|[[:space:]]*\$)|${BL}macro[[:space:]]+(r#)?html_literal${BR}|${BL}as[[:space:]]+(r#)?html_literal${BR}|${BL}as[[:space:]]+(r#)?fandhe_auth_core${BR}"
# 呼び出しの左に許す 1 文字（H1 の呼び出しの形と H3 の除外で共通。識別子・`:`・`"`・非 ASCII のバイトは含めない）
HL_LEFT='[[:space:](,={;[&|]'
# 許した形を取り除いた後に残る `html_literal`・glob の import・`#[macro_use]`（H1）
# glob は 1 行の `use … *` に加え、複数行の形（`use dep::{` の次の行の `*,`・行頭の `a::*,`・行末の `x, *`）の各行も数える（安全側。ブロックコメントの ` *` だけの行も当たる。`//` で始まる doc コメントの例は当たらない）。
H1_RESIDUE="${BL}html_literal${BR}|${BL}macro_use${BR}|^[[:space:]]*(pub[^;]*[[:space:]])?use[[:space:]][^;]*\\*|^[[:space:]]*[A-Za-z_][A-Za-z0-9_:]*::\\*[[:space:]]*(,|\\}|;|\$)|^[[:space:]]*\\*[[:space:]]*(,|\\}|;|\$)|,[[:space:]]*\\*[[:space:]]*(,|\\}|;|\$)"
# 取り込み（H3 に数える）
# `#[path`（本番の `mod` の取り込み先を `src/` の外・別名にできる）も数える。安全側に広く数える（誤検出は直す方向）:
#   `#`・`!`・`[` の間の空白（`# [path`・`#![ path`）、`cfg_attr` の行で `path` の語を含むもの、属性が行をまたぐ形（行頭の `path =`）。
#   許可リストではなく、属性の断片と、`path` の後に `=`・コメントの開き・行末が続く形・`cfg_attr` を含む行の `path` を数える（行をつないで読まない。`let path = …` などの誤検出は安全側で、直す方向）:
#   H3_INC_ATTR = `#[path`（`r#path` を含む）、H3_INC_PATH = `path` の語の後に `=`・ブロック/行コメントの開き・行末が続く形（`all(), path = …`・`path /**/ =`・
#   `path` で行が終わり `=` が次の行の形。`let path = …` なども当たる）、H3_INC_HASH = `#` だけの行（`#` と `[` が別の行）、
#   H3_INC_META = `:meta` の断片指定子と `#[$`（マクロが属性を組み立てる形）。
H3_INC_MACRO="${BL}(include(_str|_bytes)?|env|option_env)[[:space:]]*!"
H3_INC_ATTR="#[[:space:]]*!?[[:space:]]*\\[[[:space:]]*(r#)?path"
H3_INC_CFGATTR="cfg_attr.*${BL}path${BR}"
H3_INC_PATH="${BL}(r#)?path[[:space:]]*(=|/[*/]|\$)"
H3_INC_HASH="^[[:space:]]*#[[:space:]]*!?[[:space:]]*\$"
H3_INC_META=":[[:space:]]*meta${BR}|#[[:space:]]*!?[[:space:]]*\\[[[:space:]]*\\\$"
H3_INCLUDE="${H3_INC_MACRO}|${H3_INC_ATTR}|${H3_INC_CFGATTR}|^[[:space:]]*path[[:space:]]*=|${H3_INC_PATH}|${H3_INC_HASH}|${H3_INC_META}"
# 定義のファイルの指紋に入れる行（check_h0。EXPECT_DEF と完全一致で 1 回ずつ）
H0RE="${BL}(Markup|__from_markup|derive|macro_rules|macro|mod|impl|pub|inner|transmute|include|include_str|include_bytes|stringify)${BR}|\\\$|SafeHtml[[:space:]]*\{|->.*(SafeHtml|Self)|for[[:space:]]+(SafeHtml|Self)|\\\$[[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*:[[:space:]]*[a-z]+|${BL}TEXT${BR}|#\\[path"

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
  local out="$1" f="$2" raw="${1}.idr" res="${1}.idres"
  : >"${raw}"
  run_grep "${raw}" H1 "${f}" -E -- "${H1RE}" <"${f}"
  run_grep "${raw}" H1 "${f}" -E -- "${H1_SHADOW}" <"${f}"
  # 許した形（行頭の use 1 文・呼び出し・super/self の glob）を取り除いて、残りがあれば H1（UISF-2。許した形以外はすべて数える）。
  # 呼び出しは隣り合う場合に左の 1 文字を共有するため 2 回流す。置換は名前だけを消し、行番号を保つ。
  sed -E \
    -e 's/^[[:space:]]*use[[:space:]]+fandhe_auth_core::html_literal;//' \
    -e 's/^[[:space:]]*use[[:space:]]+(super|self)::\*;//' \
    -e 's/(^|'"${HL_LEFT}"')(fandhe_auth_core::)?html_literal!\(/\1(/g' \
    -e 's/(^|'"${HL_LEFT}"')(fandhe_auth_core::)?html_literal!\(/\1(/g' "${f}" >"${res}" || {
    log "error: h1 filter failed; cannot inspect"
    exit 2
  }
  run_grep "${raw}" H1 "${f}" -E -- "${H1_RESIDUE}" <"${res}"
  sort -u "${raw}" >>"${out}" || {
    log "error: sort failed; cannot inspect"
    exit 2
  }
  rm -f -- "${raw}" "${res}"
  run_grep "${out}" H2 "${f}" -E -- "${H2RE}" <"${f}"
}

# scan_include <出力先> <file>: 取り込み（`include!` 系）の出現を H3 に数える。定義のファイルを含む全 `*.rs` が対象。
# 試験の範囲（h3_filter の range と同じ規則）の中の取り込みは合否に数えず、参考の T:H3i に出す（判断: 2026-11-29）。
scan_include() {
  local flt="${1}.inf" tg="${1}.inr"
  h3_filter "$2" notest >"${flt}" || {
    log "error: include filter failed; cannot inspect"
    exit 2
  }
  run_grep "$1" H3 "$2" -E -- "${H3_INCLUDE}" <"${flt}"
  h3_filter "$2" range >"${flt}" || {
    log "error: include range filter failed; cannot inspect"
    exit 2
  }
  : >"${tg}"
  run_grep "${tg}" H3i "$2" -E -- "${H3_INCLUDE}" <"${flt}"
  sort -u "${tg}" | sed 's/^/T:/' >>"$1" || {
    log "error: sort failed; cannot inspect"
    exit 2
  }
  rm -f -- "${flt}" "${tg}"
}

# h3_filter <file>: コメント行・試験の mod の範囲を空行にし、行番号を保ったまま標準出力へ出す。
# 列 0 の `#[cfg(test)]` の直後の行が列 0 の `mod 名前 {`（行末まで）に完全一致するときだけ、次の列 0 の `}` までを除く
# （`mod t {} fn prod() …` のように行に続きがあるものは範囲にしない）。
# 第 2 引数が range のときは逆に、試験の範囲の中の行（コメント行を除く）だけを出す（範囲で空にした行の見落としの参考。T:H3t・T:H3i）。範囲の中の `//` で始まる行は出さない（参考にも出ない）。
# main の mode では、`//` で始まる行のうち `*/` を含む行は残す（`/*` の直後の `// */ <本番のコード>` を H3 の走査に載せるため。S207。判断: 2026-11-29）。
# 第 2 引数が notest のときは、試験の範囲だけを空にし、コメント行は残す（取り込みの計数用。scan_include。判断: 2026-11-29）。
h3_filter() {
  awk -v mode="${2:-main}" '
    BEGIN { cfg = 0; intest = 0 }
    {
      line = $0
      if (intest) {
        if (line ~ /^}/) { intest = 0 }
        if (mode == "range" && line !~ /^[ \t]*\/\//) { print line } else { print "" }
        next
      }
      if (cfg && line ~ /^mod [A-Za-z0-9_]+ \{[ \t]*$/) {
        cfg = 0
        intest = 1
        print ""; next
      }
      cfg = (line == "#[cfg(test)]")
      if (mode == "range") { print ""; next }
      if (mode == "notest") { print line; next }
      # `/*` の次の行の `// */ pub const S: &str = "<div>";` は、`*/` で閉じた後が本番のコードになる。`//` で始まる行でも `*/` を含む行は空にしない（安全側の誤検出）
      if (line ~ /^[ \t]*\/\// && line !~ /\*\//) { print ""; next }
      print line
    }
  ' "$1"
}

# scan_h3 <出力先> <file>: H3。
# shellcheck disable=SC2094 # file は読む入力で、出力先とは別のファイル
scan_h3() {
  local out="$1" f="$2" flt="${1}.h3f" raw="${1}.h3r"
  # 除くのは、左が HL_LEFT の 1 文字（または行頭）のものだけ。識別子の一部（`xhtml_literal!`）・`:`・`"`・非 ASCII のバイトが左のものは除かない。
  # `\1` で左の 1 文字を戻す。許す接頭辞は `$crate::`・`crate::`・`fandhe_auth_core::` だけ（`evil::html_literal!(…)` は除かない）。
  # raw string（`r"`・`r#"`）と `stringify!` を含む行は、中の `html_literal!(…)` が文字列・引数になりうるため除かない。
  h3_filter "${f}" | sed -E \
    -e '/(^|[^[:alnum:]_])b?r#*"|stringify[[:space:]]*!/!s/(^|'"${HL_LEFT}"')html_literal!\("([^"\\]|\\.)*"\)/\1/g' \
    -e '/(^|[^[:alnum:]_])b?r#*"|stringify[[:space:]]*!/!s/(^|'"${HL_LEFT}"')(\$crate|crate|fandhe_auth_core)::html_literal!\("([^"\\]|\\.)*"\)/\1/g' >"${flt}" || {
    log "error: h3 filter failed; cannot inspect"
    exit 2
  }
  : >"${raw}"
  run_grep "${raw}" H3 "${f}" -E -- "${H3_LOWER}" <"${flt}"
  run_grep "${raw}" H3 "${f}" -E -i -- "${H3_ANY}" <"${flt}"
  run_grep "${raw}" H3 "${f}" -E -- "${H3_DECL}" <"${flt}"
  run_grep "${raw}" H3 "${f}" -E -i -- "${H3_ESC}" <"${flt}"
  # 試験の範囲で空にした行のうちタグの形を含むものは参考（T:H3t）。範囲の開始が文字列・コメントの中のときの見落としを人が見る。
  local rng="${1}.h3t" tg="${1}.h3tg"
  h3_filter "${f}" range >"${rng}" || {
    log "error: h3 range filter failed; cannot inspect"
    exit 2
  }
  : >"${tg}"
  run_grep "${tg}" H3t "${f}" -E -- "${H3_LOWER}" <"${rng}"
  run_grep "${tg}" H3t "${f}" -E -i -- "${H3_ANY}" <"${rng}"
  run_grep "${tg}" H3t "${f}" -E -- "${H3_DECL}" <"${rng}"
  run_grep "${tg}" H3t "${f}" -E -i -- "${H3_ESC}" <"${rng}"
  sort -u "${tg}" | sed 's/^/T:/' >>"${out}" || {
    log "error: sort failed; cannot inspect"
    exit 2
  }
  rm -f -- "${rng}" "${tg}"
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
  # 字句の状態は追わないため、指紋の行の読み取りを迷わせる形（ブロックコメント・raw string・行末で閉じない文字列）が
  # 定義のファイル（`//` で始まる行を除く）にあれば、それだけで H0 に数える（fail-closed。定義の変更として人がレビューする）。
  if has_match -F -- '/*' "${a}"; then
    printf 'H0\t%s:lexical-block-comment\n' "${f}" >>"${out}"
  fi
  if has_match -E -- '(^|[^[:alnum:]_])[bc]?r#*"' "${a}"; then
    printf 'H0\t%s:lexical-raw-string\n' "${f}" >>"${out}"
  fi
  rc=0
  # 行ごとに `"` の開閉を数え（`\` の次の 1 文字は飛ばす・文字列の外の `//` から行末は読まない）、行末で開いたままなら複数行の文字列とみなす。文字リテラルは読み飛ばす。
  awk '{
    sub(/^[0-9]+:/, ""); s = 0; n = length($0)
    for (i = 1; i <= n; i++) {
      c = substr($0, i, 1)
      if (s) { if (c == "\\") i++; else if (c == "\"") s = 0 }
      else if (c == "\"") s = 1
      else if (c == "\047") {
        # 文字リテラル（`\047"\047`・`\047\\\047\047`）の中の `"` を文字列の開始と読まない。ライフタイム（`\047static`）は 3 文字目が `\047` でないので当たらない。
        if (substr($0, i + 1, 1) == "\\") { j = i + 3; while (j <= n && substr($0, j, 1) != "\047") j++; i = j }
        else if (substr($0, i + 2, 1) == "\047") i += 2
      }
      else if (c == "/" && substr($0, i + 1, 1) == "/") break
    }
    if (s) bad = 1
  } END { exit bad }' "${a}" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf 'H0\t%s:lexical-open-string\n' "${f}" >>"${out}"
  fi
  rc=0
  grep -E -- "${H0RE}" "${a}" >"${b}" || rc=$?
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

# check_ignored_rs <NUL 区切りの一覧>: `.gitignore` で無視された本番メンバーの `*.rs` は走査の一覧（追跡・未追跡の無視されないもの）に入らず、
# H3 などの外でビルドに入りうる（`#[path]`・`include!` の先など）。1 件でもあれば検査不能（2。fail-closed）。
# 拡張子は小文字の `.rs` だけを見る。大小を区別しないファイルシステム（macOS・Windows など）では、小文字の `.rs` 以外の拡張子（`A.RS`・`a.Rs`）を `mod a;` で読めるため、数えない分は既知の限界（冒頭の限界の節。判断: 2026-11-29）。
check_ignored_rs() {
  local p top
  while IFS= read -r -d '' p; do
    top="${p#crates/}"
    top="${top%%/*}"
    case "${p}" in
      *.rs)
        if in_list "${top}" "${PROD_DIRS[@]}"; then
          log "error: git-ignored .rs file under a production member; cannot inspect"
          exit 2
        fi
        ;;
    esac
  done <"$1"
}

# check_no_nul <file>: NUL（0x00）を含む本番の `*.rs` は検査不能（2。fail-closed）。
# GNU grep は NUL を含む入力の一致行を出さず終了コード 0 になり、H3 などが 0 件のまま素通りする。
# 判定は元の長さと NUL を除いた長さの比較（bash 3.2・BSD/GNU で動く。`grep -P` は使わない）。
check_no_nul() {
  local a b
  a="$(wc -c <"$1")" || {
    log "error: wc failed; cannot inspect"
    exit 2
  }
  b="$(tr -d '\000' <"$1" | wc -c)" || {
    log "error: tr failed; cannot inspect"
    exit 2
  }
  # BSD の wc は前に空白を付ける。前後の空白を除いた後が数字だけでなければ（wc が何も出さない・数字以外を出す）、比較が素通りしないよう検査不能（2）にする。
  a="${a#"${a%%[![:space:]]*}"}"
  a="${a%"${a##*[![:space:]]}"}"
  b="${b#"${b%%[![:space:]]*}"}"
  b="${b%"${b##*[![:space:]]}"}"
  case "${a}" in
    '' | *[!0-9]*)
      log "error: unexpected wc output; cannot inspect"
      exit 2
      ;;
  esac
  case "${b}" in
    '' | *[!0-9]*)
      log "error: unexpected wc output; cannot inspect"
      exit 2
      ;;
  esac
  if [ "${a}" -ne "${b}" ]; then
    log "error: NUL byte in a production .rs file; cannot inspect"
    exit 2
  fi
}

# scan_tree <LIST> <OUT>: 現在のディレクトリを木の根として、NUL 区切りの一覧の全ファイルを走査して報告し、
# 終了コード 0（合格）・1（違反）・2（検査不能）で `exit` する（関数の戻りにしない。`set -e` が `||` の文脈で無効になるのを避ける）。
# 主ループ（本番と試験専用の振り分け・`T:` への付け替え・終了コード）はここにあり、自己試験が一時の木で通しで確かめる。
scan_tree() {
  local list="$1" out="$2" tmp="${2}.tmp" def_found=0 p top scope dst r fails tn
  local prod_n=0 test_n=0
  # 定義のファイルは H0 で指紋を照合する（H1・H2 の対象からは外すが、除外ではなく固定）。
  check_h0 "${out}" "${DEF_FILE}"
  # NUL 区切りの一覧を read -d '' で読み、完全一致で所属を判定する（BSD grep は -z 非対応で可搬でない）。
  while IFS= read -r -d '' p; do
    if [ "${p}" = "${DEF_FILE}" ]; then
      def_found=1
      break
    fi
  done <"${list}"
  if [ "${def_found}" -ne 1 ]; then
    log "error: definition file is not in the scan list; cannot inspect"
    exit 2
  fi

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
      dst="${out}"
    elif in_list "${top}" "${TEST_ONLY_DIRS[@]}"; then
      scope='test'
      dst="${tmp}"
      : >"${tmp}"
    else
      log "error: file under unclassified crates/${top}; cannot inspect"
      exit 2
    fi
    # 本番メンバーの下（tests/・benches/・examples/ を含む）の別の Cargo.toml（入れ子の package・workspace）は検査不能（2）。
    # メンバー直下の `Cargo.toml` だけが許す形で、`cargo.toml` の大小違いは別の manifest とみなして止める。
    if [ "${scope}" = prod ]; then
      case "${p}" in
        "crates/${top}/Cargo.toml") ;;
        */[Cc][Aa][Rr][Gg][Oo].[Tt][Oo][Mm][Ll])
          log "error: nested Cargo.toml under a production member; cannot inspect"
          exit 2
          ;;
      esac
    fi
    # 通常のファイルでない追跡パス（gitlink・壊れたリンク・消えたファイル）は走査できない。本番の範囲では検査不能（2）。
    if [ ! -f "${p}" ]; then
      if [ "${scope}" = prod ]; then
        log "error: non-regular or missing path in production scope; cannot inspect"
        exit 2
      fi
      continue
    fi
    if [ "${scope}" = prod ]; then
      prod_n=$((prod_n + 1))
    else
      test_n=$((test_n + 1))
    fi
    # 定義のファイルの子 module は private の inner に触れる。追跡に 1 件でもあれば H0 の違反。
    case "${p}" in
      "${DEF_CHILD_DIR}"*) printf 'H0\t%s:child-module\n' "${p}" >>"${dst}" ;;
    esac
    # SafeHtml を通さない HTML の入口（テンプレートのファイル）。
    case "${p}" in
      *.[hH][tT][mM] | *.[hH][tT][mM][lL] | *.[xX][hH][tT][mM][lL]) printf 'H3\t%s:html-file\n' "${p}" >>"${dst}" ;;
    esac
    case "${p}" in
      *.rs)
        if [ "${scope}" = prod ]; then
          check_no_nul "${p}"
        fi
        [ "${p}" = "${DEF_FILE}" ] || scan_ident "${dst}" "${p}"
        scan_include "${dst}" "${p}"
        # H3 は本番メンバーの全 `*.rs`。メンバー直下の tests/・benches/・examples/ だけを除く（`src/tests/` のような深い位置は除かない）。
        case "${p#crates/"${top}"/}" in
          tests/* | benches/* | examples/*) ;;
          *) scan_h3 "${dst}" "${p}" ;;
        esac
        ;;
    esac
    # 試験専用の範囲は参考。規則の結果を T: 付きに付け替えて、合否の集計に入れない。
    if [ "${scope}" = test ]; then
      sed -e '/^T:/!s/^/T:/' "${tmp}" >>"${out}"
    fi
  done <"${list}"
  rm -f -- "${tmp}"

  non_empty "${prod_n}" || {
    log "error: no files in the production scope; cannot inspect"
    exit 2
  }

  fails=0
  for r in H0 H1 H2 H3; do
    count_lines "^${r}	" "${out}"
    log "${r}: ${COUNT}"
    show_lines "^${r}	" "${out}" 's/^[^	]*	/  /'
    fails=$((fails + COUNT))
  done
  count_lines '^T:' "${out}"
  tn="${COUNT}"
  log "warning test-only crates and test ranges (advisory, not counted): ${tn}"
  show_lines '^T:' "${out}" 's/^T://;s/	/ /g;s/^/  /'

  log "scanned: production files ${prod_n}, test-only files ${test_n}; violations ${fails}"
  if [ "${fails}" -gt 0 ]; then
    exit 1
  fi
  exit 0
}

# Cargo.toml を読む awk の共通部品（check_members・check_manifest_paths）。cargo には依存しない（CI の check ジョブに cargo があるとは限らない）。
# clean(s) は引用符の外の `#` 以降を除いた行を返し、次のグローバルを更新する:
#   qbad = 1: 引用符の中の `#`・`\`・閉じない引用符・複数行の文字列の開き（`"""`・`'''`）・タブ以外の制御文字（CR を含む）・
#     引用符の外の 0x80 以上のバイト（非 ASCII。BOM を含む。引用符の中と `#` の後ろのコメントは通す）。読めない形で、呼び出し側は検査不能（2）にする。
#   chkbom(行): 1 行目の BOM を qbad にする（呼び出し側が NR == 1 で呼ぶ）。
#   bd: 引用符の外の `[`・`{` と `]`・`}` の差（複数行の配列・inline table の続きの行を見出しと読み違えないための深さ）。
#   qkey: 引用符の外の最初の `=` より左に引用符があった（引用符付きのキー）。
# POSIX クラス・interval 式は使わない（古い awk で当たらずに素通りするのを避ける）。
AWK_TOML='
function tinit(   k) {
  if (PR != "") return
  for (k = 32; k < 127; k++) PR = PR sprintf("%c", k)
  # NUL（k = 0）も入れる。mawk・gawk は入力の NUL を保つため引用符の中の NUL も 2 になる。busybox awk は入力を NUL で切り、sprintf("%c", 0) も空になるため、この awk では NUL を見られない（既知の限界）。
  for (k = 0; k < 32; k++) if (k != 9) CT = CT sprintf("%c", k)
  CT = CT sprintf("%c", 127)
}
# 1 行目の UTF-8 BOM（0xEF 0xBB 0xBF）は読めない形（qbad）。見出しの前に付くと cargo は読めても、行頭が `[` でなくなり照合が素通りする。
function chkbom(s) {
  tinit()
  if (index(s, sprintf("%c%c%c", 239, 187, 191)) == 1) qbad = 1
}
function clean(s,   i, n, c, q, o, eq) {
  tinit()
  q = ""; o = ""; eq = 0; bd = 0; qkey = 0; n = length(s)
  if (index(s, "\"\"\"") || index(s, "\047\047\047")) qbad = 1
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c != "\t" && index(PR, c) == 0) {
      # 印字可能な ASCII・タブ以外。制御文字は引用符の中でも読めない形、0x80 以上のバイトは引用符の外でだけ読めない形（文字列の値の非 ASCII は通す）。
      # 大小比較は使わず（awk による符号の扱いの差を避ける）、index() で表と照合する。
      if (index(CT, c) > 0 || q == "") qbad = 1
    }
    if (q != "") {
      if (c == q) q = ""
      else if (c == "#" || c == "\\") qbad = 1
      o = o c
    } else if (c == "\"" || c == "\047") {
      q = c; o = o c
      if (!eq) qkey = 1
    } else if (c == "#") {
      break
    } else {
      if (c == "=") eq = 1
      else if (c == "[" || c == "{") bd++
      else if (c == "]" || c == "}") bd--
      o = o c
    }
  }
  if (q != "") qbad = 1
  return o
}
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
'

# check_members <Cargo.toml>: members の全件が `crates/<名前>` の 1 段で、PROD_DIRS か TEST_ONLY_DIRS に分類されていることを確かめる。
# `crates/` の外の値・glob・分類漏れ・0 件は検査不能（2）。`members = [` から最初の `]` までの引用符の値を読む。
# members の区間の読めない形（引用符の中の `#`・`\`、閉じない引用符、`'` の引用符、制御文字）も検査不能（2。qbad の番兵を値として受ける）。
check_members() {
  local m name found=0 members
  members="$(awk "${AWK_TOML}"'
    NR == 1 { chkbom($0) }
    /^members[ \t]*=/ { on = 1 }
    on {
      line = clean($0)
      if (index(line, "\047")) qbad = 1
      print line
      if (line ~ /\]/) exit
    }
    END { if (qbad) print "\"@@BAD@@\"" }
  ' "$1" | grep -o '"[^"]*"' | tr -d '"')" || {
    log "error: cannot read workspace members; cannot inspect"
    exit 2
  }
  # 一覧は 1 行 1 件で読む（未クォートの展開による単語分割・glob を避ける）。
  while IFS= read -r m; do
    [ -n "${m}" ] || continue
    found=1
    case "${m}" in
      '@@BAD@@')
        log "error: unreadable workspace members (quote, comment or control character); cannot inspect"
        exit 2
        ;;
      crates/*/* | crates/ | crates/. | crates/..)
        log "error: workspace member is not a single directory under crates/: ${m}; cannot inspect"
        exit 2
        ;;
      crates/*) ;;
      *)
        log "error: workspace member outside crates/: ${m}; cannot inspect"
        exit 2
        ;;
    esac
    name="${m#crates/}"
    if ! in_list "${name}" "${PROD_DIRS[@]}" && ! in_list "${name}" "${TEST_ONLY_DIRS[@]}"; then
      log "error: workspace member not classified (add to PROD_DIRS or TEST_ONLY_DIRS): ${name}; cannot inspect"
      exit 2
    fi
  done <<<"${members}"
  if [ "${found}" -ne 1 ]; then
    log "error: no workspace members found; cannot inspect"
    exit 2
  fi
}

# check_manifest_paths <crate の Cargo.toml>: 本番メンバーの Cargo.toml を手で読み、読めない形・外を指す入口は検査不能（2。fail-closed）。
# H3 の走査はメンバーのディレクトリの下の `*.rs` だけなので、外を指す入口・読み取りを迷わせる形は走査の外になる。次のどれかで 2:
#   - 引用符の中の `#`・`\`、閉じない引用符、複数行の文字列、タブ以外の制御文字（clean の qbad）
#   - 見出しが裸のキーだけの `[a.b]`・`[[a.b]]` でないもの（引用符付きの見出し・空白や記号を含むもの）。深さ 0 のときだけ見出しと読む
#   - 引用符付きのキー（`"path" = …`）、`lib`・`bin` で始まる `lib =`・`bin =`・`lib.`・`bin.`（上位の inline table・dotted key）、`[lib.x]` のような見出し
#   - 本番の target（`[lib]`・`[[bin]]`）の `path` の値が、1 行の文字列で `src/` の下でない、または `..` を含む
#   - 試験の target（`[[test]]`・`[[bench]]`・`[[example]]`）の `path` が `src/`・`tests/`・`benches/`・`examples/` の下でない、または `..` を含む
#     （試験の target は tests/・benches/・examples/ の下に置くのが通常で、これらはメンバー直下の除外と同じ範囲。`..` で外へ出るものは止める）
#   - `[`・`{` の対応が崩れている・閉じない（深さが負・0 以外で終わる）
check_manifest_paths() {
  local rc=0
  awk "${AWK_TOML}"'
    BEGIN { depth = 0; sec = "" }
    {
      if (NR == 1) chkbom($0)
      t = trim(clean($0))
      if (t == "") next
      if (depth == 0 && t ~ /^\[/) {
        h = t; gsub(/[ \t]/, "", h)
        if (h !~ /^\[\[?[A-Za-z0-9_.-]+\]\]?$/) bad = 1
        k = h; gsub(/^\[+/, "", k); gsub(/\]+$/, "", k)
        sec = ""
        if (h == "[lib]" || h == "[[bin]]") sec = "prod"
        else if (h == "[[test]]" || h == "[[bench]]" || h == "[[example]]") sec = "tst"
        else if (k ~ /^(lib|bin)([.]|$)/) bad = 1
        next
      }
      if (depth == 0) {
        if (qkey) bad = 1
        # 許可リスト: 深さ 0 の行は `key =`（裸のキー・dotted key）だけ。見出しでも `key =` でもない行（読めない形）は 2。
        if (t !~ /^[A-Za-z0-9_.-]+[ \t]*=/) bad = 1
        if (t ~ /^(lib|bin)[ \t]*[.=]/) bad = 1
        if (sec != "" && t ~ /^path[ \t]*=/) {
          v = t; sub(/^[^=]*=[ \t]*/, "", v)
          if (v !~ /^("[^"]*"|\047[^\047]*\047)$/) bad = 1
          else {
            v = substr(v, 2, length(v) - 2)
            if (index(v, "..")) bad = 1
            if (sec == "prod" && v !~ /^src\//) bad = 1
            if (sec == "tst" && v !~ /^(src|tests|benches|examples)\//) bad = 1
          }
        }
      }
      depth += bd
      if (depth < 0) bad = 1
    }
    END { if (qbad || depth != 0) bad = 1; exit bad }
  ' "$1" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    log "error: unreadable or unsafe member manifest (target path, quoting or table form); cannot inspect"
    exit 2
  fi
}

# 一時ファイルは実行者専用の mktemp -d の中に置く（予測できる名前を共有の一時領域へ作らない。CWE-59）。
# 自己試験の作業場所もこの下に作り、1 つの trap で消す。
WORK="$(mktemp -d)" || {
  log "error: cannot create temp dir; cannot inspect"
  exit 2
}
trap 'rm -rf -- "${WORK}"' EXIT

ST_FAIL=0
# 同じ S 名で複数の場合（ループ）を確かめる箇所は、呼び出しの前に ST_CASE へ場合を入れ、後で空に戻す（失敗の行で場合を識別するため）。
ST_CASE=''
fail_selftest() {
  log "FAIL selftest $1${ST_CASE:+ [${ST_CASE}]}: $2"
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
  local t out rc real_def=("${EXPECT_DEF[@]}") pfx
  pfx="[$(basename "$0")]"
  t="${WORK}/st"
  mkdir -- "${t}" || {
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  }
  out="${t}/out"
  : >"${out}"
  # mk <名前> <行>...: fixture を作る（1 引数 1 行）。
  mk() {
    local name="$1"
    shift
    printf '%s\n' "$@" >"${t}/${name}" || { log "error: cannot write fixture (${name}); cannot inspect"; exit 2; }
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
  # 左が識別子の一部（xhtml_literal!・my_html_literal!）・別の経路（evil::）の同名のマクロの呼び出しは除かない（UISF-2）
  mk p16.rs 'let s = xhtml_literal!("<div>");'
  chk S30 h3 H3 pos p16.rs
  mk p17.rs 'let s = my_html_literal!("<p>");'
  chk S31 h3 H3 pos p17.rs
  mk p18.rs 'let s = evil::html_literal!("<div>");'
  chk S32 h3 H3 pos p18.rs
  mk p19.rs 'let s = evil::crate::html_literal!("<div>");'
  chk S33 h3 H3 pos p19.rs
  # 文字エスケープの `<`
  mk p20.rs 'let s = "\x3cscript>";'
  chk S34 h3 H3 pos p20.rs
  mk p21.rs 'let s = "\u{3c}div>";'
  chk S35 h3 H3 pos p21.rs
  mk p22.rs 'let s = "\u{003C}div>";'
  chk S36 h3 H3 pos p22.rs
  # 列 0 の `#[cfg(test)]` の次の行が `mod t {} fn prod() …` のとき、行ごと空にしない
  mk p23.rs '#[cfg(test)]' 'mod t {} fn prod() -> &'"'"'static str { "<p>" }'
  chk S37 h3 H3 pos p23.rs
  # 取り込み
  mk i1.rs 'const P: &str = include_str!("page.html");'
  : >"${out}"
  scan_include "${out}" "${t}/i1.rs"
  expect_count S38 H3 pos "${out}"
  mk i2.rs 'include!(concat!(env!("OUT_DIR"), "/x.rs"));'
  : >"${out}"
  scan_include "${out}" "${t}/i2.rs"
  expect_count S39 H3 pos "${out}"
  mk i3.rs 'let b = include_bytes ! ("a.bin");'
  : >"${out}"
  scan_include "${out}" "${t}/i3.rs"
  expect_count S40 H3 pos "${out}"
  mk i4.rs 'let x = my_include!(1); let y = not_include_str(2);'
  : >"${out}"
  scan_include "${out}" "${t}/i4.rs"
  expect_count S41 H3 neg "${out}"
  # env!・option_env!（中4）
  mk i5.rs 'let v = env!("X"); let w = option_env!("Y");'
  : >"${out}"
  scan_include "${out}" "${t}/i5.rs"
  expect_count S96 H3 pos "${out}"
  mk i6.rs 'let v = my_env!(1); let w = std::env::var("A"); let x = my_option_env!(2);'
  : >"${out}"
  scan_include "${out}" "${t}/i6.rs"
  expect_count S97 H3 neg "${out}"
  # #[path の亜種（中2）: `#`・`!`・`[` の間の空白、cfg_attr の path、行をまたぐ属性（行頭の path =）
  mk i7.rs '# [path = "../o.rs"]' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i7.rs"
  expect_count S120 H3 pos "${out}"
  mk i8.rs '#![ path = "../o.rs"]' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i8.rs"
  expect_count S121 H3 pos "${out}"
  mk i9.rs '#[cfg_attr(feature = "x", path = "../o.rs")]' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i9.rs"
  expect_count S122 H3 pos "${out}"
  mk i10.rs '#[cfg_attr(' '    feature = "x",' '    path = "../o.rs"' ')]' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i10.rs"
  expect_count S123 H3 pos "${out}"
  mk i11.rs '#[' '    path = "../o.rs"' ']' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i11.rs"
  expect_count S124 H3 pos "${out}"
  mk i12.rs '#[cfg_attr(test, derive(Debug))]' 'let a = x.path(); let my_path = 1; let pathy = 2;' 'let p = a_path = 3;'
  : >"${out}"
  scan_include "${out}" "${t}/i12.rs"
  expect_count S125 H3 neg "${out}"
  # 中2（5 巡目）: `path` の語・属性の断片は行のどこにあっても H3（誤検出は安全側）。部品ごとに、その部品だけが当たる fixture を置く。
  # inc <S 名> <pos|neg> <行>...: fixture を作って scan_include を流す。
  inc() {
    local sn="$1" want="$2"
    shift 2
    mk inc.rs "$@"
    : >"${out}"
    scan_include "${out}" "${t}/inc.rs"
    expect_count "${sn}" H3 "${want}" "${out}"
  }
  inc S170 pos '#[cfg_attr(' '    all(), path = "../o.rs"' ')]' 'mod o;'
  inc S171 pos '#' '[path = "../o.rs"]' 'mod o;'
  inc S172 pos '#[r#path = "../o.rs"]' 'mod o;'
  inc S173 pos 'macro_rules! m { ($a:meta) => { #[$a] mod o; } }' 'm!(path = "../o.rs");'
  inc S174 pos '#[r#path"../o.rs"]'
  inc S175 pos '    all(), path'
  inc S176 pos ', path /**/ = "../o.rs")]'
  inc S177 pos ', path // x'
  inc S178 pos '#' '[cfg(unix)]'
  inc S179 pos '($a:meta) => {'
  inc S180 pos '#[$a] mod o;'
  inc S181 pos 'm!(path = "../o.rs");'
  inc S182 neg 'let path_buf = 1; let p2 = a.path(); let x: metadata = 2; let y = b::meta_x;' '#[derive(Debug)]' '#![allow(dead_code)]' 'let r = a_path / 2;'
  # 試験の範囲の中の取り込みは H3 に数えず T:H3i に出す。範囲の外は今までどおり H3（判断: 2026-11-29）
  mk i13.rs '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = include_str!("a.rs"); }' '}'
  : >"${out}"
  scan_include "${out}" "${t}/i13.rs"
  expect_count S197 H3 neg "${out}"
  expect_count S197 T:H3i pos "${out}"
  mk i14.rs '#[cfg(test)]' 'mod tests {' '    fn t() {}' '}' 'const P: &str = include_str!("page.html");'
  : >"${out}"
  scan_include "${out}" "${t}/i14.rs"
  expect_count S198 H3 pos "${out}"
  expect_count S198 T:H3i neg "${out}"
  mk i15.rs '#[cfg(test)]' 'mod tests {' '    fn t() {}' '}' 'const V: &str = env!("A");'
  : >"${out}"
  scan_include "${out}" "${t}/i15.rs"
  expect_count S199 H3 pos "${out}"
  mk i16.rs '#[cfg(test)]' 'mod tests {' '    fn t() {}' '}' '#[path = "../o.rs"]' 'mod o;'
  : >"${out}"
  scan_include "${out}" "${t}/i16.rs"
  expect_count S200 H3 pos "${out}"
  # 範囲の中の env!・#[path も T:H3i（合否に入れない）
  mk i17.rs '#[cfg(test)]' 'mod tests {' '    const V: &str = env!("A");' '    #[path = "../o.rs"]' '    mod o;' '}'
  : >"${out}"
  scan_include "${out}" "${t}/i17.rs"
  expect_count S201 H3 neg "${out}"
  expect_count S201 T:H3i pos "${out}"
  # コメント行は残す（notest）: `/*` の次の行の `// */ …` は、範囲の外ではコメント行でも取り込みとして数える（H3。S204）
  mk i18.rs '/*' '// */ const P: &str = include_str!("p.html");'
  : >"${out}"
  scan_include "${out}" "${t}/i18.rs"
  expect_count S204 H3 pos "${out}"
  # html_literal の影の定義（H1）
  mk s1.rs 'macro_rules! html_literal {'
  chk S42 ident H1 pos s1.rs
  mk s2.rs 'macro_rules ! r#html_literal {'
  chk S43 ident H1 pos s2.rs
  mk s3.rs 'macro_rules!' 'html_literal {'
  chk S44 ident H1 pos s3.rs
  mk s4.rs 'use evil::mk as html_literal;'
  chk S45 ident H1 pos s4.rs
  mk s5.rs 'pub macro html_literal($m:literal) {}'
  chk S46 ident H1 pos s5.rs
  mk s6.rs 'let h = html_literal!("x"); macro_rules! other { () => {}; }'
  chk S47 ident H1 neg s6.rs
  # H3 の除外の左の文字（中1）: raw string・stringify!・非 ASCII のバイトの左は除かない。許す左の文字は除く
  mk q1.rs 'let s = r#" html_literal!("<script>x</script>")"#;'
  chk S71 h3 H3 pos q1.rs
  mk q2.rs 'let s = br#" html_literal!("<p>")"#;'
  chk S72 h3 H3 pos q2.rs
  mk q3.rs 'let s = stringify!(html_literal!("<div>"));'
  chk S73 h3 H3 pos q3.rs
  mk q4.rs 'let s = éhtml_literal!("<div>");'
  chk S74 h3 H3 pos q4.rs
  mk q5.rs 'let a = [html_literal!("<p>"), html_literal!("<b>")];' 'f(a,html_literal!("<p>"));' 'let c = |x|html_literal!("<p>");' 'let d = &html_literal!("<p>");' '{html_literal!("<p>");}'
  chk S75 h3 H3 neg q5.rs
  # 文字エスケープの桁の間の `_`（中5）
  mk q6.rs 'let s = "\u{3_c}div>";'
  chk S76 h3 H3 pos q6.rs
  mk q7.rs 'let s = "\u{0_3c}div>";'
  chk S77 h3 H3 pos q7.rs
  mk q8.rs 'let s = "\u{_3C}div>";'
  chk S78 h3 H3 pos q8.rs
  # 試験の範囲で空にした行のタグの形は T:H3t の参考で出す（中3）。範囲の開始が raw string の中でも見える
  mk q9.rs 'let s = r#"' '#[cfg(test)]' 'mod x {' '"#;' 'fn prod() -> &'"'"'static str { "<div>" }' '}'
  chk S79 h3 T:H3t pos q9.rs
  mk q10.rs '#[cfg(test)]' 'mod tests {' '    fn t() {}' '}' 'fn prod() {}'
  chk S80 h3 T:H3t neg q10.rs
  mk q11.rs '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = "<p>"; }' '}'
  chk S81 h3 T:H3t pos q11.rs
  # H1: 許した形以外の html_literal・別名・glob・macro_use（中2）
  mk r1.rs 'use dep::html_literal;'
  chk S82 ident H1 pos r1.rs
  mk r2.rs 'pub use fandhe_auth_core::html_literal;'
  chk S83 ident H1 pos r2.rs
  mk r3.rs 'let s = crate::html_literal!("<p>");'
  chk S84 ident H1 pos r3.rs
  mk r4.rs 'let s = $crate::html_literal!("<p>");'
  chk S85 ident H1 pos r4.rs
  mk r5.rs 'use some_crate::*;'
  chk S86 ident H1 pos r5.rs
  mk r6.rs '#[macro_use]'
  chk S87 ident H1 pos r6.rs
  mk r7.rs 'use dep as fandhe_auth_core;'
  chk S88 ident H1 pos r7.rs
  mk r8.rs 'extern crate dep as fandhe_auth_core;'
  chk S89 ident H1 pos r8.rs
  mk r9.rs 'macro_rules! /**/ html_literal {'
  chk S90 ident H1 pos r9.rs
  mk r10.rs 'macro_rules! éhtml_literal {'
  chk S91 ident H1 pos r10.rs
  mk r11.rs 'use fandhe_auth_core::html_literal as x;'
  chk S92 ident H1 pos r11.rs
  mk r12.rs 'let s = éhtml_literal!("<p>");'
  chk S93 ident H1 pos r12.rs
  mk r13.rs 'pub use dep::html_literal;'
  chk S94 ident H1 pos r13.rs
  mk r14.rs 'use fandhe_auth_core::html_literal;' 'use super::*;' 'let a = html_literal!("<p>"); let b = fandhe_auth_core::html_literal!("<b>");' 'let c = [html_literal!("<i>")];'
  chk S95 ident H1 neg r14.rs

  # 低6: cfg_attr の macro_use・複数行の glob
  mk r15.rs '#[cfg_attr(feature = "x", macro_use)]' 'extern crate dep;'
  chk S105 ident H1 pos r15.rs
  mk r16.rs 'use dep::{' '    a,' '    *,' '};'
  chk S106 ident H1 pos r16.rs
  mk r17.rs 'use dep::{' '    a,' '    b::*,' '};'
  chk S107 ident H1 pos r17.rs
  mk r18.rs 'use dep::{a, *' '};'
  chk S108 ident H1 pos r18.rs
  mk r19.rs 'let x = a * b;' 'let y = c' '    * 2;' '/// macro_user の説明' 'use super::*;'
  chk S109 ident H1 neg r19.rs
  # 既知の限界の固定（中1・中3）: 次の形は H3 が見落とす。字句の状態・複数行の追跡を入れたら、期待を pos に逆にする。
  mk k1.rs 'let s = r#"' 'html_literal!("<script>")' '"#;'
  chk S110 h3 H3 neg k1.rs
  mk k2.rs 'let s = stringify!(' '    html_literal!("<div>")' ');'
  chk S111 h3 H3 neg k2.rs
  mk k3.rs 'let s = cr"x"; let t = steal!(html_literal!("<p>"));'
  chk S112 h3 H3 neg k3.rs

  # H0: 期待どおり・余分・欠け（試験用の短い期待の表に差し替え、real_def に戻す）
  EXPECT_DEF=(
    'pub const fn __from_markup<M: Markup>() -> SafeHtml {'
    'pub trait Markup {'
    'impl $crate::ui_safety::Markup for M {'
    '$crate::ui_safety::SafeHtml::__from_markup::<M>()'
  )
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
  # 定義のファイルの中の新しい構築子・可視性・変更の口・trait の実装・matcher・子 module（Markup の語を含まない行も拾う）
  local base_ok n=49 extra
  base_ok=('pub const fn __from_markup<M: Markup>() -> SafeHtml {' 'pub trait Markup {' 'impl $crate::ui_safety::Markup for M {' '$crate::ui_safety::SafeHtml::__from_markup::<M>()')
  for extra in \
    'pub fn from_string(s: String) -> SafeHtml { SafeHtml { inner: Cow::Owned(s) } }' \
    "pub inner: Cow<'static, str>," \
    'pub fn push_raw(&mut self, s: &str) { self.inner.to_mut().push_str(s) }' \
    'impl From<String> for SafeHtml {' \
    '($markup:expr) => {{' \
    'mod evil;' \
    'macro_rules! html_literal2 {' \
    '#[derive(Default)]' \
    'pub fn make() -> Self {' \
    '($markup: expr) => {{'; do
    mk d_new.rs "${base_ok[@]}" "${extra}"
    : >"${out}"
    check_h0 "${out}" "${t}/d_new.rs"
    expect_count "S${n}" H0 pos "${out}"
    n=$((n + 1))
  done
  # 中3: 字句の状態を追わないため、読み取りを迷わせる形（ブロックコメント・raw string・閉じない文字列）は定義のファイルで H0 にする。
  # 追加の行は H0RE に当たらない形（上の matcher の試験と別の部品）。文字リテラルの `"`・コメント行の中は数えない。
  # matcher の `$` の後の空白・大文字の名前（中3。古い H0RE は `\$[a-z_]+:` だけで当たらなかった形）
  n=132
  for extra in \
    '($ markup:expr) => {{' \
    '($M:expr) => {{' \
    '($ M : expr) => {{'; do
    mk d_mat.rs "${base_ok[@]}" "${extra}"
    : >"${out}"
    check_h0 "${out}" "${t}/d_mat.rs"
    expect_count "S${n}" H0 pos "${out}"
    n=$((n + 1))
  done
  n=125
  for extra in \
    'let a = 1; /* hidden */' \
    'let s = r#"x"#;' \
    'let s = br"x";' \
    'let s = "abc' \
    "let s = \"a\\"; do
    mk d_lex.rs "${base_ok[@]}" "${extra}"
    : >"${out}"
    check_h0 "${out}" "${t}/d_lex.rs"
    n=$((n + 1))
    expect_count "S${n}" H0 pos "${out}"
  done
  mk d_lexok.rs "${base_ok[@]}" "// /* コメント行の中は数えない */" "// let s = r#\"x\"#; \"" "let c = '\"'; let d = '\\''; let e: &'static str = \"x\"; // \" in comment"
  : >"${out}"
  check_h0 "${out}" "${t}/d_lexok.rs"
  expect_count S131 H0 neg "${out}"
  # 中3（5 巡目）: 行を分けた matcher（`$` を含む行はすべて期待の行と照合する）と、`stringify!(` の中に期待の行を置く囮
  mk d_split.rs "${base_ok[@]}" '($markup' ':expr) => {{'
  : >"${out}"
  check_h0 "${out}" "${t}/d_split.rs"
  expect_count S183 H0 pos "${out}"
  mk d_decoy.rs 'stringify!(' "${base_ok[@]}" ')'
  : >"${out}"
  check_h0 "${out}" "${t}/d_decoy.rs"
  expect_count S184 H0 pos "${out}"
  mk d_dollar.rs "${base_ok[@]}" 'let x = 1; // $m'
  : >"${out}"
  check_h0 "${out}" "${t}/d_dollar.rs"
  expect_count S185 H0 pos "${out}"
  EXPECT_DEF=("${real_def[@]}")

  # 陰性対照
  mk n1.rs 'fn f() -> Vec<Option<B>> { Vec::new() }' 'impl<B> Foo<B> { }' 'let c = x < b;' 'let s = SecretString(<redacted>);'
  chk S20 h3 H3 neg n1.rs
  mk n2.rs 'let h = html_literal!("<p>");'
  chk S21 h3 H3 neg n2.rs
  mk n2b.rs 'let a = fandhe_auth_core::html_literal!("<p>"); let b = $crate::html_literal!("<div>"); let c = crate::html_literal!("<b>");'
  chk S48 h3 H3 neg n2b.rs
  mk n3.rs '/// <p> の例' '//! <div>' '    // "<form>"'
  chk S22 h3 H3 neg n3.rs
  mk n4.rs '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = "<p>"; }' '}'
  chk S23 h3 H3 neg n4.rs
  mk n5.rs 'struct MarkupLike;' 'fn my__from_markup_x() {}'
  : >"${out}"
  scan_ident "${out}" "${t}/n5.rs"
  ST_CASE='H1'
  expect_count S24 H1 neg "${out}"
  ST_CASE='H2'
  expect_count S24 H2 neg "${out}"
  ST_CASE=''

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

  # 主ループの通しの試験: 一時の木（本物の定義のファイルの写し + 小さなファイル）で scan_tree を流し、終了コードと件数の行を確かめる。
  # 呼び出しは `set +e` の外側 + サブシェル内の `set -e` で、本番の呼び出しと同じ `set -e` の効き方にする。
  # tt_tree: 基本の木（合格する）を作る。tt <S 名> <期待の終了コード> <stderr に出るべき固定文字列（空なら確認しない）>
  tt_tree() {
    rm -rf -- "${t}/tree"
    mkdir -p -- "${t}/tree/crates/core/src" "${t}/tree/crates/client/src" "${t}/tree/crates/hub-stub/src" || exit 2
    cp -- "${ROOT_DIR}/${DEF_FILE}" "${t}/tree/${DEF_FILE}" || exit 2
    printf '%s\n' 'fn ok() {}' >"${t}/tree/crates/client/src/lib.rs" || exit 2
  }
  tt() {
    local trc=0 grc=0
    (cd "${t}/tree" && find crates \( -type f -o -type l \) -print0 >"${t}/list") || exit 2
    : >"${t}/tout"
    set +e
    (set -e; cd "${t}/tree" && scan_tree "${t}/list" "${t}/tout") >/dev/null 2>"${t}/terr"
    trc=$?
    set -e
    [ "${trc}" -eq "$2" ] || fail_selftest "$1" "scan_tree exit ${trc}, expected $2"
    if [ -n "$3" ]; then
      grep -qF -- "$3" "${t}/terr" || grc=$?
      [ "${grc}" -eq 0 ] || fail_selftest "$1" "expected line not found: $3"
    fi
  }
  # tt_has <S 名> <stderr に行として出るべき固定文字列（行全体の完全一致）>
  tt_has() {
    grep -qxF -- "$2" "${t}/terr" || fail_selftest "$1" "expected exact line not found: $2"
  }
  # tt_cnt <S 名> <規則 ID> <件数>: `[スクリプト名] H3: 1` の行全体を照合する（`tt` の部分一致では `H3: 1` が `H3: 10` に当たるため。低4）。
  tt_cnt() {
    tt_has "$1" "${pfx} $2: $3"
  }
  tt_tree
  tt S60 0 'violations 0'
  tt_tree
  printf '%s\n' 'impl Markup for X {}' >"${t}/tree/crates/client/src/bad.rs"
  tt S61 1 'H1: 1'
  tt_cnt S61 H1 1
  tt_tree
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/core/src/bad.rs"
  tt S62 1 'H3: 1'
  tt_cnt S62 H3 1
  tt_tree
  printf '%s\n' 'let s = "<div>"; impl Markup for X {}' >"${t}/tree/crates/hub-stub/src/bad.rs"
  tt S63 0 'violations 0'
  # 参考の警告は `path:行` の完全一致で確かめる（本物の定義のファイルが T:H3t を常時出すため、件数 0 の否定では空になる）。
  tt_has S63 '  H3 crates/hub-stub/src/bad.rs:1'
  tt_has S63 '  H1 crates/hub-stub/src/bad.rs:1'
  tt_tree
  printf '%s\n' 'pub fn from_string(s: String) -> SafeHtml { SafeHtml { inner: Cow::Owned(s) } }' >>"${t}/tree/${DEF_FILE}"
  tt S64 1 'H0: '
  ! grep -qxF -- "${pfx} H0: 0" "${t}/terr" || fail_selftest S64 "tampered definition file passed H0"
  tt_tree
  rm -f -- "${t}/tree/${DEF_FILE}"
  tt S65 2 ''
  tt_tree
  ln -s -- no-such-target "${t}/tree/crates/client/src/gone.rs"
  tt S66 2 'non-regular'
  tt_tree
  printf '%s\n' 'macro_rules! html_literal { () => {}; }' >"${t}/tree/crates/client/src/shadow.rs"
  tt S67 1 'H1: '
  ! grep -qxF -- "${pfx} H1: 0" "${t}/terr" || fail_selftest S67 "shadow macro not counted"
  tt_tree
  printf '%s\n' 'const P: &str = include_str!("page.html");' >"${t}/tree/crates/client/src/inc.rs"
  tt S68 1 'H3: 1'
  tt_cnt S68 H3 1
  tt_tree
  printf '%s\n' 'x' >"${t}/tree/crates/client/page.HTML"
  tt S69 1 'H3: 1'
  tt_cnt S69 H3 1
  tt_tree
  mkdir -p -- "${t}/tree/crates/core/src/ui_safety"
  printf '%s\n' 'fn f() {}' >"${t}/tree/crates/core/src/ui_safety/child.rs"
  tt S70 1 'H0: 1'
  tt_cnt S70 H0 1
  tt_tree
  printf '%s\n' 'const V: &str = env!("A");' >"${t}/tree/crates/client/build.rs"
  tt S98 1 'H3: 1'
  tt_cnt S98 H3 1
  tt_tree
  printf '%s\n' 'const V: &str = option_env!("A");' >"${t}/tree/crates/hub-stub/src/e.rs"
  tt S99 0 'violations 0'
  tt_has S99 '  H3 crates/hub-stub/src/e.rs:1'
  tt_tree
  printf '%s\n' 'use dep::html_literal;' >"${t}/tree/crates/client/src/imp.rs"
  tt S100 1 'H1: 1'
  tt_cnt S100 H1 1
  tt_tree
  # 既知の限界の固定: 文字列の中の列 0 の `#[cfg(test)]`・`mod x {` で範囲が始まり、合否から外れる（H3 は 0 件のまま。参考の T:H3t だけ出る）。
  # 字句の状態の追跡を入れたら、この期待（violations 0）を H3: 1 に逆にする。
  printf '%s\n' 'let s = r#"' '#[cfg(test)]' 'mod x {' '"#;' 'let t = "<div>";' '}' >"${t}/tree/crates/client/src/rawcfg.rs"
  tt S101 0 'violations 0'
  tt_has S101 '  H3t crates/client/src/rawcfg.rs:5'
  # 試験の範囲の中の取り込みは合否に入れず T:H3i に出す（判断: 2026-11-29）。範囲の外は H3
  tt_tree
  printf '%s\n' '#[cfg(test)]' 'mod tests {' '    fn t() { let _ = include_str!("inctest.rs"); }' '}' >"${t}/tree/crates/client/src/inctest.rs"
  tt S202 0 'violations 0'
  tt_has S202 '  H3i crates/client/src/inctest.rs:3'
  tt_tree
  printf '%s\n' '#[cfg(test)]' 'mod tests {' '    fn t() {}' '}' 'const P: &str = include_str!("p.html");' >"${t}/tree/crates/client/src/incprod.rs"
  tt S203 1 'H3: 1'
  tt_cnt S203 H3 1
  # 中7: NUL を含む本番の `*.rs` は検査不能（2）。GNU grep は NUL 入力の一致行を出さず 0 を返し、H3 が 0 件になるため。試験専用メンバーは見ない（陰性対照）
  tt_tree
  printf 'let s = "<div>";\n\0\n' >"${t}/tree/crates/client/src/nul.rs"
  tt S205 2 'NUL byte'
  tt_tree
  printf 'fn ok() {}\n\0\n' >"${t}/tree/crates/hub-stub/src/nul.rs"
  tt S205 0 'violations 0'
  # 既知の限界の固定（限界 5）: rustfmt が整形しない `items! { … }` の本体で、列 0 の `#[cfg(test)]`・`mod x {` と字下げした `}` の後の本番の取り込みを見落とす
  # （H3 は 0 件のまま、参考の T:H3i だけ出る）。構文を読む走査に置き換えたら、この期待（violations 0）を H3: 1 に逆にする。
  tt_tree
  printf '%s\n' 'macro_rules! items { ($($t:tt)*) => { $($t)* }; }' 'items! {' '#[cfg(test)]' 'mod x {' '    }' 'pub const P: &str = include_str!("p.html");' '}' >"${t}/tree/crates/client/src/macrotest.rs"
  tt S206 0 'violations 0'
  tt_has S206 '  H3i crates/client/src/macrotest.rs:6'
  # 既知の限界の固定（限界 5 の追記）: 字下げした `}` の行・同じ行で閉じて続ける形の後の本番のタグのリテラルも見落とす（H3 は 0 件のまま、参考の T:H3t だけ出る）。
  # 構文を読む走査に置き換えたら、この期待（violations 0）を H3: 1 に逆にする。
  tt_tree
  printf '%s\n' '#[cfg(test)]' 'mod x {' '    fn t() {} } pub const P: &str = "<div>";' >"${t}/tree/crates/client/src/tagtest.rs"
  tt S206 0 'violations 0'
  tt_has S206 '  H3t crates/client/src/tagtest.rs:3'
  tt_tree
  printf '%s\n' '#[cfg(test)]' 'mod x {' '    }' 'pub const P: &str = "<div>";' >"${t}/tree/crates/client/src/tagtest2.rs"
  tt S206 0 'violations 0'
  tt_has S206 '  H3t crates/client/src/tagtest2.rs:4'
  # 中1: `/*` の次の行の `// */ <本番のコード>` はタグの走査でも残す（`//` で始まる行のうち `*/` を含む行を空にしない）。
  # rustfmt が整形しない 2 形（`#[rustfmt::skip]` の item・`items! { … }` の本体）を陽性対照にし、`*/` を含まない `//` の行は従来どおり空にする（陰性対照）。
  mk h7.rs '#[rustfmt::skip]' 'mod m {' '/*' '// */ pub const S: &str = "<div>";' '}'
  chk S207 h3 H3 pos h7.rs
  mk h8.rs 'items! {' '/*' '// */ pub const S: &str = "<div>";' '}'
  chk S207 h3 H3 pos h8.rs
  mk h9.rs 'items! {' '// pub const S: &str = "<div>";' '}'
  chk S207 h3 H3 neg h9.rs
  # 低3: wc が何も出さない・数字以外を出す・空白つきの数字を出す shim（PATH を差し替えるサブシェルの中だけ）。数字だけ（前後の空白は可）のときに限り通す
  mkdir -p -- "${t}/shim" || exit 2
  mk nulok.rs 'fn ok() {}'
  for mm in ':2' 'x:2' '1 2:2' ' 5 :0'; do
    printf '#!/bin/sh\ncat >/dev/null\nprintf "%%s" "%s"\n' "${mm%:*}" >"${t}/shim/wc" || exit 2
    chmod +x -- "${t}/shim/wc" || exit 2
    rc=0
    (PATH="${t}/shim:${PATH}"; check_no_nul "${t}/nulok.rs") 2>"${t}/shim/err" || rc=$?
    ST_CASE="wc prints '${mm%:*}'"
    [ "${rc}" -eq "${mm##*:}" ] || fail_selftest S208 "check_no_nul exit ${rc}, expected ${mm##*:}"
    # 2 の理由が wc の出力の確認であること（別の失敗の 2 を取り違えない）
    if [ "${mm##*:}" -eq 2 ]; then
      grep -qF -- 'unexpected wc output' "${t}/shim/err" || fail_selftest S208 "exit 2 for another reason"
    fi
    ST_CASE=''
  done
  rm -f -- "${t}/shim/wc"

  # H3 の対象は本番メンバーの全 `*.rs`（中4）: build.rs・src 外の深い位置・src/tests/ は数え、メンバー直下の tests/・benches/・examples/ は除く
  tt_tree
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/client/build.rs"
  tt S113 1 'H3: 1'
  tt_cnt S113 H3 1
  tt_tree
  mkdir -p -- "${t}/tree/crates/client/src/tests" "${t}/tree/crates/client/extra"
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/client/src/tests/x.rs"
  printf '%s\n' 'let s = "<p>";' >"${t}/tree/crates/client/extra/y.rs"
  tt S114 1 'H3: 2'
  tt_cnt S114 H3 2
  tt_tree
  mkdir -p -- "${t}/tree/crates/client/tests" "${t}/tree/crates/client/benches" "${t}/tree/crates/client/examples"
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/client/tests/t.rs"
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/client/benches/b.rs"
  printf '%s\n' 'let s = "<div>";' >"${t}/tree/crates/client/examples/e.rs"
  tt S115 0 'violations 0'
  tt_tree
  printf '%s\n' '#[path = "../outside.rs"]' 'mod outside;' >"${t}/tree/crates/client/src/pathmod.rs"
  tt S116 1 'H3: 1'
  tt_cnt S116 H3 1
  # 低2: 本番メンバーの下の別の Cargo.toml（tests/・benches/・examples/ の下を含む）は検査不能（2）。メンバー直下・試験専用メンバーの下は通る
  for mm in 'client/tests/sub/Cargo.toml' 'client/examples/x/Cargo.toml' 'client/src/deep/Cargo.toml' 'client/benches/cargo.toml' 'core/tests/Cargo.TOML'; do
    tt_tree
    mkdir -p -- "${t}/tree/crates/${mm%/*}"
    printf '%s\n' '[package]' >"${t}/tree/crates/${mm}"
    ST_CASE="${mm}"
    tt S135 2 'nested Cargo.toml'
    ST_CASE=''
  done
  tt_tree
  printf '%s\n' '[package]' >"${t}/tree/crates/client/Cargo.toml"
  mkdir -p -- "${t}/tree/crates/hub-stub/fuzz"
  printf '%s\n' '[package]' >"${t}/tree/crates/hub-stub/fuzz/Cargo.toml"
  tt S136 0 'violations 0'

  # メンバーの Cargo.toml の target の path（中4）: src/ の外・`..`・tests/ は検査不能（2）。src/ の下・コメント・dependencies の path は通る
  mk c_ok.toml '[package]' 'name = "x"' '[lib]' 'path = "src/lib.rs"  # comment' '[[bin]]' 'name = "b"' 'path = "src/bin/b.rs"' '[dependencies]' 'y = { path = "../y" }' '[dependencies.z]' 'path = "../z"'
  rc=0
  (check_manifest_paths "${t}/c_ok.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 0 ] || fail_selftest S117 "check_manifest_paths rejected src/ paths (got ${rc})"
  for mm in '[lib]|path = "../x/lib.rs"' '[lib]|path = "lib.rs"' '[[bin]]|path = '"'"'tests/b.rs'"'"'' '[[bin]]|path = "src/../../b.rs"' '[[test]]|path = "other/t.rs"' '[package]|lib.path = "../l.rs"'; do
    mk c_bad.toml '[package]' 'name = "x"' "${mm%%|*}" "${mm#*|}"
    rc=0
    (check_manifest_paths "${t}/c_bad.toml" 2>/dev/null) || rc=$?
    [ "${rc}" -eq 2 ] || fail_selftest S118 "check_manifest_paths did not stop with 2 for ${mm} (got ${rc})"
  done

  # ルート Cargo.toml の members（低11）: crates/ の外の値・多段・glob・分類漏れ・0 件は検査不能（2）。分類済みの 1 段だけは通る
  mk m_ok.toml '[workspace]' 'members = [' '  "crates/core",' '  "crates/hub-stub",' ']' 'exclude = ["tools/x"]'
  rc=0
  (check_members "${t}/m_ok.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 0 ] || fail_selftest S102 "check_members rejected a classified member (got ${rc})"
  for mm in '"tools/x"' '"../core"' '"crates/core/sub"' '"crates/*"' '"crates/unknown"'; do
    mk m_bad.toml '[workspace]' 'members = [' '  "crates/core",' "  ${mm}," ']'
    rc=0
    (check_members "${t}/m_bad.toml" 2>/dev/null) || rc=$?
    [ "${rc}" -eq 2 ] || fail_selftest S103 "check_members did not stop with 2 for ${mm} (got ${rc})"
  done
  # 低5: members の読み取りの前に `#` から行末を除く（コメントの中の `]`・無効にした行）
  mk m_cmt.toml '[workspace]' 'members = [ # note ]' '  "crates/core",' '  # "crates/unknown",' '  "crates/hub-stub", # x' ']'
  rc=0
  (check_members "${t}/m_cmt.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 0 ] || fail_selftest S119 "check_members read a comment (got ${rc})"
  mk m_none.toml '[workspace]' 'members = []'
  rc=0
  (check_members "${t}/m_none.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S104 "check_members accepted an empty member list (got ${rc})"
  # 低1: members の値の中の `#`・`'` の引用符・制御文字は読めない形として検査不能（2）。引用符の外の `#` は従来どおりコメント
  for mm in '"crates/hub-stub#x",' '"tools/x#",' "'crates/hub-stub'," '"crates/hub-stub",'$'\r'; do
    mk m_q.toml '[workspace]' 'members = [' '  "crates/core",' "  ${mm}" ']'
    rc=0
    (check_members "${t}/m_q.toml" 2>/dev/null) || rc=$?
    [ "${rc}" -eq 2 ] || fail_selftest S137 "check_members did not stop with 2 for ${mm} (got ${rc})"
  done

  # 中1・低3: メンバーの Cargo.toml の手読みは、読めない形を検査不能（2）にする（cargo には依存しない）。
  # mt <S 名> <期待の終了コード> <行>...: fixture を作って check_manifest_paths を流す。
  mt() {
    local sn="$1" want="$2" r=0
    shift 2
    mk c_t.toml "$@"
    (check_manifest_paths "${t}/c_t.toml" 2>/dev/null) || r=$?
    [ "${r}" -eq "${want}" ] || fail_selftest "${sn}" "check_manifest_paths exit ${r}, expected ${want}"
  }
  # (a) 引用符の中の `#`（`#` 以降を消すと `src/` だけ残る）・(b) TOML のエスケープ
  mt S138 2 '[lib]' 'path = "src/#/../../tests/lib.rs"'
  mt S139 2 '[lib]' 'path = "src/#/x.rs"'
  mt S140 2 '[lib]' 'path = "src/\u002e\u002e/tests/lib.rs"'
  mt S141 2 '[lib]' 'path = "src/../tests/lib.rs"'
  # (c) 上位の inline table・dotted key
  mt S142 2 '[package]' 'name = "x"' 'lib = { path = "tests/lib.rs" }'
  mt S143 2 '[package]' 'bin = [{ path = "../b.rs" }]'
  mt S144 2 '[package]' 'bin.path = "../b.rs"'
  mt S145 2 'lib =' '{ path = "x.rs" }'
  # (d) 引用符付きの見出し・(e) 引用符付きのキー
  mt S146 2 '["lib"]' 'path = "../x.rs"'
  mt S147 2 '[[ "bin" ]]' 'path = "../x.rs"'
  mt S148 2 '[lib]' '"path" = "../x.rs"'
  mt S149 2 '[lib]' "'path' = '../x.rs'"
  mt S150 2 '[lib.x]' 'path = "src/lib.rs"'
  # 読めない形: CR・複数行の文字列・閉じない引用符・対応しない括弧・`path` の値が 1 行の文字列でない
  mt S151 2 '[lib]'$'\r' 'path = "src/lib.rs"'
  mt S152 2 '[package]' 'description = """' 'x' '"""'
  mt S167 2 '[package]' 'description = """x"""'
  mt S168 2 '[package]' "description = '''x'''"
  mt S153 2 '[package]' 'name = "x'
  mt S154 2 '[lib]' 'x = [' '[y]' ']' ']' 'path = "src/lib.rs"'
  mt S155 2 '[lib]' 'x = ['
  mt S156 2 '[lib]' 'path = x.rs'
  mt S169 2 '[lib]' 'path = Xsrc/lib.rsX'
  mt S157 2 '[lib]' 'path = ["src/lib.rs"]'
  # 複数行の配列の中の `[x]` を見出しと読んで `[lib]` から抜けたと見做さない（抜けると後ろの path を見落とす）
  mt S158 2 '[lib]' 'foo = [' '[x]' ']' 'path = "../tests/lib.rs"'
  # 本番の target の縛りは保つ。`[[test]]`・`[[bench]]`・`[[example]]` の tests/・benches/・examples/ の下は通る（低3）
  mt S159 2 '[[bin]]' 'path = "tests/b.rs"'
  mt S160 2 '[lib]' 'path = "/abs/lib.rs"'
  mt S161 2 '[[test]]' 'path = "../t.rs"'
  mt S162 2 '[[test]]' 'path = "tests/../../t.rs"'
  mt S163 2 '[[bench]]' 'path = "other/b.rs"'
  mt S164 0 '[[test]]' 'name = "t"' 'path = "tests/t.rs"' '[[bench]]' 'path = "benches/b.rs"' '[[example]]' 'path = "examples/e.rs"' '[[bin]]' 'path = "src/main.rs"' '[lib]' 'path = "src/lib.rs"'
  mt S165 0 '[package]' 'name = "x"' 'keywords = [' '  "a",' '  "b",' ']' '[lib]' 'crate-type = ["lib"]' '[features]' 'f = { }' '[dependencies.z]' 'path = "../z"'
  mt S166 0 '[package]' 'libc = "x"' 'binary = 1' '[dependencies]' 'a = { path = "../a", features = ["x"] } # note'
  # 中1（5 巡目）: BOM・引用符の外の非 ASCII・深さ 0 の読めない行は検査不能（2）。引用符の中・コメントの非 ASCII は通す。
  mt S186 2 $'\357\273\277[lib]' 'path = "../x.rs"'
  mt S187 2 $'\357\273\277[package]' 'name = "x"'
  mt S188 2 '[package]' 'name = "x"' $'x = 1 \303\251'
  mt S189 0 '[package]' 'description = "日本語 é"' 'x = "é" # 日本語' '# é のコメント'
  mt S190 2 '[package]' 'name = "x"' 'garbage'
  mt S191 2 '[package]' 'name = "x"' '= "x"'
  mt S192 2 '[package]' 'name = "x"' '{ path = "../x" }'
  # members の読み取り: 1 行目の BOM・引用符の外の非 ASCII は 2。コメントの非 ASCII は通す
  mk m_bom.toml $'\357\273\277[workspace]' 'members = [' '  "crates/core",' ']'
  rc=0
  (check_members "${t}/m_bom.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S193 "check_members accepted a BOM on line 1 (got ${rc})"
  mk m_hi.toml '[workspace]' 'members = [' '  "crates/core", '$'\303\251' ']'
  rc=0
  (check_members "${t}/m_hi.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || fail_selftest S194 "check_members accepted a non-ASCII byte outside quotes (got ${rc})"
  mk m_hic.toml '[workspace]' 'members = [ # é' '  "crates/core", # 日本語' ']'
  rc=0
  (check_members "${t}/m_hic.toml" 2>/dev/null) || rc=$?
  [ "${rc}" -eq 0 ] || fail_selftest S195 "check_members rejected a non-ASCII comment (got ${rc})"
  # 低4: 無視された本番メンバーの `*.rs` は 2。試験専用メンバー・`.rs` 以外は通る
  for mm in 'crates/core/target/x.rs:2' 'crates/client/src/a.rs:2' 'crates/hub-stub/x.rs:0' 'crates/core/target/x.txt:0'; do
    printf '%s\0' "${mm%:*}" >"${t}/ign"
    rc=0
    (check_ignored_rs "${t}/ign" 2>/dev/null) || rc=$?
    ST_CASE="${mm}"
    [ "${rc}" -eq "${mm##*:}" ] || fail_selftest S196 "check_ignored_rs exit ${rc}, expected ${mm##*:}"
    ST_CASE=''
  done
  if [ "${ST_FAIL}" -ne 0 ]; then
    exit 1
  fi
  log "selftest ok"
}

# 定義のファイルも NUL を含めば検査不能（2）。自己試験は本物の定義のファイルの写しを使うため、その前に実物を確かめる（H0 の grep が NUL で素通りしないように）。
check_no_nul "${DEF_FILE}"
selftest


# 分類の照合: 表の重複・ルート Cargo.toml の members の分類漏れは検査不能（2）。
for p in "${PROD_DIRS[@]}"; do
  if in_list "${p}" "${TEST_ONLY_DIRS[@]}"; then
    log "error: crate classified as both production and test-only: ${p}; cannot inspect"
    exit 2
  fi
done
check_members "Cargo.toml"
for p in "${PROD_DIRS[@]}"; do
  [ -f "crates/${p}/Cargo.toml" ] && check_manifest_paths "crates/${p}/Cargo.toml"
done

LIST="${WORK}/list"
OUT="${WORK}/out"
IGN="${WORK}/ignored"
if ! { : >"${LIST}" && : >"${OUT}" && : >"${IGN}"; }; then
  log "error: cannot create temp files; cannot inspect"
  exit 2
fi
git ls-files -z --others --ignored --exclude-standard -- crates/ >"${IGN}" || {
  log "error: git ls-files (ignored) failed; cannot inspect"
  exit 2
}
check_ignored_rs "${IGN}"
git ls-files -z --cached --others --exclude-standard -- crates/ >"${LIST}" || {
  log "error: git ls-files failed; cannot inspect"
  exit 2
}

scan_tree "${LIST}" "${OUT}"
