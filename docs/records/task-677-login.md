# TASK-677 feature なしの release ビルドの検査手順（試験用ログインを feature で足す案）

## 1. 位置づけと状態

- 対象: `TASK-677` の 1/4（#1034。親は #1033）。行は `DPOL-29`（Could・検討中）。
- 状態: `DPOL-29` の検査としては **未実施**。手順を残しただけで、実行していない。
- 試験用のログイン手段を cargo の feature で足す案は次点で、今は採っていない（`.claude/rules/dependency-policy.md` の feature の節）。
  ブラウザの自動操作（`DPOL-27`・`TASK-675`）で足りる間は実施しない。
- 事実の記録で、採否・判定・「確定」への変更は人が行う（`ACPT-7`）。ファイル名・節の名前は仮称。
- 段の分担:

| 段 | issue | 内容 |
|---|---|---|
| 1/4 | #1034 | 本書。release の成果物に試験用の経路の印が無いことを調べる手順 |
| 2/4 | #1035 | `cargo tree -e features`・`cargo metadata` の既定の集合の検査の雛形 |
| 3/4 | #1036 | 環境変数・設定ファイル・引数・ヘッダで有効にならないことの試験の雛形 |
| 4/4 | #1037 | 採らない間の扱いの記録 |

2/4〜4/4 は本書へ追記する。1/4 ではこれらを作らない。

## 2. 使う条件（採る前に人が決めること）

- feature を足すことは、今の規約と `DPOL-28`（feature 定義・`cfg(feature …)`・試験用ログインの語が 0 件）とぶつかる。
  利用者の決定が記録されるまで足さない。手順があることを採用の許可と読まない。
- `CSRF-7` の範囲の crate には、検査を外す feature・`cfg(feature)` を置かない（`.claude/rules/library-boundary.md` の規則 3）。
  本書の合格を、その例外の根拠にしない。
- feature 名と置く crate は未定。spec の候補名 `poc6-test-login` は例で、採用時に人が決める。

## 3. 検査の対象

- 本番 6 crate（`crates/e2e-harness/tests/prod_build_scan.rs` の `PROD` と同じ表。正はそちら）の release の `.rlib`・`.rmeta`。推移の依存を含む。
- 組込み先の最終の成果物への同じ走査は組込み先が持つ。
- `--workspace`・`--all-features` は使わない（feature の合流を避ける。`DPOL-31`）。試験専用 crate を同時に選ばない。

## 4. 印（探す文字列・記号）の決め方

- feature 名、経路のパス・応答の文字列、関数・型・モジュールの名前（記号に残る）を、feature を足す差分から全て挙げる。
- `-` と `_` の両方の形を入れる。空の印を作らない。一般的すぎる語は誤検出の元なので固有の名前にする。
- 印は公開してよい名前だけにし、秘密値を印にしない。

## 5. 手順

### 手順 A: 既存の走査

1. 採用時に、経路の印を `prod_build_scan.rs` の `LOGIN_WORDS` に足す。
2. `cargo test --locked -p fandhe-auth-e2e-harness --test prod_build_scan` を流す。
3. 項目単位の `#[cfg(feature = …)]` で候補名を使うと、今の表のままでもこの走査は失敗しうる（feature 名が `.rmeta` に残るため）。
  これは意図した fail-closed の側で、走査を緩めて通さない。

### 手順 B: feature あり・なしの対照

既存の走査に無い部分。リポジトリのルートで `bash` で流す。成果物は一時ディレクトリに置き、終了時に消す。

```bash
set -euo pipefail
export LC_ALL=C
PROD=(fandhe-auth-core fandhe-auth-secret fandhe-auth-db-tests
  fandhe-auth-client fandhe-auth-plugin-oidc fandhe-auth-backend)
FEATURE_CRATE="fandhe-auth-core"                  # 例。採用時に人が決める
FEATURE_NAME="poc6-test-login"                    # 例。採用時に人が決める
MARKS=("poc6_test_login" "/poc6-test-login")      # 例。差分から全て挙げる
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
pkgs=()
for p in "${PROD[@]}"; do pkgs+=(-p "${p}"); done
hits() { # hits <target-dir> <印>: 印を含む成果物の数。成果物なし・読み取り失敗は 2
  local f rc n=0
  local -a files=()
  mapfile -d '' files < <(find "$1/release" -type f \( -name '*.rlib' -o -name '*.rmeta' \) -print0)
  [ "${#files[@]}" -gt 0 ] || return 2
  for f in "${files[@]}"; do
    rc=0
    grep -aqiF -e "$2" -- "${f}" || rc=$?
    case "${rc}" in 0) n=$((n + 1)) ;; 1) ;; *) return 2 ;; esac
  done
  printf '%s\n' "${n}"
}
bad=0
cargo build --release --locked --target-dir "${work}/off" "${pkgs[@]}" || exit 2
for m in "${FEATURE_NAME}" "${MARKS[@]}"; do
  n="$(hits "${work}/off" "${m}")" || { echo "error: scan failed" >&2; exit 2; }
  echo "off: ${m}: ${n} file(s)"
  [ "${n}" -eq 0 ] || bad=1
done
cargo build --release --locked --target-dir "${work}/on" "${pkgs[@]}" \
  --features "${FEATURE_CRATE}/${FEATURE_NAME}" || exit 2
for m in "${MARKS[@]}"; do
  n="$(hits "${work}/on" "${m}")" || { echo "error: scan failed" >&2; exit 2; }
  echo "on: ${m}: ${n} file(s)"
  [ "${n}" -gt 0 ] || { echo "error: control not detected: ${m}" >&2; exit 2; }
done
exit "${bad}"
```

注意:

- feature 名だけの印は、feature ありの側で必ず残るとは限らないので対照（`on`）に入れない。
- feature が無い今は、feature ありのビルドが解決に失敗して 2 で終わる。これが「未実施」の状態である。
- 出力は印と件数だけにする。絶対パスを記録に貼らない。

## 6. 結果の読み方

- 合格の条件: feature なしで全印 0 件、かつ feature ありで経路の印が全て検出される。
- 終了コード: 0 = 条件どおり、1 = feature なしで検出、2 = 検査不能（ビルドの失敗・成果物なし・対照の不検出）。1 と 2 は合格に数えない。
- `.rmeta` に feature 名・項目名だけが残る場合も「0 件でない」と数える。`.rmeta` を対象から外す・印を減らす・既存の走査を緩める形で通さない。
  形を直すか、止めて利用者に伺う。

## 7. 測定の記録（手順の形を決めるための一時の toy crate）

`DPOL-29` の実施ではない。基準 `origin/main` の `da7bc49`、cargo 1.100.0。

| toy の形 | feature なしの rlib・rmeta | feature ありの rlib・rmeta |
|---|---|---|
| 項目単位の `#[cfg(feature = …)]`（関数・mod） | feature 名と項目名が残る（中の文字列は 0 件） | 検出する |
| 関数の中のブロック単位の `#[cfg(feature = …)]` | 0 件 | 検出する |
| `cfg!(feature = …)` の分岐の中の文字列 | 残る | 残る |

- 残るのは `.rmeta` の側で、オブジェクトの側は feature ありでも 0 件だった。オブジェクトや `nm` だけを見ると見落とす。
- feature ありでリンクした toy の実行ファイルも、どの印も 0 件だった。最適化後の実行ファイルの 0 件は、単独では証拠にならない。
- 手順 B の終了コード: ブロック単位の形 0、項目単位の形 1、対照を検出できない形 2。実際の 6 crate は feature が未定義のため、
  feature ありの側が解決に失敗して 2。
- 経路を足す形について、ブロック単位の形なら feature なしで 0 件になった、という事実だけを記す。推奨や決定ではない。

## 8. 限界

- 発見的な文字列照合で、印に挙げていない経路は見つけられない。難読化・分割した文字列は拾えない。
- 有効化の経路が無いことは示さない（3/4 の範囲）。
- 人のレビュー（`TASK-83`）の代わりにならない。
- `DPOL-28`・`DPOL-29` を満たしたと書かない。

## 9. 実施の記録（様式。未実施）

| 項目 | 値 |
|---|---|
| 日付 | 未実施 |
| commit | |
| cargo・rustc の版 | |
| feature 名・置いた crate | |
| 印 | |
| 件数（off・on） | |
| 終了コード | |
| 判定（人が記入） | |

## 10. 2/4 の雛形（TASK-677 2/4。#1035）

追記。上の文は記録した時点のもので、書き換えない。`DPOL-29` の検査としては未実施のまま。

- 置いたもの: `crates/e2e-harness/tests/prod_feature_scan.rs`。本番 6 crate を起点に、既定の feature 集合を 2 通りで調べる。
  検査 A は `cargo tree -e features`、検査 B は `cargo metadata --no-deps` の宣言から `default` の閉包を求める。
- 流し方: `make test`（CI の build-test に入る）。単独は `cargo test --locked -p fandhe-auth-e2e-harness --test prod_feature_scan`。外す引数・環境変数は無い。
- 対照: 使い捨ての fixture の workspace 8 形（定義だけ・`default` 直接・`default` 経由・依存の要求・rename した依存・dev 依存・optional 依存・起点でない crate）で、A・B が同じ判定になることを確かめる。
- 採る場合の手順: 実名を試験の `LOGIN_FEATURES` の表に足す → 本検査を流す → 5 節の手順 A・B を流す。2 節の前提は変わらない。
- 測定の事実: 素の `cargo tree -e features` は起点の crate 自身の有効な feature を出さないので、`-f '{p}|{f}'` で package 行の feature を読む。
  `cargo metadata` の `resolve` は workspace 全体で合流し、試験専用 crate の要求が本番に立つので合否に使わない。
- 結果の読み方: 実 workspace には feature が未定義で、合格は「無い」ことの反映にすぎない。`DPOL-28`・`DPOL-29` を満たしたと書かない。判定は人が行う（`ACPT-7`）。
- 限界: 名前の照合で表に無い名前は見つけない。既定の集合だけを見る（`--features` の明示は対象外）。有効化の経路は 3/4、組込み先の最終の成果物は対象外。`TASK-83` の代わりにならない。

## 11. 3/4 の雛形（TASK-677 3/4。#1036）

追記。上の文は記録した時点のもので、書き換えない。`DPOL-29` の検査としては未実施のまま。

- 置いたもの: `crates/e2e-harness/tests/prod_activation_scan.rs`。使い捨ての fixture の実行ファイル 5 種で、環境変数・設定ファイル・コマンドの引数・要求のヘッダの 4 経路を照合する。
  あわせて `prod_feature_scan.rs` に、本番 6 crate が試験用ログインの feature を宣言していない前提の検査を足した。
- 流し方: `make test`。単独は `cargo test --locked -p fandhe-auth-e2e-harness --test prod_activation_scan`。外す引数・環境変数は無い。
- 対照: feature なしの `clean` は中立と全刺激で off。`leaky_env`・`leaky_file`・`leaky_arg`・`leaky_header` は自分の経路の代表の刺激でだけ on。feature ありの `clean` は中立で on（観測が有効化を見分けられる対照）。
- 採る場合の手順: 人の決定の記録（2 節の条件）→ 実名を表と刺激に足す → 照合の対象（`observe` の実行ファイル）を実物に差し替える → 前提の検査（`prod_crates_declare_no_login_feature`）を決定に合わせて直す → 10 節・5 節の検査を流す。
  実物の対象（どの実行ファイルで確かめるか）は未定で、採用時に人が決める。前提の検査は、feature を足すと失敗する作りである。
- 測定の事実（cargo 1.100.0）: fixture で `RUSTFLAGS` に `--cfg feature="…"` を渡すと、feature を指定しないビルドでも有効になり、`cargo tree` の feature 表示には現れなかった。
- 人に伺う点: ビルド時の環境変数・`.cargo/config.toml` からの注入が `DPOL-29` の「環境変数・設定ファイル」に入るかは未決。照合の合格に含めない。
- 分担: 本番のソースで環境変数・設定・引数・ヘッダの読み取りを走査するのは `TASK-676`。ここでは作らない。
- 限界: 刺激は名前の表で、表に無い名前は見つけない。ヘッダは標準入力での代用で HTTP ではない。`leaky_*` は照合の仕組みの対照で、実物の証拠ではない。組込み先の最終の成果物は対象外。`TASK-83` の代わりにならない。
- 状態: `DPOL-28`・`DPOL-29` を満たしたと書かない。判定は人が行う（`ACPT-7`）。

## 12. 採らない間の扱い（TASK-677 4/4。#1037）

追記。上の文は記録した時点のもので、書き換えない。`DPOL-29` の検査としては未実施のまま。

- 状態: `DPOL-29` は Could の手順として未実施で残す。9 節の実施の記録の様式は空欄のままで、記入しない。採るかどうか・判定・「確定」への変更は人が行う（`ACPT-7`）。
- 有効にしない条件: 試験用ログインの feature を採るのは、ブラウザの自動操作（`DPOL-27`・`TASK-675`）で足りないと人が判断した場合に限る。その場合も、2 節の条件（利用者の決定の記録）がそろうまでは feature を足さず、有効にもしない。
  「足りる」と判定したとは書かない。根拠にする事実は 2 つだけ: PoC-6 が `DPOL-27` の形で成立したこと（`DPOL-29` の根拠の欄。ID で引く）、今の本番 6 crate に feature の宣言が無いこと（`prod_feature_scan` を新しく流して 8 件合格・失敗 0・終了コード 0）。
  `TASK-675` の issue は閉じているが、受け入れ条件 (1)(2) は字句どおりには未達で残っている（`docs/harness/conformance-login.md` の 12 節）。これを「`TASK-675` で足りた」ことの根拠に数えない。
- 守っている仕組み（今あるもの。足していない）:
  - `.claude/rules/dependency-policy.md` の feature の節（試験用の経路の feature を作らない。`DPOL-28`。`DPOL-29` は採っていない）
  - `prod_feature_scan.rs` の `prod_crates_declare_no_login_feature`・`login_feature_is_absent_from_default_tree`・`login_feature_is_absent_from_default_metadata`
  - `prod_build_scan.rs` の `LOGIN_WORDS` の走査
  - どれも `make test` で流れる回帰の検査で、`DPOL-29` の実施には数えない。外す・`#[ignore]` にする・表を減らす・期待を緩めるなどの形で feature を通さない（`AUDB-6`）。
- 採るときの入口: 2 節の条件 → 11 節の「採る場合の手順」 → 10 節 → 5 節の手順 A・B → 9 節の様式に記入。手順はここに写さない。
- 持ち越す未決（決める人は利用者。決まったものとして扱わない）:
  - feature 名と置く crate（spec の候補名は例にすぎない）
  - 照合の対象にする実物の実行ファイル（11 節）
  - ビルド時の注入（`RUSTFLAGS` の `--cfg`・`.cargo/config.toml`）が `DPOL-29` の「環境変数・設定ファイル」に入るか（11 節）
  - 組込み先の最終の成果物への同じ走査は組込み先が持つ（`DPOL-29` の 2026-12-03 の追記。置き場の予定で、受け先が記録するまでは今の行が有効）
  - `DPOL-28` とこの案がぶつかる点の扱い（2 節）
- 保守の合図: 本番の crate の表（`PROD`）・workspace のメンバー・cargo の版が変わったら、7・10・11 節の測定の事実を確かめ直す。雛形が失敗したら、緩めずに原因を直すか、利用者に伺う。
- 限界: 宣言の検査は名前の表（`LOGIN_FEATURES`）で照合するので、表に無い名前の feature は見つけない。発見的な検査で、`TASK-83` の代わりにならない。`DPOL-28`・`DPOL-29` を満たしたと書かない。
- 成果物のまとめ: 手順は 5 節、雛形は `prod_feature_scan.rs`・`prod_activation_scan.rs`（と既存の `prod_build_scan.rs`）。spec の記載とそろっているかの判定は人が行う。親 #1033 の判定・クローズはここでしない。
