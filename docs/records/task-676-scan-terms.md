# TASK-676 走査の対象語と環境変数の分類の記録

`TASK-676`（親 Issue #360）の 1/8（Issue #361）の記録の置き場。根拠は `DPOL-28`・`DPOL-30`・`DPOL-32`
（関連 `DPOL-31`・`CLM-25`・`OPRV-8`・`OPRV-73`・`PKEY-24`・`PKEY-40`・`OCL-53`、決定 `D-2026-12-12-14`〜`17`・`D-2026-12-13-1`）。
2/8 以降の節は各 Issue で足す。

この文書は時点の記録で、規則の正本ではない。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」「0 件を確認」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。出力中の絶対パスは書かない。
語・区分は狭めて 0 件にする向きでは整理しない（`AUDB-6` の趣旨）。

## 1. 後段との対応

| 区分 | 内容 | 使う段 |
| --- | --- | --- |
| F | feature・cfg | 2/8 |
| E | 環境変数・入力の読み取りの型 | 3/8 |
| 環境変数（Provider） | Provider の環境変数 | 4/8 |
| 対応表 | scope とクレームの対応 | 5/8 |
| V・L・S | 検証を外す語・試験用ログインの語・ログインを省く分岐の語 | 6/8 |
| M | 変異のスイッチの対照 | 7/8 |
| CI | CI への搭載 | 8/8 |

## 2. 基準

- 実行時の base: `origin/main` の `e9b55763`。
- spec の pin: `6a17f4069c6ab89936aeb2e00c7778b5df679d5e`（`docs/spec`）。この worktree には submodule の中身が無く、pin の版の本文は
  今回読めていない。`TASK-676`・`DPOL-28`・`DPOL-30`・`DPOL-32` の語は、Issue #361・#360 の本文と計画に書かれた ID の引きによる。人が確かめる点。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

## 3. 走査の範囲（未決）

- 既存の走査（`scripts/check-crypto-primitives.sh`・`crates/e2e-harness/tests/prod_build_scan.rs`・`prod_feature_scan.rs`）と同じ本番 6 crate:
  `core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`。試験専用の 8 crate は参考で、本記録の数には入れない。
- 未決（人が決める）: `DPOL-32` の前提は「workspace の全 crate」と読める一方、既存の走査は 6 crate を合否に使う。試験専用のうち
  `adapter-pg` は `fault-injection` feature を持つ。どちらを合否に入れるかは本段で決めず、2/8 の前に伺う。

## 4. 対象語の一覧

照合は大文字小文字を区別しない固定文字列の部分一致（`skip_` は接頭辞）とする案。

| 区分 | 語 | 根拠 |
| --- | --- | --- |
| V 検証を外す語 | `disable`・`skip_`・`bypass`・`no_csrf`・`insecure`・`allow_all`・`without_gate`・`no_gate`・`unchecked` | `DPOL-30`・`TASK-676` |
| L 試験用ログインを示す語 | `test-login`・`test_login`・`testlogin`・`poc6-test`・`poc6_test`（`prod_build_scan.rs` の `LOGIN_WORDS` に揃える）。feature 名は `poc6-test-login`・`test-login`・`testlogin`（`prod_feature_scan.rs` の `LOGIN_FEATURES`） | `DPOL-28` |
| S ログインを省く分岐を疑う語 | 案（Claude の案。決定ではない）: `skip_login`・`login_bypass`・`no_auth`・`noauth`・`auto_login`・`fake_login`。採否は人 | `DPOL-28` |
| F feature・cfg | 各 `Cargo.toml` の `[features]`、`cfg(feature …)`・`cfg_attr(feature …)`・`cfg!(feature …)`、`#[cfg(…)]` のうち `test`・`doctest` 以外 | `DPOL-28`・`DPOL-30` |
| M 変異のスイッチ | `POC_MUTATION` を 1 件として検出する対照（7/8） | `DPOL-30`・`DPOL-31` |
| E 入力の読み取りの型 | `std::env::var`・`var_os`・`vars`・`vars_os`・`env::args`・`args_os`・`option_env!`・`env!`、`build.rs`、`.cargo/config.toml` の `[env]` | `DPOL-30`・`DPOL-32` |

入力経路の列は、環境変数・設定ファイル・コマンドの引数・要求のヘッダの 4 つ（`DPOL-32`。3/8 で使う）。

## 5. 環境変数の分類表

判定の欄は空けてある。

| 区分 | 例 | 扱い | 根拠 | 判定 |
| --- | --- | --- | --- | --- |
| C 設定の値 | 接続先・待ち受け・ログの置き場 | 許す。一覧に載せる | `DPOL-30`・`DPOL-32` | |
| X1 検証を無効にするもの | CSRF の検査・署名の検証・PKCE・redirect URI の検査・TLS の検証を外す | 0 件 | `DPOL-32` | |
| X2 変異のスイッチ | `POC_MUTATION` 相当 | 0 件。既定で無効の feature か別 crate に閉じる | `DPOL-31` | |
| X3 試験用ログインを有効にするもの | L の語に当たる入力 | 0 件 | `DPOL-28` | |
| X4 scope→クレームの試験用の表を差し込むもの | | 0 件 | `DPOL-28`・`CLM-25` | |
| A 許可済みの例外 | (i) 開発プロファイル（`OPRV-8`・`OPRV-73`。`OCL-13`・`OCL-31`・`OCL-42`・`RVPG-26`・`RVPG-27` の開発の構成の `http` を含む）、(ii) passkey の開発の区分（`PKEY-24`・`PKEY-40`）、(iii) 自社 RP 向けの crate の開発の構成（`OCL-53`） | 名前を挙げた合計 3 件で固定。4 件目で失敗。一覧には「許可済みの例外」と書く。許可リストには実装したものだけ載せる | `D-2026-12-12-15`〜`17` | |
| B ビルド時の値 | `env!("CARGO_*")`・`build.rs` の `RUSTC` など cargo が渡すもの | 実行時の設定と分けて数える案。扱いは人（未決） | | |
| T 試験のコード | `#[cfg(test)]`・`tests/`・試験専用 crate | 参考。合否に入れない案 | | |

本体は環境変数から開発プロファイルを選ばない読みを案とする（`DPOL-32`。Claude の案で、決定ではない）。

## 6. 現況の棚卸し（事実だけ）

測り方は 8 節。範囲は本番 6 crate の `src/`（base の `HEAD`）。

- E の型の一致（`env::var|var_os|env::vars|env!(|option_env!|std::env|env::args`）: 0 行。`build.rs`: 0 件。`.cargo` ディレクトリ: 無い。
- F: `[features]` は `secret` の `serde`（`serde = ["dep:serde"]`）だけ。ほかの 5 crate は `[features]` が無い。
  `cfg`・`cfg_attr`・`cfg!` の feature 指定は 11 行、`#[cfg(`・`cfg!(` のうち `cfg(test)` を除く行は 14 行。
  内訳は `secret/src/lib.rs` の `feature = "serde"`、`all(test, target_os = "linux")`、`doctest`、`all(doctest, feature = "serde")` と
  `core/src/outbound_http.rs` の `doctest`。
- V の語ごとの行数:

| 語 | 行数 |
| --- | --- |
| `disable` | 45 |
| `skip_` | 9 |
| `bypass`・`no_csrf`・`insecure`・`allow_all`・`without_gate`・`no_gate`・`unchecked` | 各 0 |

- L の 5 語・`POC_MUTATION`・S の案の 6 語: 各 0 行。

`disable` の 45 行の所在（ファイルごとの行数）と `skip_` の 9 行の所在:

| ファイル | `disable` | 種類（目視の分け方の案。判定は人） |
| --- | --- | --- |
| `core/src/client_registry/consistency.rs` | 3 | 試験名 |
| `core/src/external_login/complete_error.rs` | 3 | 状態名 |
| `core/src/external_login/connection_race_tests.rs` | 25 | 試験 |
| `core/src/external_login/connection_status.rs` | 3 | 状態名・コメント |
| `core/src/external_login/connection_status_tests.rs` | 8 | 試験 |
| `core/src/external_login/output_secrecy_tests.rs` | 2 | 試験 |
| `core/src/external_login/pkce_request_tests.rs` | 1 | 試験 |

`skip_` の 9 行は `core/src/dpop/json_shape.rs`（`skip_ws` 4 行）・`plugin-oidc/src/jose/json.rs`（`skip_ws` 4 行）・
`core/src/external_login/pkce_request_tests.rs` の文字列 `"skip_pkce"`（1 行）。上の「種類」の欄は、一部の行の目視による案で、
行ごとの確認は 2/8 以降で行う。

誤検出の扱い（`ConnectionDisabled` 等の除外、`A` の 3 件の数に含めるか）は本段で決めない。除外の承認は人が行う。

A の実装状況（観測）: (ii) は `crates/core/src/rp_config.rs` の `RpProfile::Development`。(i)・(iii) の ID（`OPRV-8`・`OPRV-73`・`OCL-53`）を
本番 6 crate の `src/` で引く参照は無い。`OPRV-8`・`OPRV-73`・`OCL-53`・`PKEY-24`・`PKEY-40` の参照行は合計 26 行。
検出が出た場合、許可リストに載せるのは実装したものだけとする（`D-2026-12-12-16`）。

試験専用 crate の参考: `e2e-harness/tests/prod_activation_scan.rs` の fixture の `POC6_TEST_LOGIN`・`--poc6-test-login`（対照の刺激）、
`it-harness/build.rs` の `RUSTC`、`adapter-pg` の `fault-injection`。

## 7. 未決・人に伺う点

- 走査の合否の範囲（本番 6 crate か workspace 全体か。3 節）。
- S・L に足す語の採否（4 節）。
- V の語の誤検出の扱いと A の 3 件との区別（6 節）。
- B（ビルド時の値・`.cargo/config.toml` の注入）の扱い（5 節）。
- spec の pin の版の本文の読み直し（2 節）。

いずれも本段では決めず、人の決定の記録まで許可リストに足さない。

## 8. 測り方

`zsh` では配列でない変数のパス指定が分割されず偽の 0 件になるので、`bash -c` の配列で流す。

```bash
bash -c '
P=(crates/core/src crates/secret/src crates/db-tests/src crates/client/src crates/plugin-oidc/src crates/backend/src)
git grep -n -E "env::var|var_os|env::vars|env!\(|option_env!|std::env|env::args" HEAD -- "${P[@]}" | wc -l
git grep -n -E "cfg\(.*feature|cfg_attr\(.*feature|cfg!\(feature" HEAD -- "${P[@]}" | wc -l
git grep -n -E "#\[cfg\(|cfg!\(" HEAD -- "${P[@]}" | grep -v "cfg(test)" | wc -l
for w in disable skip_ bypass no_csrf insecure allow_all without_gate no_gate unchecked test-login test_login testlogin poc6-test poc6_test POC_MUTATION skip_login login_bypass no_auth noauth auto_login fake_login; do
  printf "%s\t%s\n" "$w" "$(git grep -i -n -F "$w" HEAD -- "${P[@]}" | wc -l)"; done
'
for d in core secret db-tests client plugin-oidc backend; do grep -n -A4 "^\[features\]" "crates/$d/Cargo.toml"; done
ls crates/{core,secret,db-tests,client,plugin-oidc,backend}/build.rs 2>/dev/null | wc -l
```

`git grep` は一致 0 のとき終了コード 1 を返すが、`wc -l` に通すので値は件数として読む。`src/` のほか各 `Cargo.toml` の `[features]`・`build.rs` も見た。
上の件数は 2026-12-19 に新しく流した結果で、判定は人が行う。

## 9. 2/8 の走査の道具（#362）

`scripts/check-test-paths.sh`（`make test-paths`）を足した。名前・規則 ID（F1〜F5）・語の表・既知の cfg 名の表は Claude の案で暫定。
`make check`・CI へは結線していない（8/8・#368）。許可リストは作っていない（許可は人の記録の後。`D-2026-12-12-16`）。

### 9.1 道具の読み方

- 1/8 の行の grep は、複数行の `#[cfg_attr(` を数え落とす。この道具はソースを字句解析し、述語を閉じ括弧まで読む（文字列・コメントの中は数えない）。
- 走査の範囲は workspace の全 14 メンバーの `*.rs`・`Cargo.toml` とルートの `Cargo.toml`。合否は本番 6 crate とルート。試験専用 8 crate は `T:` の参考。
  範囲は 3 節の未決のままで、表（`PROD_DIRS`・`TEST_ONLY_DIRS`）の変更 1 つで変えられる。
- 規則: F1 feature の名前（定義・値・`features = [...]`・暗黙）が語の表に当たる / F2 `cfg(feature = "x")` の x が語の表に当たる /
  F3 x がそのメンバーで未定義 / F4 既知でない cfg 名（manifest の `check-cfg`・target の cfg・`build.rs` の `rustc-cfg` を含む）/
  F5 `any(test|doctest, 他)` と `debug_assertions`。
- 語の表: 1/8 の V・L・S の語に `mutation`・`poc` を足した部分一致と、`test`・`mock`・`fake`・`stub`・`dummy`・`fault`・`inject`・`debug`・`danger`・`dev`・`http`・`localhost`・`loopback` の `-` 区切りの完全一致。
- 検査不能（終了コード 2）: 表に無い・表にあるのに無いメンバー、読めない TOML・UTF-8、`.cargo/config*`、括弧の不一致、述語の `$`、番兵（`secret` の `serde` の feature と cfg）の欠け。
- 限界: マクロが作る属性・`include!`・`#[path]`・`RUSTFLAGS` の実行時の値・解決後の feature 集合（`prod_feature_scan.rs`）・語の表に無い名前は見えない。

### 9.2 実行結果（事実だけ。判定の欄は空）

`bash scripts/check-test-paths.sh` を base（`origin/main` の `2a01e50a`）の worktree で 2026-12-19 に新しく流した。終了コード 0、`scan errors: 0`。

| 規則 | 本番 | `T:`（試験専用） |
| --- | --- | --- |
| F1 | 0 | 1（`adapter-pg` の `fault-injection`） |
| F2 | 0 | 82（`adapter-pg` の `src/` の `fault-injection`） |
| F3・F4・F5 | 各 0 | 各 0 |

一覧（合否に入れない）: I1 本番の feature の定義は `secret` の `serde` の 1 件。I2 本番の cfg の原子は `feature = "serde"` が 10、`test`・`doctest` が 281、その他が 1。
I3 `default-features = false` の依存は `core` 3・`plugin-oidc` 1・`secret` 1。

1/8 の行の grep（feature 指定 11 行・`cfg(test)` を除く 14 行）との件数の違いは、数える単位が行から述語の原子に変わったことと、`test`・`doctest` の原子を数えること、
複数行の `cfg_attr` を数えることによる。同じ母集団の比較ではない。

自己試験（走査の前に毎回）と `scripts/hooks/test-hooks-23.sh` が、規則ごとの違反・試験専用メンバーの参考・検査不能の形・引数の拒否を固定する。
本番メンバーに `#[cfg(feature = "test-login")]` を足した作業用の一時の木では終了コード 1 になった（F2 と F3 が 1 件ずつ）。

| 判定 | |
| --- | --- |
| 人の判定 | |

### 9.3 未決・人に伺う点

- 合否の範囲（本番 6 crate か workspace 全体か。`adapter-pg` の `fault-injection` が `T:` に出ている）。
- 語の表の採否（S の案・一般の語・`dev`・`http`・`localhost`）、既知の cfg 名の表、F5 の `debug_assertions` の扱い、`.cargo/config*` を検査不能にする扱い。
- 許可済みの例外 3 件（`D-2026-12-12-16`・`17`）をいつ許可リストへ載せるか。今の走査には当たらない見込みだが、実装後に確かめる。
- ターゲット名 `test-paths`・script 名・規則 ID。`make check`・CI への結線と `.claude/rules/verification.md` の行は 8/8（#368）。

## 10. 3/8 の走査（#363。環境変数・設定・引数・ヘッダの経路）

`DPOL-30`・`DPOL-32`・`HOST-22`。2/8 の `scripts/check-test-paths.sh`（`make test-paths`）を拡張した。字句解析・括弧の対応・メンバーの分類・検査不能の扱いを二重に持たないため、新しい script は作らない。
規則 ID・語の表・名前は〔提案〕で暫定（Claude の案。決めるのは人。`ACPT-7`）。この節は事実だけで、判定の欄は空にする。

### 10.1 規則

| ID | 対象（本番の領域） |
| --- | --- |
| E1 | `std::env` のパス（引数の関数を除く）、`dotenvy` 等の crate |
| E2 | `std::fs`・`File::open`・`OpenOptions`、`config`・`figment`・`toml` 等の crate |
| E3 | `std::env::args`・`args_os`、`clap` 等の crate |
| E4 | 要求のヘッダ名の文字列リテラル（表の名前と `x-` 接頭辞。応答だけのヘッダ名は除く）、`HeaderMap`・`HeaderName`・`HeaderValue` |
| E5 | `env!`・`option_env!`・`include*!`、`build.rs` の環境変数の読み取り |
| E6 | 標準入力・`std::process::Command`・socket の型・`use std::*` 等 |

- パスは `::` でつないで照合し、`use` のグループ・別名・glob は展開する。単独の識別子 `env`、`.` の後ろの欄名、`std::net` の IP アドレスの型は数えない。
- 本番の領域は構造で決める: `src/lib.rs`・`main.rs`・`bin/`・manifest の `path` から `mod x;` を追い、`#[cfg(test)]`・`all(test, …)` の項目（その先の `mod x;` のファイルを含む）は試験専用にする。
  `any(test, 他)`・`not(test)` は本番。欄・腕・文に付いた属性は範囲にしない。検査不能（終了コード 2）: 解決できない・2 つ候補がある `mod`、`src/` の `#[path]`、どこからも届かない `src/` の `.rs`。
- 許可リスト・検査を外す引数・環境変数・ファイル単位の除外は作らない。分類（検証を外すものか設定の値か）は道具が判断せず、1 件でも出れば終了コード 1 にして人に分類を求める。
- 出力は規則・相対パス:行・名前だけ。`T:` の E は件数だけ。

### 10.2 実行結果（事実だけ）

`bash scripts/check-test-paths.sh` を base（`origin/main` の `7821397f`）に本変更を載せた木で 2026-12-19 に新しく流した。終了コード 0、`scan errors: 0`。

| 規則 | 本番 | `T:`（試験の領域） |
| --- | --- | --- |
| E1 | 0 | 10 |
| E2 | 0 | 116 |
| E3 | 0 | 4 |
| E4 | 0 | 43 |
| E5 | 0 | 67 |
| E6 | 0 | 227 |

本番 6 crate に `build.rs` は無い。0 件は「この表と語に当たるものが無い」ことを表すだけで、検証が外せないことの証拠ではない。

### 10.3 一覧 I4（合否に入れない。組込み先が渡す設定の口の候補）

名前が `Config`・`Profile`・`Mode`・`Policy`・`Settings`・`Options` で終わる `pub` な型と、`pub` な `bool` の欄・引数。「人の判定」の欄は空。

| 種類 | 場所 | 名前 | 人の判定 |
| --- | --- | --- | --- |
| type | `core/src/auth_config.rs:59` | `AuthConfig` | |
| type | `core/src/rp_config.rs:66` | `RpProfile` | |
| type | `core/src/security_headers.rs:273`・`356`・`474`・`495`・`516` | `StyleSrcMode`・`ContentSecurityPolicy`・`FrameOptions`・`ContentTypeOptions`・`ReferrerPolicy` | |
| bool-arg | `core/src/db_contract/session.rs:162` | `new.is_current` | |
| type | `db-tests/src/contract/token/concurrent.rs:66` | `ConcurrentPresentConfig` | |
| bool-field | `db-tests/src/contract/revocation/principal_scope.rs:98`・`102`、`token/agent_reuse.rs:49` | `agent`・`agent_lineage`・`registration_revoked` | |

### 10.4 限界と未決・人に伺う点

- 限界: マクロが作るコード、依存の crate の内部、表に無い crate 名・ヘッダ名、定数の連結で作る名前、別名を付けた型の先は見えない。本体は HTTP を受けないので E4 は語の照合に留まる。組込み先の最終のバイナリは対象外。
  人のレビュー（`TASK-83`）の代わりにならず、`DPOL-30`・`DPOL-32` を確定にしない。
- 合否の範囲（本番 6 crate か workspace 全体か）。`DPOL-32` の前提は全 crate と読める。
- E5（ビルド時の値）を失敗にしてよいか。cargo が渡す `CARGO_*` を分けるか。
- 規則 ID・語の表・ヘッダ名の表。許可済みの例外 3 件を許可リストへ載せる時期（今の規則では `RpProfile` は I4 の一覧に出るだけで違反にならない）。I4 の各行が検証を無効にできる口に当たるか。
- 対象外: 環境変数の一覧の点検は 4/8、scope とクレームの表は 5/8、検証を外す語の走査は 6/8、`POC_MUTATION` の対照は 7/8、`make check`・CI・`verification.md` への結線は 8/8。

## 11. 4/8 の点検（#364。Provider の環境変数の読み取り）

判定の欄は空け、分類・「確定」への変更は人が行う（`ACPT-7`）。受け入れ条件（`DPOL-32`・`DPOL-30`。読み取りが設定の値に限られ、一覧が記録されている）と、題名の点検（`DPOL-28`。ログインを有効にする・省くものが無い。5 節の X3）は別に書く。0 件は「この表と語に当たるものが無い」ことを表すだけで、検証が外せないことの証拠ではない。

### 11.1 範囲

- 独立した Provider の crate は無く（名前・段階は未決。`D-2026-12-03-20` の (5)(d)）、発行側の処理は今は `crates/core` にある。`plugin-oidc` は外部ログインの共通部品で、自社 Provider とは別の役割（`PLG-28`・`LIB-19`）。
- 点検の範囲は 3/8 と同じ本番 6 crate とする（〔提案〕。どこまでを Provider と数えるかは人が決める）。Provider の crate が足されると `unclassified-member` で終了コード 2 になり、分類するまで合格しない。
- 本体は環境変数を読まず、設定は引数で受ける（`D-2026-10-30-1`・`HOST-22`）。

### 11.2 実行結果（事実だけ）

`bash scripts/check-test-paths.sh`（base は `07c9bb7f`）: 終了コード 0、`scan errors: 0`。本番の E1〜E6 は各 0。`T:` は E1=11・E3=4・E5=74。合否と規則は 3/8 から変えず、足したのは合否に入れない `list I5` だけ（件数の 2 行は 0 件でも出す）。

### 11.3 本番の一覧（`list I5 production`）

| 変数名 | 場所 | 種類 | 区分 | 人の判定 |
| --- | --- | --- | --- | --- |
| （0 行） | | | | |

`list I5 production 0`。一覧に載っても合格にはならず、本番に読み取りが入れば E1 で終了コード 1 になる。入ったときは名前・場所をこの表に写して人が分類する。

### 11.4 ログインを有効にする読み取り（X3。11.3 とは別）

- 本番の E1 は 0 件で、本番の環境変数の読み取りは 1 件も無い。
- `list I4` の設定の口（10.3）に、ログインを有効にする・省く意味の名前の欄・引数は見当たらない（名前だけの照合）。3/8 の記録の後に増えた行として `core/src/db_contract/audit.rs:370` の `new.confirmed`（bool-arg）がある。
- 人の判定: （空）

### 11.5 試験の領域の一覧（参考。`list I5 T`）

| 種類 | 変数名・関数 | 場所・用途 |
| --- | --- | --- |
| build | `RUSTC` | `it-harness/build.rs`（ビルド時に読む） |
| build | `CARGO`・`CARGO_MANIFEST_DIR`・`CARGO_PKG_VERSION`・`CARGO_TARGET_TMPDIR`・`FANDHE_IT_BUILD_RUSTC` | `env!` の cargo が渡す値（x3・x18・x5・x19・x1） |
| other | `current_exe` | `adapter-pg/tests`・`load-harness` の試験（子プロセスの起動） |
| other | `temp_dir` | `e2e-harness`・`it-harness` の試験 |
| other | `ARCH`・`OS` | `load-harness/src/condition.rs`（`consts`。環境変数ではない） |

子プロセスへ渡す `Command::env` は読み取りではないので一覧に入れない。`POC6_TEST_LOGIN` は `e2e-harness` の試験で文字列の中の固定のソースに出るだけで、走査は文字列の中を数えないため一覧に出ない。

### 11.6 spec の版

`DPOL-28`・`DPOL-30`・`DPOL-31`・`DPOL-32` の行と `TASK-676` の節は、計画の段で pin の版を読んだ。実装の段では読み直していない。1/8 の記録の 2 節・7 節は書き換えない。

### 11.7 限界と未決・人に伺う点

- 限界: 依存の crate とリンクするライブラリの内部が読む環境変数、マクロが作るコード、定数の連結で作る名前は見えない。組込み先の最終のバイナリは対象外。
- 出力に出す変数名は、全体が大文字・数字・`_` のリテラルだけで、他は `(non-literal)`。
- 人に伺う点: 合否の範囲（本番 6 crate か workspace 全体か）、B（ビルド時の値）の扱い、`list I5` の名前と形、Provider の範囲の取り方。
- 許可済みの例外（合計 3 件。`D-2026-12-12-15`〜`17`）は環境変数の読み取りとして現れないので載せない。許可リストは作らない。
- 対象外: `make check`・CI への結線は 8/8（#368）。

## 12. 5/8 の点検（#365。scope とクレームの対応表の経路）

### 12.1 対象の有無

scope からクレームへの対応表（`CLM-25`）は、本番の領域にも試験の領域にも作られていない（持ち主は `TASK-343`・#493・#496）。0 件は「対象が無い」ことを表すだけで、`DPOL-28`・`CLM-25` の充足とは書かない。

### 12.2 実行結果（事実だけ）

- 基点: `origin/main` の `4cc1df85` に 5/8 の変更を足した木。コマンドは `bash scripts/check-test-paths.sh`。
- 終了コード 0。F1〜F5・E1〜E6 は本番で各 0、`scan errors: 0`。
- `list I6 production 6`・`list I6 test-only 22`。

### 12.3 本番の一覧（`list I6 production`）

| 種類 | 名前 | 場所・用途 |
| --- | --- | --- |
| table-name | （0 行） | 識別子に当たるものは無い |
| scope-literal | `profile`（2 行） | `db-tests` の `pending_authz.rs`。認可要求の保留の契約テストが scope の値に使う文字列で、クレームとの対応づけではない |
| claim-literal | `name`（4 行） | `core` の `approval_summary.rs`・`db-tests` の `credential/` の 2 ファイル。いずれも一般の `name` で、クレームの対応づけではない（読んで確かめた範囲） |

- 人の判定: （空）

### 12.4 差し込みの経路ごとの根拠

| 経路 | 見ているもの | 見えないもの |
| --- | --- | --- |
| 本番の成果物 | F1〜F5・E5・`list I6` | 語の表に無い名前、マクロが作るコード |
| 設定ファイル | E2 | 依存の内部 |
| 環境変数 | E1・`list I5` | 依存の内部 |
| 要求 | E4（ヘッダ名・型だけ） | 本文・クエリ。本体は HTTP を受けない |
| 公開 API の引数 | `list I4` | 組込み先の最終のバイナリ（組込み先が持つ） |

### 12.5 限界と未決・人に伺う点

- 種類は〔提案〕で暫定。識別子は単語に分けて `claim` と `scope`・`map`・`table`・`mapping`・`extension` の両方を含むもの、文字列は標準の scope 名・クレーム名の語。`name` は誤検出が出るが外さない。
- `list I6` を合否に入れるかは人に伺う。入れると 12.3 の既存の 6 行で失敗し、通すには許可リストか除外が要るが、許可リストは人の記録の後でなければ作れない。
- `TASK-343` で表が入るとき、「既定が空」の試験と本走査をどう結ぶかは未決。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、`DPOL-28` を確定にしない（`CG-2`・`ACPT-7`）。
- 対象外: 検証を外す語の走査（#366）、`make check`・CI への結線（#368）。

## 13. 6/8 の走査（#366。検証を外す語）

### 13.1 規則

- `list I7`（名前は〔提案〕で暫定）。`scripts/check-test-paths.sh` に足し、合否（F1〜F5・E1〜E6）と終了コードは変えない。
- 語の表は 4 節の区分ごと。V 9 語・L（`-` を `_` にそろえて 3 語）・S 6 語（S は Claude の案）。M は 7/8 が持つ。
- 照合は識別子と文字列を、小文字にした形と CamelCase を `_` で区切った形の両方で部分一致。コメントは数えない。
- 領域は `list I6` と同じ。`#[cfg(test)]`・試験専用メンバーは test-only の件数だけ。
- 出力は `production`・`test-only` の件数、語ごとの件数（0 件でも出す）、本番の行（区分・種類・場所・語・名前）。文字列の名前は `-` で、中身は出さない。
- 合否に入れない理由: 本番に既に一致があり（13.3）、通すには許可リストか除外が要るが、人の記録の後でなければ作れない。

### 13.2 実行結果

- 基点 `3d8e0219` の木で `bash scripts/check-test-paths.sh`。終了コード 0、`scan errors: 0`、F1〜F5・E1〜E6 は本番で各 0。
- `list I7 production 12`・`list I7 test-only 148`。語別の本番は `skip_` 8・`disable` 4。ほかの語は本番 0。

### 13.3 本番の一覧

| 区分・語 | 名前 | 場所・用途 |
| --- | --- | --- |
| V `skip_` | `skip_ws`（8 行） | `core` の `dpop/json_shape.rs`・`plugin-oidc` の `jose/json.rs`。JSON の空白を読み飛ばす関数 |
| V `disable` | `ConnectionDisabled`・`Disabled`（4 行） | `core` の `external_login/`。接続の状態の列挙子 |

- いずれも検証を外す経路ではなく名前の一致（読んで確かめた範囲）。人の判定: （空）

### 13.4 1/8 の 6 節の数との違い

- 6 節は試験・コメントを含む行単位の grep、13.2 はコメントを除くトークン単位で、母集団が違う。同じ尺度の比較ではない。

### 13.5 限界と未決・人に伺う点

- `list I7` を合否に入れるか。`skip_ws`・`Disabled` の誤検出の扱い。S・L の語の採否。正規化の形。許可リストは人の記録の後でなければ作れない。
- 語の照合は名前だけで、意味は判定しない。許可済みの例外（`RpProfile::Development` 等）は語に当たらない。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、`DPOL-30`・`DPOL-32` を確定にしない（`CG-2`・`ACPT-7`）。
- 対象外: `POC_MUTATION` の対照（#367）、`make check`・CI への結線（#368）。

## 14. 7/8 の対照（#367。`POC_MUTATION`）

### 14.1 対照の形

- PoC-1 の変異のスイッチの読み取りの形（`std::env::var` に `"POC_MUTATION"` を渡す完全修飾の 1 箇所）を、自己試験の文字列と使い捨ての木にだけ置く。`crates/` の本番のソースには置かない。
- 規則・語の表・合否・終了コードは変えない。既存の E1 と `list I5` が 1 件として出すことを固定する。

### 14.2 「1 件」の数え方（〔提案〕。名前は暫定）

- 本番メンバーに読み取りの箇所を 1 つ置いたとき、次がすべて成り立つこと。終了コード 1、`E1: 1` でほかの規則は各 0、`scan errors: 0`、`list I5 production 1`、`list I5 P read <相対パス>:<行> POC_MUTATION` の 1 行。
- 数える単位は読み取りの箇所で、名前の数ではない（同じ名前を 2 箇所なら E1 は 2）。

### 14.3 置き場

- `scripts/check-test-paths.sh` の自己試験: `M control POC_MUTATION E1`・`M control POC_MUTATION I5`。毎回の `make test-paths` で流れる。
- `scripts/hooks/test-hooks-23.sh`: M1（1 件）・M2（`cfg(test)` の中は本番に数えない）・M3（2 箇所は E1 が 2）。M1 は出力にソースの行の中身と絶対パスが無いことも確かめる。
- 自己試験の期待を一時の木で壊すと `selftest failed: M control POC_MUTATION E1` と出て失敗することを 1 度確かめた。

### 14.4 M の扱い

- 区分 M は E1・I5 の対照で持ち、`list I7` に M の語は足さない。`poc` は部分一致で本番の別の語（`epoch` 等）に当たるおそれがあり、I7 は語ごとに数えるため 1 件の数と食い違う。

### 14.5 限界と未決・人に伺う点

- 数える単位（箇所か名前か）、`list I7` に `poc_mutation` を足すか。人の判定: （空）
- `use std::env;` の後に `env::var(...)` と呼ぶ形は `list I5` に `import` の行が増える。固定した対照は完全修飾の形に限る。
- 実リポジトリの木に重ねて走査が失敗することを流し続ける継続の対照と、変異のスイッチを既定で無効の feature に閉じること（`DPOL-31`）は、`TASK-100`・`TASK-678` の範囲。
- 発見的な走査で、人のレビュー（`TASK-83`）の代わりにならず、`DPOL-30`・`DPOL-32` を確定にしない（`CG-2`・`ACPT-7`）。
- 対象外: `make check`・CI への結線（#368）。
