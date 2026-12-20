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

9〜14 節（2/8〜7/8 の段ごとの記録）は `docs/records/task-676-scan-stages.md` へ原文のまま移した。

## 15. 8/8 の結線（#368）

事実だけを書く。判定の欄は空。

- 15.1 結線: `scripts/check.sh` の末尾から `scripts/check-test-paths.sh` を呼ぶ。`make check` と CI の `check` ジョブ（`ci.yml` は変えていない）の両方で流れる。外す引数・環境変数・個別ファイルの除外は作らない。合否の範囲・規則・語の表・終了コードは 7/8 までのまま。許可リストは作らない（今の木では検出が無い。`D-2026-12-12-15`〜`17`）。結線の試験は part 22 のスタブの並びと part 23 の先頭。
- 15.2 環境変数の一覧: `list I5`（件数の 2 行と各行）は、成否によらず `check` ジョブのログに毎回出る。実装時点のローカルの結果は、終了コード 0、`list I5 production 0`・`list I5 test-only 66`、F1〜F5・E1〜E6 は全て 0、`scan errors: 0`。陰性の確かめ（一時の変更。コミットしない）: 本番の crate に環境変数の読み取りを 1 行足すと `make check` が非 0 になった。
- 15.3 CI の結果: 未検証（push の前。PR の `check` ジョブのログを読んだ後に追記する）。
- 15.4 限界と未決（人に伺う点）: 合否の範囲（本番 6 crate か workspace 全体か）。`list I4`〜`I7` を合否に入れるか。許可済みの例外 3 件を許可リストに載せる時期。ターゲット名・規則 ID。`make check` が python3 3.11 以上を要するようになった点（無ければ検査不能で失敗する）。発見的な走査で、`TASK-83` の代わりにならず、`DPOL-28`・`DPOL-30`・`DPOL-32` を確定にしない。継続の対照は `TASK-100`・`TASK-678` の範囲。人の判定: （空）
