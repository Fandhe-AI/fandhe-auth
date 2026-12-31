# TASK-718 10/10 全部の契約テストの実行の記録（#5240）

AI が流した事実の記録で、判定ではない。結果は〔モック〕〔仮想〕で、`LIB-11`〜`LIB-13` を満たした根拠にも確定にもしない（`ACPT-7`・`CG-2`）。

- 流した commit: `89f3cf303`（`main`。流した時点で作業ツリーに変更は無い）
- 日付: 2026-12-31。rustc 1.100.0
- `main` はその後に #8319・#8320 まで進んだ。下の件数はそれより前のコードで流した結果で、流し直していない。
- 出力は件数と終了コードだけを残す。ログは貼らない。

## 1. 模擬を相手にする試験

| コマンド | 終了コード | 結果（合格 / 不合格 / ignore） |
|---|---|---|
| `cargo test --locked -p fandhe-auth-db-tests` | 0 | 1295 / 0 / 0（試験の実行ファイル 78） |
| `cargo test --locked -p fandhe-auth-db-tests --test mutation -- --nocapture` | 0 | 235 / 0 / 0。`mutant=` 324 行: `Detected` 323、`NoCases` 1（`M2-1`。`frame_tests.rs` の合成の行） |
| `cargo test --locked -p fandhe-auth-db-tests --test plugin_contract -- --nocapture` | 0 | 53 / 0 / 0。2571 行: `Detected` 2570、`Survived` 1（`A1`。SAML の版） |
| `cargo test --locked -p fandhe-auth-db-tests --test port_contract -- --nocapture` | 0 | 16 / 0 / 0。176 行: `Detected` 175、`Survived` 1（`A2`。時計の巻き戻り） |
| `cargo test --locked -p fandhe-auth-third-party-host` | 0 | 104 / 0 / 1（別プロセスの補助の入口） |
| `cargo test --locked -p fandhe-auth-minimal-host`（1 回目） | 101 | 314 / 2 / 3。下の 3 章 |
| `cargo test --locked -p fandhe-auth-minimal-host --no-fail-fast`（流し直し） | 0 | 395 / 0 / 5 |
| `cargo test --locked -p fandhe-auth-core --lib` | 0 | 3224 / 0 / 1 |
| `cargo test --locked -p fandhe-auth-core --tests --no-fail-fast` | 0 | 4089 / 0 / 1（上の `--lib` を含む） |
| `cargo test --locked -p fandhe-auth-core --doc` | 0 | 429 / 0 / 0 |

## 2. PostgreSQL の参照実装（CI では流れない。Docker が要る）

`grep -lE 'suite::|run_cases\(' crates/adapter-pg/tests/*.rs` で選んだ 31 ファイルを、
`cargo test --locked -p fandhe-auth-adapter-pg --no-fail-fast --test <名前>… -- --include-ignored` に分けて流した。

| ファイル（`_pg`） | 合格 |
|---|---|
| `audit_contract`・`audit_failure_contract`・`auth_code_contract`・`credential_additional`・`credential_contract`・`credential_lifecycle`・`device_request_contract`・`enrollment_contract`・`invitation_contract`・`issuance_contract` | 38 |
| `issuance_stop_race`・`ledger_backed_ops`・`ledger_contract`・`outbox_lease_contract`・`pairwise_id_contract`・`pairwise_id_mutation`・`pending_authz_contract`・`principal_contract`・`principal_scope`・`recovery_code_contract`・`recovery_flow_contract` | 46 |
| `revocation_notice_contract`・`serializable_consume_once` | 10 |
| `serializable_tables`・`session_contract`・`session_insert`・`session_renewal_tokens` | 30 |
| `signing_key_contract`・`token_contract`・`type_roundtrip`・`webauthn_state_contract` | 9 |

- 合計 133 件合格・不合格 0・ignore 0。
- 3 回目のまとまり（残りの 10 ファイル）は 590 秒の打ち切りに達した（終了コード 124。打ち切りは合格に数えない）。終わっていた 2 ファイル（`revocation_notice_contract`・`serializable_consume_once`）の結果は数え、残り 8 ファイルは分けて流し直した（終了コード 0）。打ち切りで残ったこの作業のコンテナ 1 つは消した。ほかのまとまりは終了コード 0。
- 参照実装の結果で、組込み先の保存先の合格ではない。

## 3. 落ちた試験（1 回目の `minimal-host`）

`crates/minimal-host/tests/outbound_contract.rs` の `cutting_at_the_initial_value_despite_a_longer_setting_is_detected` と `ignoring_the_time_limit_is_detected` の 2 件が落ちた。
どちらも打ち切り時間に頼る変異の試験で、期待は変えていない。同じ commit で流し直すと合格した。
計算機の負荷（1 分の平均）は、落ちた回の直後が約 17、合格した流し直しの直後が約 21 だった。原因は調べていない。追跡先は #8331。

## 4. 手順のコマンドの確かめ

[t718-usage.md](./t718-usage.md) の 4 章と 5 章の手順を、文書から取り出して流した。2026-12-31、`c6b5f5980` の作業ツリーにこの変更（文書だけ）を当てた形で、5 章の比較は `comm -3`（どちらか片方にだけある行で 1）に直した後のもの。`fandhe-auth-third-party-host` を本番に見立てた（`cargo tree` は `--locked`）。

| 確かめ（本物の `cargo tree`） | 結果 |
|---|---|
| 4 章の混入の確かめ | 終了コード 0、出力 `0` |
| 同、存在しない crate 名 | 終了コード 2（調べられない） |
| 同、`PROD_FEATURES` か `PROD_CRATE` が未指定 | 終了コード 2 |
| 5 章の版・feature の比較（対象は `core`・`secret`。`PROD_DEFAULT_FEATURES` は `on` と `off`） | どちらも終了コード 0、`match: 2` |
| 同、試験側の一覧の 1 行を書き換える（取り出したスクリプトの写しに 1 行足して起こした） | 終了コード 1 |
| 同、対象の指定が空・未設定、存在しない crate 名 | 終了コード 2 |
| 5 章、`PROD_CRATE` が `fandhe-auth-core`・`fandhe-auth-client`（直接の dev 依存に契約テストが無い） | 終了コード 2 |
| 5 章、`PROD_DEFAULT_FEATURES` が未指定 | 終了コード 2 |
| 5 章、path の crate だけの一時 workspace（本番の既定の feature が依存の feature を有効にし、dev 依存の `fandhe-auth-db-tests` という名の代役も同じ feature を有効にする）で `off` / `on` / `on`・`off` 以外 | 終了コード 1（`mismatch`）/ 0 / 2 |

次は、固定の出力を返す偽の `cargo` で確かめた（本物の依存の解決ではない）。

| 場面（5 章） | 結果 |
|---|---|
| 両側が同じ | 終了コード 0、`match: 2` |
| 試験側だけ feature が多い | 終了コード 1 |
| 試験側にだけ Plugin の別の版がある | 終了コード 1 |
| 試験側にだけ core の別の版がある | 終了コード 1 |

直す前の比較（`comm -23`）は、試験側にだけ別の版がある 2 つの場面で `match` を出した（監査の指摘。偽の `cargo`）。2 章の `cargo test` の指定の形は流していない（未検証）。

- 未検証: checksum による識別（path の依存では 0 行になる。公開の後に確かめる）。Plugin と `client` の行の比較（第三者役では試験だけの依存で、本番側に行が無く「調べられない」になる）。
- 混入の陰性の対照は今回は流していない（前の実測は [t325-store-usage.md](./t325-store-usage.md) の 7 章）。

## 5. 流していないもの・見ないもの

- 入口 `suite::audit` を通した実装は無い（試験は、全部が不合格になる対照だけ。PostgreSQL の参照実装は表ごとに流す）。
- `suite::EMPTY_TABLES` の表と、`rate_limit` の加算の分割は、ケースが 0 件。
- `crates/adapter-pg/tests/` の、`suite::`・`run_cases(` を呼ばないファイルは流していない。
- 実際の名前解決、TLS と CA、実際の提供元の Plugin は対象外。
- `make test` と `make lib-api` は流していない。

残りは `t718-undetected.md` と #8318 ほか（[t718-usage-limits.md](./t718-usage-limits.md)）。

## 6. 判定

判定の欄は人が記入し、AI は埋めない（`ACPT-7`）。

| 項目 | 判定 | 理由・根拠 | 日付 |
|---|---|---|---|
| 全部の契約テストの実行の結果 | | | |
