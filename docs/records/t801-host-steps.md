# TASK-801 (3/4) 組込み先のストレージ実装が契約テストを通すための手順（#5383）

## 1. 位置づけ

- `TASK-801` の成果物のうち、組込み先が通すための手順である。下限の一覧は [t801-floor-items.md](./t801-floor-items.md)、契約テストとの対応と足りない点は [t801-contract-coverage.md](./t801-contract-coverage.md)・[t801-contract-gaps.md](./t801-contract-gaps.md)。下限の範囲の確認と記録は #5384 で扱う。
- base は `83f05e50f`、spec の pin は `6c34124a337f6855d8890c90961631347bd0de35`（2027-01-02）。対象の行は `AUDP-33`（検討中）。
- 手順の書き方は AI の案で、判定でも決定でもない。契約テストの合格は、行の「確定」にも充足の根拠にもしない（`ACPT-7`・`CG-2`）。
- **この合格だけで本番に使わない。** 型・関数・crate の名前は仮称。組込み先の実装は組込み先の側で追う。
- 取得・固定・流し方・混入と版の確かめは [t718-usage.md](./t718-usage.md) が持ち、ここでは引くだけにする。

## 2. 使える時期

**最初の公開までは、組込み先は取得の段（手順 1）を実行できない**（`D-2026-12-25-1` の (3)(a)。[t718-usage.md](./t718-usage.md) の 1 章）。
この repo の中で、path の依存のメモリ実装を流した結果は 7 章にある。

## 3. 手順

| 手順 | すること | 終わりの条件 |
|---|---|---|
| 1 | 本体の版を決め、契約テストの crate と同じ版に固定して記録する（[t718-usage.md](./t718-usage.md) の 1 章） | 版の番号と `Cargo.lock` の checksum を、使う `fandhe-auth-*` の crate の数だけ記録した |
| 2 | 実装する契約を選び、流す入口を決める。実装した契約の入口を全部流す（[t718-usage.md](./t718-usage.md) の 3.1 章）。下限の項目と入口の対応は 4 章の表 | 流す入口の名前と、流さない入口の名前・理由を記録した |
| 3 | 試験側の包みの型に準備用の trait を実装する。本番の型に実装しない。包みの保存の契約の操作は、本番の型へそのまま渡す（判定や SQL を写さない）。`factory` は、呼ぶたびに、台帳の ID を登録していない新しい保存先を返す（[t718-usage.md](./t718-usage.md) の 2 章、`crates/db-tests/src/suite.rs` の冒頭） | 流す入口を呼ぶ試験がコンパイルできる |
| 4 | 本番と同じ組み立て・設定で、本番とは別に用意した試験専用の保存先に入口を流す（[t718-usage.md](./t718-usage.md) の 2 章の流し方）。**本番の DB と、本番のデータの写しを入れた DB に向けない**（入口は本人・資格情報・セッションを書き込み、失効と途中の失敗を起こす）。6 章の故障の注入と同時の操作も同じ。本番の資格情報を使わず、接続文字列を引数とログに出さない。試験の保存先は手順 3 のとおり台帳の ID を登録しない。複数の接続での並行は、自分の接続プールで出す。同時のケースは 1 つのタスクから出すので、実際に重なるかは接続の持ち方による（[t801-floor-items.md](./t801-floor-items.md) の 3 章の冒頭） | 流す全部の入口を呼んだ |
| 5 | 件数と試験の名前を照らす。`-- --list` の名前と、passed・failed・ignored・filtered out の件数を見る。終了コード 0 だけで合格にしない | 手順 2 の入口ごとに `<契約>_report` を完了まで進め、`executed()` が 1 以上・`failed()` が 0 であることを記録し、`assert_clean` が通った（報告に `executed()`・`failed()` が無い `PortDutyReport` の入口は、`assert_clean` が通ったことを記録する）。ケースが 0 件の入口は不合格。試験が ignored・絞り込みで外れた入口は「流していない」と記録し、合格に数えない |
| 6 | `AUDP-33` の 4 点を、本番の宣言と設定で点検する（5 章） | 4 点の件数と証拠の置き場を記録した |
| 7 | 契約テストで見ない範囲を、自分の試験とコードの確認で補う（4 章・6 章） | 6 章の各行、[t801-contract-gaps.md](./t801-contract-gaps.md) の 2 章の全部の番号 N の 1 つずつ（下限の項目の外の番号を含む。含めて記録しても下限の範囲は #5384 で決める）、流さなかった・流れなかった下限の項目の 1 つずつに、確かめた内容か「確かめていない」を記録した |
| 8 | 本番の依存への混入と、版・feature の一致を確かめる（[t718-usage.md](./t718-usage.md) の 4 章・5 章） | どちらも終了コード 0。2（調べられない）は合格にしない |
| 9 | 記録する（[t718-usage.md](./t718-usage.md) の 6 章の項目）。判定は人が書く | 判定の欄を除く項目がそろった |

- 不合格・0 件は試験の失敗として扱う。期待を緩めない（`AUDB-6`）。
- 手順 7 で「確かめていない」と記録した番号と項目は、満たしたと扱わない。N の中身は [t801-contract-gaps.md](./t801-contract-gaps.md) の 2 章を読む。
- `<契約>` は不合格か 0 件で試験を失敗させる。件数を記録するときは `<契約>_report` を呼び、`assert_clean` を必ず呼んで `executed()` を控える。
- 本体の版を上げる前に、手順 1 から流し直す。
- 記録に秘密値・接続文字列・実機の名前・ホームのパス・内部のアドレスを書かない。`cargo`・`cargo tree` の出力は貼らず、件数と終了コードを残す。

## 4. 下限の項目と流す入口

- 入口は `fandhe_auth_db_tests::suite::<名前>`。項目の番号と文は [t801-floor-items.md](./t801-floor-items.md) の 3 章、表とケース ID は [t801-contract-coverage.md](./t801-contract-coverage.md) の 3 章を読む。1 つの項目に入口が複数あるときは、全部流す。
- 対応の欄の「一部」は、合格しても見えない分が項目に固有にある。N の番号は [t801-contract-gaps.md](./t801-contract-gaps.md) の番号である。この表は base の時点の写しで、食い違えば [t801-contract-coverage.md](./t801-contract-coverage.md) と [t801-contract-gaps.md](./t801-contract-gaps.md) を正とする。
- 群は 1/4 の記録の分け方（Claude の読み）で、**第 2 群を下限に含めるかは #5384 で決める。**
- 表の N のほかに、N1 は全部の項目、N3 は A の全部の項目、N4 は S1〜S6・S10 に掛かる。

| 項目 | 群 | 入口 | 対応 | N |
|---|---|---|---|---|
| S1 | 1 | `suite::webauthn_state` | あり | |
| S2 | 1 | `suite::auth_code` | 一部 | N20 |
| S3 | 1 | `suite::recovery_code` | あり | |
| S4 | 1 | `suite::device_request` | あり | |
| S5 | 1 | `suite::invitation` | あり | |
| S6 | 1 | `suite::token` | 一部 | N2・N5 |
| S7 | 1 | `suite::enrollment` | あり | |
| S8 | 2 | `suite::pending_authz` | あり | |
| S9 | 2 | `suite::invitation` | あり | |
| S10 | 1 | `suite::recovery_flow` | あり | |
| A1 | 1 | `suite::invitation` | 一部 | N19 |
| A2 | 1 | `suite::invitation` | 一部 | N27 |
| A3 | 1 | `suite::token` | あり | |
| A4 | 2 | `suite::token` | 一部 | N6 |
| A5 | 1 | `suite::session` | あり | |
| A6 | 2 | `suite::auth_code`・`suite::token` | あり | |
| A7 | 2 | `suite::recovery_flow` | あり | |
| A8 | 2 | `suite::revocation`・`suite::token` | 一部 | N7 |
| A9 | 2 | `suite::revocation`・`suite::ledger_backed` | あり | |
| A10 | 2 | `suite::identity_link` | あり | |
| A11 | 1 | `suite::enrollment` | あり | |
| A12 | 2 | `suite::issuance` | 一部 | N22 |
| A13 | 2 | `suite::audit` | 一部 | N23 |
| V1 | 1 | `suite::session` | 一部 | N8 |
| V2 | 1 | `suite::session` | 一部 | N18 |
| V3 | 2 | `suite::auth_code`・`suite::token` | 一部 | N20 |
| V4 | 2 | `suite::token` | 一部 | N28 |
| V5 | 2 | `suite::token` | あり | |
| V6 | 2 | `suite::revocation`・`suite::token`・`suite::ledger_backed`・`suite::credential` | 一部 | N8・N28 |
| V7 | 2 | `suite::session`・`suite::token` | 一部 | N9 |
| V8 | 2 | `suite::issuance` | 一部 | N21 |

下限の範囲の候補の入口（`suite::external` など。[t801-contract-gaps.md](./t801-contract-gaps.md) の 4 章）は、この表に載せていない。表に足すかは #5384 の結果で決める。実装した契約の入口は、表に無くても手順 2 のとおり流す。
接続の登録の契約（`AUDB-83`）の手順は、`TASK-800` の記録（接頭辞 `task-800-` を付けた `connection-registration.md`）の 6/6 にあり、この手順へ寄せるかは決まっていない。

## 5. `AUDP-33` の 4 点の点検

契約テストでは確かめない点検である。4 点の項目名は [t801-floor-items.md](./t801-floor-items.md) の 4 章の C1〜C4、値と期待の正は `db-deployment.md` の `AUDP-33` の行である。
正の行は非公開の仕様にある。読めない組込み先は、本体の保守者に期待を確かめる。確かめるまでは「調べられなかった」と書き、満たしたと扱わない。
分離の程度の具体の値と構成は組込み先の設定と記録が持ち、この文書に既定値を置かない。

- **4 点を満たさない実装は、契約テストに合格しても採用しない。**
- 共有のインスタンスで運用する構成は、下限を満たさない構成として記録する。共有を選ぶには利用者の決定が要る。
- 調べられなかった点は 0 件と書かず、「調べられなかった」と書く。調べられなかった点は満たしたと扱わない。
- 接続文字列・ホスト名・証明書の中身を記録に書かない。

| 番号 | 見る場所 | 数えた件数 | 証拠の置き場 | 判定 |
|---|---|---|---|---|
| C1 | 本番の DB の設定と、データ置き場の構成の記録 | | | |
| C2 | 本番の接続の設定と、DB の側の設定 | | | |
| C3 | 本番の接続の設定 | | | |
| C4 | 構成の記録と、DB のカタログの照会 | | | |

## 6. 契約テストで見ない範囲と、組込み先が用意する試験

項目は [t801-floor-items.md](./t801-floor-items.md) の 6 章の 6 つで、全部を扱う（`D-2026-12-25-1` の (3)(c)、`D-2026-12-25-2` の (3)(b)）。
N の番号の対応は Claude の読みである。

| 見ない範囲 | 組込み先が確かめること | N |
|---|---|---|
| 注入の口が無い箇所の故障の注入と、部分的な書き込み | 本体の変更と記録・通知が同じトランザクションになること、試験の注入が、本番と同じ書き込みの並びの途中で失敗を起こしていること（写した別の経路で代えない）、注入の切り替えが本番のビルドに無く、feature・環境変数・設定・要求から有効にできないこと（手順 8 では見つからない）、本番の接続の数で同時に発行すること、書く記録の時刻が渡した値だけであること。接続の切断と COMMIT の成否不明を起こすこと | N3・N22 |
| 契約の口から読めない保存の行の件数と重複 | 自分の保存先の行を直接数える | |
| 保存の全体の秘密値の走査 | 保存・ログ・出力（panic の文言を含む）を走査する（`SECR-23`） | |
| 2 プロセス・別インスタンスにまたがる原子性と可視性（`AUDB-15`）と、〔実機〕の確認 | 別のプロセス・複数の接続からの同時の操作と、失効の後の可視性を実機で試す | N1 |
| 組込み先の実装に変異を当てること | ケースが落とすべき実装を落とすことを自分の実装で確かめる。変異は試験用の写しに当て、本番のコードに残さない（変異は公開されない。[t718-usage.md](./t718-usage.md) の 7 章） | |
| 接続の登録が途中で失敗した場合（`AUDB-83` の期待 (4)） | 失敗を起こして行が半端に残らないことを確かめる。**契約テストの合格で満たしたとは書かない** | |
| 上の 6 項目のどれにも入れなかった点のうちの抜き出し（全部ではない。ほかの N は手順 7 で扱う） | 同じ refresh の同時の提示（N2）、内部のデッドロックの検出が呼び出し側に見えないこと（N5）、公開の入口が無い自社 API Key・PAT（N11）・DPoP の `jti`（N13）・外部ログインの進行中の状態（N14）、本人単位などの失効と回転の同時（N28）を、自分の試験で確かめる | N2・N5・N11・N13・N14・N28 |
| 流した実装が本番と同じであること（型では防げない） | 包みの全操作が本番の型へ渡ること、差し替えた操作の名前と理由を、コードを読んで記録する | |

- **合格を原子性の確認と読まない**（N3）。
- 入口ごとの「合格しても確かめていない項目」は [t718-usage-limits.md](./t718-usage-limits.md) と `crates/db-tests/src/suite.rs` の冒頭を読む。どの一覧も見つけた分で、全部ではない。

## 7. メモリ実装で流した結果〔モック〕

2027-01-02 に、base のコードで流した。rustc 1.100.0。組込み先の合格に数えない。

repo の中は path の依存なので、手順 1 の版の固定と checksum の識別は流していない（未検証）。流したのは手順 4・5 だけで、手順 8（混入と版・feature の一致の確かめ）もこの作業では流していない。別の commit で手順 8 のコマンドを流した記録は [t718-full-run.md](./t718-full-run.md) の 4 章にある。手順 6・7 は本番の構成が無いので流していない。手順 5 の、入口ごとの `executed()`・`failed()` の記録は取っていない（未検証）。

流したコマンド（手順 4・5）:

```bash
cargo test --locked -p fandhe-auth-minimal-host --lib memory_store::contract_ -- --list
cargo test --locked -p fandhe-auth-minimal-host --lib memory_store::contract_
cargo test --locked -p fandhe-auth-db-tests \
  --test enrollment_memory --test identity_link_memory --test credential_lifecycle_fake \
  --test recovery_flow_fake --test ledger_fake \
  --test audit_fake --test audit_failure_fake --test audit_append_only_fake --test audit_copy_memory
```

### 7.1 下限の項目が使う入口

| 入口 `suite::` | 流した実装 | 試験 | 結果 |
|---|---|---|---|
| `webauthn_state`・`auth_code`・`recovery_code`・`device_request`・`invitation`・`token`・`pending_authz`・`issuance` | `minimal-host` の `MemoryStore` | `memory_store::contract_suite_tests::<名前>` | 合格 |
| `revocation` | 同上 | `memory_store::contract_revocation_tests::every_revocation_table_passes` | 合格 |
| `session` | 同上（試験側の包み `Unscoped`） | `memory_store::contract_session_suite_tests::session` | 合格 |
| `enrollment`・`identity_link` | `db-tests` の試験のメモリ実装 | `enrollment_memory`・`identity_link_memory` の `the_suite_entry_passes` | 合格 |
| `credential`・`recovery_flow` | `db-tests` の試験の偽の実装 | `credential_lifecycle_fake`・`recovery_flow_fake` の `the_suite_entry_passes` | 合格 |
| `ledger_backed` | 同上 | `ledger_fake` の `backed_operations_pass_correct_forms`（`ledger_backed_report` と `assert_clean`） | 合格 |
| `audit` | **無し** | 入口に合格する実装は無く、**入口では流していない**（`unit_suite` の呼び出しは全部が不合格になる対照） | 流していない |

下限の項目が使う `suite::` の 16 の入口のうち、15 を流し、`audit` の 1 つは流していない。`MemoryStore` だけで流れるのは 10 の入口で、残りの 5 つは `db-tests` の別の実装である。

### 7.2 件数

| 実行 | passed | failed | ignored | filtered out | 終了コード |
|---|---|---|---|---|---|
| `minimal-host` の `--lib`（`memory_store::contract_`） | 117 | 0 | 0 | 116 | 0 |
| `enrollment_memory` | 17 | 0 | 0 | 0 | 0 |
| `identity_link_memory` | 60 | 0 | 0 | 0 | 0 |
| `credential_lifecycle_fake` | 18 | 0 | 0 | 0 | 0 |
| `recovery_flow_fake` | 46 | 0 | 0 | 0 | 0 |
| `ledger_fake` | 42 | 0 | 0 | 0 | 0 |
| `audit_fake` | 6 | 0 | 0 | 0 | 0 |
| `audit_failure_fake` | 3 | 0 | 0 | 0 | 0 |
| `audit_append_only_fake` | 3 | 0 | 0 | 0 | 0 |
| `audit_copy_memory` | 18 | 0 | 0 | 0 | 0 |

- 終了コードの欄は、`minimal-host` と `db-tests` の 2 回の `cargo test` の値である。件数は試験の関数の数で、ケースの数ではない。
- 117 件には、入口を呼ぶ試験のほかに、表ごとの試験が含まれる。
- 監査の表ごとの試験（上の表の 4 本の `audit_*`）は通った。これは入口 `suite::audit` の合格ではない。A13 の表（`audit::failure_cases`）は `audit_failure_fake` が表として流す。

## 8. #5384 への引き継ぎと限界

- 未決: 下限に含める範囲（第 2 群と、項目の外の行）、接続の登録の手順（`TASK-800`）をこの手順へ寄せるか。
- `suite::audit` の入口に合格する実装がこの repo に無い。手順の A13 は、この repo では入口の形で確かめていない。
- 手順 1〜3 と 6〜9 は、この作業では流していない。手順の全体を組込み先の実装で通して流してもいない（未検証）。PostgreSQL の参照実装は、この作業では流していない。
- 判定の欄は人が記入し、AI は埋めない（`ACPT-7`）。

| 項目 | 判定 | 理由・根拠 | 日付 |
|---|---|---|---|
| 手順（3 章〜6 章） | | | |
