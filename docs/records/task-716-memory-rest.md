# TASK-716 の残り: メモリの保存先の本人・認証手段・連結・pairwise ID・復旧の完了（#7769）

対象は `LIB-6`。結果は同じプロセスの中の〔仮想〕〔モック〕で、`LIB-4`〜`LIB-7` も下の表の `AUDB`・`IDLK` の行も確定にしない（`ACPT-7`・`CG-2`）。
プロセスをまたぐ原子性の証拠にならない。コードは `crates/minimal-host/src/memory_store/`。

## 足した操作

| trait | 操作 | 主な根拠 |
| --- | --- | --- |
| `PrincipalStore` | `register_principal_contact`・`assign_principal_role` | `AUDB-49` |
| `CredentialStore` | `register_credential`・`list_credentials`・`update_sign_count`・`find_principal_by_handle`・`rename_credential` | `AUDB-8`・`AUDB-45`・`IDLK-21` |
| `IdentityLinkStore` | `link_external_identity`・`find_linked_principal`・`list_external_identities`（要約は trait の既定の実装） | `IDLK-2`・`IDLK-3`・`AUDB-74` |
| `PairwiseIdStore` | `obtain_pairwise_sub`・`find_pairwise_sub`・`obtain_pairwise_sid`・`find_pairwise_sid` | `AUDB-72` |
| `RecoveryFlowStore` | `complete_recovery`（本人の全セッション・全登録とその系列の失効と通知を含む） | `AUDB-54` |

- 認証手段と登録状態は、本人の行から別の表に分けた。招待を消費していない本人の `register_credential` が本人の行を作らないようにするためで、
  登録状態は登録済みになる（`adapter-pg` の参照実装と同じ向き）。招待・再招待の消費と失効もこの表を読む。
  2026-12-25 追記（#7903）: 本人の行が無い本人の読みは `None` になる（下の節）。`adapter-pg` は同じ場面で登録済みを返し、この点は同じ向きでない。
- ハンドルを書き込む契約の操作は無い。試験の準備だけが入れ、本番の呼び出しでは引き当ては常に `None`。
- 連結の入力は時刻を持たないので、連結の記録の時刻は 0 にした（扱いは未定）。
- pairwise ID の実装は `identity.rs` に置く。値と鍵の型を名指してよい `minimal-host` の `src` のファイルは、core の出口の走査でこれだけ。
  契約テストを流す側は、同じ理由で `tests/pairwise_id.rs` に置いた（走査は変えていない）。行数の読み返しは「引けるか」で数える。保存先は組ごとに 1 件しか持てない形。
- 復旧の完了は、再発行と同じく本人の復旧コードの記録（`adapter-pg` の `store_reissued` に当たる）も同じ単位で残す。
- 公開の型は足していない。

## 本人の有効性を条件にする操作の確かめ

core の契約の doc で、足した操作が本人の有効性を条件にするのは `link_external_identity` だけだった（`AUDB-74`・`IDLK-20`）。
連結は同じ単位の中で無効な本人を拒否する（`AlreadyLinked` に寄せる）。本人の行の有無は条件にしない
（契約テストは行を置かない本人の連結を成功とし、`db-tests` の偽の実装も行を見ない）。

`PrincipalStore` の 2 操作は本人の行が要る（契約どおり）。`CredentialStore` の 5 操作・`PairwiseIdStore` の 4 操作・
`find_linked_principal`・`list_external_identities` の doc に有効性の条件は無く、変えていない。
「本人が有効」を条件にするもう 1 つの契約は、まだ足していない許可の消費（#7903）。
2026-12-25 追記: 許可の消費は #7903 で足した（下の節）。
2026-12-29 追記: #5479 で、`find_linked_principal` の doc に本人の状態で絞らない義務を足した（Claude の案で人の確認待ち。上の文は記録した時点のもので、書き換えない）。

復旧の開始と完了（`start_recovery`・`complete_recovery`）と、この変更より前からある復旧コード単独の消費（`consume_recovery_code`）・再招待の消費（`redeem_reinvitation`）も無効な本人を拒否する。
この条件は契約の doc には無く、spec の `LIFE-52`・`LIFE-54` による。
拒否はほかの不一致と同じ `AlreadyConsumed` で、コード（開始でも単独の消費でも）・復旧セッション・再招待のどれも使用済みにせず、何も書かない（停止中のコードは `D-2026-12-12-14`）。
セッションの作成など停止の効果のほかの部分は、この保存先では見ていない（追跡先 #2327）。bootstrap の操作はこの保存先に無い。

pairwise ID の 2 つの取得は `at_ms` を保存しない。契約の doc と `AUDB-72` が求めるのは時刻を引数で受けることで、保存した時刻を読む操作は無い
（`adapter-pg` の参照実装は `stored_at_ms` の列に保存する）。

## 足さなかったもの

| 内容 | 理由 | 追跡先 |
| --- | --- | --- |
| 最初の passkey の許可の 3 操作 | 差分の大きさで分けた。契約と契約テストはある（`contract::enrollment::grant`） | #7903（→ 2026-12-25: 解消。下の節） |
| コード交換からの refresh の系列の開始 | `IssuedTokenSet` に `RefreshJti` が無く、回転できる系列の失効の記録（`AUDB-18` の jti の全件）を作れない。jti を保存先で作るか型を変えるかは人が決める。`adapter-pg` も未充足 | 決定は #7905・実装は #7906 |
| 連結の解除 `unlink_external_identity` | trait の既定の実装（`Ok(Unsupported)`＝何も解除しない）のまま | #7904（→ 2026-12-26: 解消。下の節） |
| 本人を無効化する操作 | core に契約の操作が無い。無効な本人の状態は持ち、連結・復旧・再招待の消費は拒否するが、状態を入れるのは試験の準備の口だけ | 本人の状態と遷移は #1870、停止の効果は #2327 |
| 監査の追記 | 別の担当 | #7772 |
| 試行の制限 | 契約に操作が無い | `TASK-603` |

## 流した契約テスト

| 表 | 試験の module |
| --- | --- |
| `principal::cases`・`credential::cases`・`counter_race_cases`・`lifecycle_cases`・`enrollment::cases` | `contract_identity_tests.rs` |
| `identity_link::cases`・`summary_cases`・`boundary_cases`・`unlink_cases` の `AUDB-74/link-inactive-principal-rejected`（1 件だけを選ぶ） | 同上 |
| `pairwise_id::cases`・`use_order_cases` | `tests/pairwise_id.rs` |
| `recovery_flow` の `start_cases`・`cases`・`race_cases` | `contract_recovery_tests.rs` |

流していないもの: `unlink_cases` のうち `AUDB-74/link-inactive-principal-rejected` を除く 11 件と `unlink_boundary_cases`（解除が無い）、`tamper_cases`（保存先の制約を直接破る口が要る）、許可の表（操作が無い）。
2026-12-25 追記: 許可の表は #7903 で流した（下の節）。
2026-12-26 追記: 残りの 11 件と解除の境界の表は #7904 で流した（下の節）。
`boundary_cases` が要る trait の `unlink_interrupted` は、呼ばれないので失敗を返すだけにした。
`lifecycle_cases` の書き込みの監視は試験の側で状態の写しを比べる（中身を入れない表は「空でない」を書き込みと数える）。
同時実行の表は、各操作が途中で待たないので順に実行され、読みと書きの割り込みは見ない。

`crates/minimal-host/tests/memory_store.rs` の「未実装の操作は `Unknown`」の試験は、実装した操作を外し、未実装の許可の照会に置き換えた。
2026-12-25 追記（#7903）: 未実装の例は監査の追記（#7772）に替え、許可の照会は「知らない本人は `Ok(None)`」にした。
契約テスト・core の `src`・許可表・依存・`scripts/secret-expose-list.txt` は変えていない。

## 分岐を壊した確かめ

一時的に壊して `--lib` の試験が落ちることを見て戻した: カウンタの条件、ID の一意、失効済みの一覧からの除外、登録状態の更新、重なるハンドル、
連絡先の一意、role の 1 回、接続ごとの 1 件、別の本人への付け替え、連結の記録、
復旧の完了の期限・スコープ・本人・旧い認証手段・旧いコード・通知。
無効な本人の拒否を外すと、`audb_74_link_inactive_principal_rejected` が落ちることを見て戻した。
復旧の完了の拒否は、外すと `life_52_inactive_principal_cannot_recover` が落ちることを見て戻した。
開始と単独の消費に共通の拒否は、外すと `life_52_inactive_principal_cannot_recover` と `life_52_inactive_principal_cannot_consume_recovery_code` が落ちることを見て戻した。
再招待の消費の拒否は、外すと `life_52_inactive_principal_cannot_redeem_reinvitation` が落ちることを見て戻した。
`sub`・`sid` の上書きは、同じく壊すと `--test pairwise_id` が落ちることを見て戻した。

復旧の完了の失効の範囲は `audb_54_completion_cuts_lineages_agents_and_issued_tokens` が見る（refresh の回転の拒否・登録の失効・交換の発行物の失効・
`jti` の記録と、別の本人のものが残ること）。`plan_of_whole_principal` を登録を含まない `plan_of_principal` に一時的に替えると、
この試験が落ちる（エージェントの系列の失効の記録が 0 件）ことを見て戻した。

復旧セッションを先に使用済みにする 1 行は、外しても落ちない。同じ単位の後段で本人の全セッションを失効させるため、結果が変わらない。

## 結果

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 成功 167・失敗 0・ignored 1 |
| `make test` | 0 | 成功 6302・失敗 0・ignored 285 |
| `cargo fmt --check`・`make lint`・`make build`・`make crate-deps`・`make db-contract`・`make pid-exits`・`make secret-impl`・`make secret-expose`・`make check` | 0 | - |
| `make secret-scan` | 0 | 検出 0 件（追跡ファイル 4208） |

## 許可の 3 操作（#7903。2026-12-25）

`issue_first_passkey_grant`・`consume_first_passkey_grant`・`find_pending_first_passkey_grant` を `memory_store/grant.rs` に足した（`AUDB-79`・`IDLK-22`）。
契約の `src`・契約テスト・依存・許可表・`scripts/` は変えていない。下も〔仮想〕の結果で、確定にしない（`ACPT-7`・`CG-2`）。

- 消費と照会は、同じロックの中で連結の行・接続・本人の有効性を見る。連結の行が無ければ拒否する。
- 登録状態は本人の行があるときだけ返す。行が無ければ `None` で、3 操作は未登録と読まない。書き込みの側は条件にしていない。
- 無効な接続の状態は試験の準備だけが入れる（契約の操作が無い）。
- 流した表: `grant_cases` の 12 件と `grant_injection_cases` の 2 件（全件）。表は連結を準備しないので、試験の包み `LinkedOnIssue` が発行の直前に鍵ごとに 1 回だけ連結する。期待と操作の結果は変えていない。
- 表が見ない点は、包まずに試験した: 連結の無い鍵、本人の行が無い本人、無効な本人への発行、種別の欠け、実スレッドの同時消費、毒されたロック。
- 復元の後の全部の取り消しは、表の準備の口を試験の側で実装した（保存先の操作ではない）。

分岐を一時的に壊し、試験が落ちることを見て戻した（`cargo test -p fandhe-auth-minimal-host --lib --locked grant`）: 本人の行の確認、連結、接続、本人の有効性、
消費の状態・本人・鍵・`sid`・期限の境界・登録状態、発行の無効な本人・登録状態・行の無い本人・ID の重複・旧い許可の取り消し、
消費済みの更新、登録状態の更新、認証手段の追加、発行と消費の記録、照会の状態・本人・`sid`・期限・登録状態・有効性。

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 成功 177・失敗 0・ignored 1 |
| `make test` | 0 | 成功 6400・失敗 0・ignored 301 |
| `make build`・`make lint`・`make crate-deps`・`make db-contract`・`make pid-exits`・`make secret-impl`・`make secret-expose`・`make check`・`make secret-scan` | 0 | - |

DB を使う ignored の試験は流していない。

## 連結の解除（#7904。2026-12-26）

`unlink_external_identity` を `memory_store/identity.rs` に足した（`AUDB-74`・`IDLK-8`・`IDLK-20`）。契約の `src`・契約テスト・依存・許可表・`scripts/` は変えていない。
下も〔仮想〕〔モック〕の結果で、`LIB-4`〜`LIB-7`・`AUDB-74`・`IDLK` の行を確定にしない（`ACPT-7`・`CG-2`）。

- 判定・行の削除・記録を 1 回のロックで行う。本人と鍵の両方が一致する行だけを消し、別の本人の鍵は `NotLinked`（`THRT-25`）。
- 残る認証手段に数えるのは、本人の失効していない passkey と、有効と確認済みで無効でない接続の連結だけ。確認済みの接続を入れる契約の操作は無く、本番の呼び出しで数えるのは passkey だけになる。
- 流した表: `unlink_cases` の 12 件と `unlink_boundary_cases` の 2 件（全件。絞り込みと期待の変更は無い）。
- 表が見ない点は `contract_unlink_tests.rs`: 失効済みの passkey、別の本人の手段、種別の欠け、記録の対象と種別、実スレッドの同時の解除、毒されたロック、解除した連結の許可。

分岐を 1 か所ずつ一時的に壊し、`cargo test -p fandhe-auth-minimal-host --lib --locked unlink` が落ちることを見て戻した（表 = `audb_74_identity_unlink`）。

| 壊した点 | 落ちた試験 |
| --- | --- |
| 本人の一致・接続の「確認済み」・「無効でない」 | 表 |
| 鍵の一致 | 表・`idlk_20_unlink_threads_keep_one_method` |
| 最後の認証手段の判定・対象の行を残りから除く条件 | 表・`idlk_20`・`idlk_8_unlink_does_not_count_revoked_passkey`・`idlk_8_unlink_counts_only_own_methods` |
| passkey の本人・連結の本人 | 表・`idlk_8_unlink_counts_only_own_methods` |
| passkey の失効 | `idlk_8_unlink_does_not_count_revoked_passkey` |
| 行の削除 | 表・`idlk_20`・`audb_79_unlink_disables_the_bound_grant` |
| 記録の追加 | 表・`host_11_unlink_records_one_entry_for_the_principal` |
| 種別の検査 | `host_12_unlink_without_record_kind_writes_nothing` |

足りない契約と追跡先は次のとおり。

| 内容 | 追跡先 |
| --- | --- |
| 接続を有効・無効にする契約の操作が無い | `TASK-754`（#5537） |
| 本人を無効にする契約の操作が無い | 遷移は #1870、停止の効果は #2327 |
| passkey の失効（`end_credential`）は最後の認証手段かを見ない。解除の後に失効させると手段が 0 件になりうる | `TASK-753`（#5531・#5532） |
| 本体の側の連結・解除、step-up、復元の後の再適用、台帳の未適用の扱い | `TASK-752`（#5519） |

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 成功 216・失敗 0・ignored 1 |
| `make test` | 0 | 成功 6542・失敗 0・ignored 311 |
| `make build`・`make lint`・`make crate-deps`・`make db-contract`・`make pid-exits`・`make secret-impl`・`make secret-expose`・`make check` | 0 | - |
| `make secret-scan` | 0 | 検出 0 件（追跡ファイル 4280） |

DB を使う ignored の試験は流していない。

OWASP Top 10 の観点の確認は実装者が行った。`security-auditor` の監査は未実施。

## 人の確認待ち

- （#7904）接続の読みが違う。許可の消費と照会は、無効の印が無い接続を有効とみなす。解除は、有効と確認していない接続を数えない。
- （#7904）解除の入力は時刻を持たないので、解除の記録の時刻は 0。
- （#7904）解除は無効な本人でも通る。契約の doc に条件が無い。
- （#7904）解除の後に同じ鍵で連結し直すと、期限内の未消費の許可がまた使えるようになる（試験はしていない。コードの読み）。

- （#7903）本人の行が無い本人に `register_credential` を通した後の読みが、`adapter-pg`（登録済み）とこの保存先（`None`）で違う。`adapter-pg` は変えていない。
- （#7903）試験の準備が無効にしていない接続は、知らない接続も有効とみなす。
- （#7903）許可の `sid` のセッションが有効か・存在するかは見ない（契約の成立条件に無い）。
- （#7903）発行の入力は時刻を持たないので、発行の記録の時刻は 0。
- （#7903）発行は連結を条件にしない（契約の doc に無い）。消費と照会で拒否する。
- `register_credential` などの残りの足した操作は、無効な本人でも通る。契約の doc に条件が無く、直接禁じる行は見つけていない。

## 人の判定

未記入。

2026-12-27 追記（#7906）: 表の「コード交換からの refresh の系列の開始」は、`MemoryStore` と `adapter-pg` の両方で実装した（`IssuedTokenSet` が `NewRefresh` を持つ。`D-2026-12-25-4`）。上の文は書き換えない。
