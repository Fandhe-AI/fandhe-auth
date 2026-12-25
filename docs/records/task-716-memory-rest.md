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
- ハンドルを書き込む契約の操作は無い。試験の準備だけが入れ、本番の呼び出しでは引き当ては常に `None`。
- 連結の入力は時刻を持たないので、連結の記録の時刻は 0 にした（扱いは未定）。
- pairwise ID の実装は `identity.rs` に置く。値と鍵の型を名指してよい `minimal-host` の `src` のファイルは、core の出口の走査でこれだけ。
  契約テストを流す側は、同じ理由で `tests/pairwise_id.rs` に置いた（走査は変えていない）。行数の読み返しは「引けるか」で数える。保存先は組ごとに 1 件しか持てない形。
- 復旧の完了は、再発行と同じく本人の復旧コードの記録（`adapter-pg` の `store_reissued` に当たる）も同じ単位で残す。
- 公開の型は足していない。

## 足さなかったもの

| 内容 | 理由 | 追跡先 |
| --- | --- | --- |
| 最初の passkey の許可の 3 操作 | 差分の大きさで分けた。契約と契約テストはある（`contract::enrollment::grant`） | #7903 |
| コード交換からの refresh の系列の開始 | `IssuedTokenSet` に `RefreshJti` が無く、回転できる系列の失効の記録（`AUDB-18` の jti の全件）を作れない。jti を保存先で作るか型を変えるかは人が決める。`adapter-pg` も未充足 | 決定は #7905・実装は #7906 |
| 連結の解除 `unlink_external_identity` | trait の既定の実装（`Ok(Unsupported)`＝何も解除しない）のまま | #7904 |
| 本人の無効化の状態と、連結でのその判定 | この保存先は無効化の状態を持たない。`AUDB-74`・`IDLK-20` の「無効な本人には連結しない」は未充足 | #7904 |
| 監査の追記 | 別の担当 | #7772 |
| 試行の制限 | 契約に操作が無い | `TASK-603` |

## 流した契約テスト

| 表 | 試験の module |
| --- | --- |
| `principal::cases`・`credential::cases`・`counter_race_cases`・`lifecycle_cases`・`enrollment::cases` | `contract_identity_tests.rs` |
| `identity_link::cases`・`summary_cases`・`boundary_cases` | 同上 |
| `pairwise_id::cases`・`use_order_cases` | `tests/pairwise_id.rs` |
| `recovery_flow` の `start_cases`・`cases`・`race_cases` | `contract_recovery_tests.rs` |

流していないもの: `unlink_cases`・`unlink_boundary_cases`（解除が無い。`unlink_cases` の中の `AUDB-74/link-inactive-principal-rejected` も流しておらず、無効化の状態が無いため）、`tamper_cases`（保存先の制約を直接破る口が要る）、許可の表（操作が無い）。
`boundary_cases` が要る trait の `unlink_interrupted` は、呼ばれないので失敗を返すだけにした。
`lifecycle_cases` の書き込みの監視は試験の側で状態の写しを比べる（中身を入れない表は「空でない」を書き込みと数える）。
同時実行の表は、各操作が途中で待たないので順に実行され、読みと書きの割り込みは見ない。

`crates/minimal-host/tests/memory_store.rs` の「未実装の操作は `Unknown`」の試験は、実装した操作を外し、未実装の許可の照会に置き換えた。
契約テスト・core の `src`・許可表・依存・`scripts/secret-expose-list.txt` は変えていない。

## 分岐を壊した確かめ

一時的に壊して `--lib` の試験が落ちることを見て戻した: カウンタの条件、ID の一意、失効済みの一覧からの除外、登録状態の更新、重なるハンドル、
連絡先の一意、role の 1 回、接続ごとの 1 件、別の本人への付け替え、連結の記録、
復旧の完了の期限・スコープ・本人・旧い認証手段・旧いコード・通知。
`sub`・`sid` の上書きは、同じく壊すと `--test pairwise_id` が落ちることを見て戻した。

復旧の完了の失効の範囲は `audb_54_completion_cuts_lineages_agents_and_issued_tokens` が見る（refresh の回転の拒否・登録の失効・交換の発行物の失効・
`jti` の記録と、別の本人のものが残ること）。`plan_of_whole_principal` を登録を含まない `plan_of_principal` に一時的に替えると、
この試験が落ちる（エージェントの系列の失効の記録が 0 件）ことを見て戻した。

復旧セッションを先に使用済みにする 1 行は、外しても落ちない。同じ単位の後段で本人の全セッションを失効させるため、結果が変わらない。

## 結果

| コマンド | 終了コード | 件数 |
| --- | --- | --- |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 成功 158・失敗 0・ignored 1 |
| `make test` | 0 | 成功 6276・失敗 0・ignored 285 |
| `cargo fmt --check`・`make lint`・`make build`・`make crate-deps`・`make db-contract`・`make secret-impl`・`make secret-expose`・`make check` | 0 | - |
| `make secret-scan` | 0 | 検出 0 件（追跡ファイル 4204） |

## 人の判定

未記入。
