# TASK-509 鍵の入れ替えと喪失: 導いた `sub`・`sid` が変わらない条件と試験

`TASK-509` の 6/8（#2542）の記録。索引は `task-509-secret-store.md` の 10 章。

## 1. 位置づけ

- `SECR-9` は検討中のままで、要求は有効である。この記録は `SECR-9` を満たした・確定にした記録でも、規則 1 の確認の記録（`D-2026-12-03-20` の (4)(c)(i)）でもない（`ACPT-7`）。
- この段の合格は `CLM-41` の合格に数えない。
- 利用者の決定は `D-2026-12-31-3` の (3)(c)（`TASK-509` を本体が求める条件と検査だけに絞る。緩める向き）まで。作るのは試験と合格の条件で、鍵の入れ替えを実行する手順・運用のコマンドは作らない。
- #2542 の 2026-12-31 の 2 つ目の追記（番号 324・333）は推奨で進めた分で、最後に利用者が確認する。下の条件 4・5 と試験の形はこの追記による。

## 2. 合格の条件

鍵の入れ替え（更新）と喪失のそれぞれで、次を満たす（`D-2026-10-23-5`・`AUDB-72`・`CLM-41`・`CLM-11`）。

| # | 条件 |
| --- | --- |
| 1 | 既に導いた `sub`・`sid` の値の変化が 0 件 |
| 2 | 既存の組で導出し直した件数が 0 件（導出の口の呼び出しで数える） |
| 3 | 保存した行の書き換えが 0 件 |
| 4 | 新しい組は、その時点の鍵で導いた値になる |
| 5 | 鍵が無い間、新しい組は失敗し、代わりの鍵や値を作らない |

分担: 鍵の入れ替えの実行・保管・全インスタンスへの配布は組込み先が持つ。本体の条件は口の doc（`SubMacPort`・`SidMacPort`）とこの記録である。

## 3. 試験と条件の対応

試験は `crates/core/src/access_claims/key_rotation_tests.rs`（〔モック〕）。組は 4 種（登録の sector の `sub`、`client_id` をみなす `sub`、認証セッションの系譜の `sid`、エージェントの登録の系譜の `sid`）を 10 件ずつで、鍵は `sub` と `sid` で 1 本を共用する。件数は試験の選択である。本人と系譜は 2 組ずつ、sector とクライアントは 2 種類を共有し、片方だけが同じ組を作る（組としては一意）。初回の保存の後に、行の数が組の数と同じで、保存した値に重複が無いことを確かめる。

| 試験 | 見るもの | 条件 |
| --- | --- | --- |
| `rotation_keeps_stored_values_and_new_pairs_use_new_key` | 入れ替えの後の既存の組と新しい組 | 1〜4 |
| `key_loss_keeps_stored_values_and_new_pairs_fail` | 喪失の間と、鍵を入れ直した後 | 1〜5 |
| `another_candidate_does_not_replace_stored_value` | 保存済みの組に別の候補を渡す | 3 |
| `losing_side_returns_the_stored_value` | 読んだ後に別の鍵の値が先に保存されていた形（読み取りだけを行なしにする） | 1・3 |
| `flow_ignoring_store_is_detected` | 誤った流れ（保存を見ずに導く）が、値の変化と回数で見つかる | 1・2 の検出力 |
| `flow_deriving_before_obtain_is_detected_by_calls` | 誤った流れ（導いてから保存の値を使う）は値の一致では見つからず、回数と喪失で見つかる | 2 の検出力 |

## 4. 流した結果

2027-01-01。コードは commit `beeb88924` の内容（base は `9aa03d0a2`）。

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-core --locked --lib key_rotation` | 5 件合格 |
| `cargo test -p fandhe-auth-core --locked --test pairwise_id_exit_scan --test key_port_scan --test db_contract_pairwise_id --test db_contract_write_ops` | 終了コード 0（30 件合格） |
| `make lint`・`make build`・`make check`・`make secret-scan` | 終了コード 0 |
| `make test-ci-1` | 終了コード 0（8143 件合格、失敗 0） |
| `make test-ci-2` | 2 回とも失敗（終了コード 2）。`minimal-host` の `outbound_stalled_contract` の時間の試験が、負荷の高い状態で落ちた。この変更は `minimal-host` を変えていない |
| 組 2 の 8 対象を `cargo test --workspace --locked --no-fail-fast --test <名前>` で流し直し | 終了コード 0（371 件合格、失敗 0） |

記録を足した後にも `make check`・`make secret-scan` を流し、終了コード 0 だった。

上の表の後に `origin/main` を merge した（commit `5016988c7`）。merge の後は `cargo test -p fandhe-auth-core --locked --lib access_claims`（116 件合格）、上の 4 つの統合試験（30 件合格）、`make lint`（終了コード 0）を流し直した。`make check`・`make test-ci-1`・`make test-ci-2` は流し直していない。

検出力の確認（手元で一時的に入れて失敗を確かめ、戻した）:

- 保存を見る流れで読み取りを飛ばすと、更新と喪失の 2 件が落ちる。
- 試験用の保存先を上書きする形にすると、別の候補の試験と、導いてから保存の値を使う流れの試験が落ちる。

2027-01-01 の追記（上の表は記録した時点のもの）。独立の監査の低い指摘を直した後の内容（commit `1f690e99f` に、この追記を含む未コミットの変更を足したもの）で流した。

| コマンド | 結果 |
| --- | --- |
| `cargo fmt --all --check` | 終了コード 0 |
| `cargo clippy -p fandhe-auth-core --all-targets -- -D warnings`（`--locked`） | 終了コード 0 |
| `cargo test --locked -p fandhe-auth-core` | 終了コード 0（4682 件合格、失敗 0、無視 1 件） |
| `cargo test -p fandhe-auth-core --locked --lib key_rotation` | 6 件合格 |
| `make check`・`make secret-expose` | 終了コード 0 |

検出力の確認（手元で一時的に入れて失敗を確かめ、戻した）:

- `SaveFirst` が保存の戻り値を捨てて自分の候補を返す形にすると、`losing_side_returns_the_stored_value` だけが落ちる（値の変化 40 件）。
- 試験用の保存先の鍵から、本人・sector・系譜・クライアントのどれか 1 つを落とすと、6 件とも初回の保存の後の行の数の確かめで落ちる。
- `derive_sub` が本人を使わない形、`derive_sid` がクライアントを使わない形にすると、6 件とも初回の保存の後の値の重複の確かめで落ちる。

## 5. 出口の走査の表に足した行

`crates/core/tests/pairwise_id_exit_scan.rs` は `#[cfg(test)]` も含めて走査するので、試験専用の保存先が固定の表に当たる。行を足す前に流し、新しいファイルが E1・E2・E3・E6 で落ちることを確かめてから、次を足した。

| 表 | 足した行 |
| --- | --- |
| E1 `FILES` | `key_rotation_tests.rs`（9 → 10） |
| E2 `RETURNS` | `PairwiseIdStore` の 4 操作（43 → 47） |
| E3 `TAKES` | `obtain_*` の 2 操作（18 → 20） |
| E6 `ACCEPTS` | 新しいファイルの 4 操作（8 → 9） |

この走査の doc が `TASK-708` の結線で E2〜E5 を緩めないと書くのに対し、今回の E2・E3 の行は試験専用の実装の分で、`minimal-host` のメモリ実装の行と同じ形である。規則の判定は変えていない。

この 8 行（E1 に 1・E2 に 4・E3 に 2・E6 に 1）を足すことは、利用者が認めた（番号 374。2027-01-01。所在は #2542 のコメント `issuecomment-8277306655`。検査の対象から外す行が増える＝緩める向き）。

- 理由: 鍵を入れ替えても失っても保存済みの値が変わらないことを確かめる試験に要る。導出の部品が crate の中だけのもので、許可済みの試験用 crate へ移せない。
- 代償: E2・E3 は今後の結線で緩めないとした表で、そこにも足す。このファイルの中では、表に載せた関数が値や鍵を扱っても止まらない（試験のときだけ組み込まれ、製品には入らない）。
- 範囲: 上の 8 行だけ。ほかの行やファイルを足すときは、改めて利用者に伺う。

自己試験は、合成例を足すファイルの並びに新しいファイルを加えた（見張りを強める向き）。上の表の行は、この直しでは増やしても減らしてもいない。

## 6. 限界

- 流れは試験の中の仮のもので、本番の発行・通知は通っていない（`TASK-708`）。
- 条件 1〜3 の合格は、試験の中の流れ（`SaveFirst`）と保存先（`FirstWinsStore`）の性質である。本番のコードで通るのは `derive_sub`・`derive_sid` と契約の型だけで、本番の保存つきの取得が誤っていてもこの試験は落ちない。#4479 で `SaveFirst` を本番の部品に差し替えるまで、条件 1〜3 を本番で確かめたとは読まない。
- 保存先は試験用である。実際の保存先の「先の値が勝つ」は `AUDB-72` の契約テストが見る。
- 規模・並列・鍵がインスタンス間で混在する構成は `TASK-709`。
- 鍵は 1 本を共用した。`sub` と `sid` で 2 本の構成は試していない。
- 本物の保管先での入れ替えは未実施。
- `security-auditor` の監査は `1f690e99f` に流した（この差分の分は高 0・中 0・低 5）。低 5 件を直した後は流していない。AI による一次監査で、安全の確定ではない（`CG-2`）。
