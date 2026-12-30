# TASK-618: 再適用の残り全部の読みを、初めに読んだ最後の番号で終える（#8234 の 1 段目）

名前と形は仮称で、人の確認待ち。この記録は `AUDB-68`・`AUDB-70` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 分け方（Claude の案）

#8234 は 3 段に分ける。台帳の trait を実装する型が 30 件ほどあり、1 つの PR では監査しきれない大きさになるため。

1. 残り全部を読む口の終わりの上限（この段）。公開の署名は変えない。
2. 台帳の ID: `TombstoneLedger` が返す口、`LedgerReapplyBatch`・`LedgerGaps` が持つ欄、DB への登録、適用と欠番の記録での照合。
3. 記録を添えた通常の操作と印の適用でも台帳の ID を照らす。

2・3 段目が入るまで、別の台帳の並び・欠番の証拠・記録は今までどおり受け付けられる。

## 決定（`D-2026-12-30-1` の (3)(g)）

残り全部を読む口は、初めに読んだ最後の番号で終える。そこに届く前に記録が尽きたら誤りにする。「欠番を許す」決定（`D-2026-10-30-3`）は変えない。

## したこと

`LedgerReapplyBatch::rest_from_ledger` は `last_ledger_seq` を 1 回読み、その番号の記録まで読んで終える。後ろの追記は落とす。

## Claude の案

| 置いたもの | 理由 | 別案 |
|---|---|---|
| 最後の番号の記録そのものが無ければ、後ろに記録があっても `InconsistentRead` | 最後の番号は追記した記録の番号なので、無いのは読みの食い違い | 越えた所で終えて受け付ける |
| 最後の番号が `after` より前なら `InconsistentRead` | DB の側が台帳より先にあるのは、巻き戻りか別の台帳の兆し | 空の並びを返す（これまでの結果） |
| 新しい誤りの種類は足さない | 既存の `InconsistentRead` が「契約に反する並び」を指す | 理由ごとの種類を足す（公開の型が増える） |

`after` が最後の番号と同じときに、後ろを 1 回だけ読んで記録があれば誤りにする形は採らない。追記と重なると正しい台帳でも記録が見え、追記が続いていても読み終わる形を崩すため（Claude の読み）。後ろの記録が見えたときだけ最後の番号を読み直し、見えた番号より小さければ誤りにする形なら、正しい台帳を止めない。この段では入れず、台帳の ID を照らす 2 段目の計画で採るかを決める（#8234）。

## 呼び出し元と台帳の実装の条件（監査の指摘の直し。説明の文だけで、動きは変えない）

再適用の並びと番号の比較は同じ `last_ledger_seq` に頼る。最後の番号を古く返す台帳では、後ろの記録が落ちたまま `Ok` になり、比較も `Matched` になりうる（直す前は空になるまで読むので全部入り、比較は `LedgerBehind` で止まった）。次を `rest_from_ledger`・`last_ledger_seq`・`LedgerReapplyReport` の説明に足した。

- 台帳は主の保存先から読む。
- `Ok` は台帳の最後まで済んだことを示さない。
- 発行を再開する前に最後の番号を読み直して適用済みの番号と比べ、進んでいれば続きを読む。
- 実装の義務: 読みより前に `Ok` を返した追記の番号より小さい値を返さない。

## 試験

`crates/core/src/db_contract/tombstone_ledger.rs` の単体の 2 件（〔モック〕の台帳）。直す前の実装では 2 件とも不合格になることを確かめた。

`crates/db-tests` の偽の台帳に 2 形を足した（最後の番号を 1 件古く返す・記録の無い次の採番の値を返す）。2 形とも `AUDB-68/append-read-back` と `AUDB-68/ledger-ahead-resolves` で不合格になる。正しい形は合格する。追記の失敗の後だけ、または追記と重なる間だけ誤った番号を返す形は足していない（#8234 の残り）。

PostgreSQL の参照実装の 7 対象（`ledger_application_pg`・`ledger_backed_ops_pg`・`ledger_contract_pg`・`ledger_first_pg`・`ledger_multiprocess_pg`・`tombstone_ledger_pg`・`invitation_contract_pg`。`--ignored --test-threads=2`）は手元で 67 件が合格、不合格 0（対象はコミット `1d319bd91` に監査の指摘の直しを加えた内容。流した時点では未コミット）。

## 限界と残り

- 最後の番号を実際より小さく返す台帳では、その番号で終わり、後ろの記録は並びに入らない。実行時には見つけられない。いつも古く返す台帳は、公開の契約テストが落とす。
- 残り全部をメモリに持つことは変わらない。
- 台帳の実装が途中の記録を落とす形は、今までどおり分からない。
- 別の台帳を照らす仕組みは無い（2・3 段目。#8234）。

## 追記: 2a 台帳の側の ID（#8234 の 2 段目の前半）

**この段だけでは防ぐものは増えない。適用の DB は台帳の ID を登録も照合もしないので、別の台帳の並び・欠番の証拠・番号の比較は今までどおり受け付けられる。** 照らすのは 2b（DB への登録・照合・比較の理由）と 3 段目（記録を添えた操作と印の適用）。

利用者の決定は `D-2026-12-30-1` の (3)(g) と、`D-2026-12-30-6` の (3)(f)（2026-12-30 の答え 157）。下の型と関数の名前・読み直し・ID の照らし方の細部は Claude の案で、人の確認待ち。

### したこと

- `LedgerId`（16 バイト。`Debug` は値を出さない）・`LedgerHead`・`LedgerPage` を足した。
- `TombstoneLedger` の `last_ledger_seq` を `ledger_head` に替え、`read_ledger_records_after` は `LedgerPage` を返す。
- 台帳の実装の義務（説明の文）: ID と番号、ID と記録を、同じ保存先の 1 回の読みで返す。控えを返さない。ID は台帳を作るときに 1 回だけ作り、変えない。ID の無い台帳は `Err`。
- `LedgerReapplyBatch`・`LedgerGaps` が、読んだ台帳の ID を非公開の欄に持ち、読み取り口だけを出す。ページと最後の番号の読みで ID が違えば `InconsistentRead`。
- `rest_from_ledger` は、後ろの記録が見えたときだけ最後の番号を 1 回読み直し、ID が違うか見えた番号より小さければ `InconsistentRead`。終わりの番号は初めに読んだまま。
- `ledger_compare` は番号だけを使い、ID は照らさない。
- PostgreSQL の参照実装は `tombstone_ledger_identity` の表（1 行）に、適用のときの乱数の ID を入れる。適用し直しても変えない。

Claude の案（人の確認待ち）:

- 型・関数・表・列の名前。
- ID の保存場所の形を、台帳の側の 1 行の表にする（`D-2026-12-30-6` の (5)(b) で未決）。
- 後ろの記録が見えたときの読み直しと、ID の照らし方の細部。
- 別々の台帳と開き直しの表を、別の入口にする。

### 契約テストと、壊した形の前後

`AUDB-68/append-read-back` が追記の前後の ID を、共通の読みがページと先頭の ID の一致を見る。別々の台帳の ID は、台帳を 2 つ渡す `suite::distinct_ledgers`（`AUDB-68/distinct-ledger-ids`）で見る。1 つの台帳を返す factory では確かめられないので入口を分けた（Claude の案）。実装する側が `distinct_ledgers` を呼ばなければ、どの台帳も同じ ID の形は見つからない。

「前」は ID の確かめを `if false` にして外した状態、「後」は戻した状態。「前」「後」とも、偽の台帳の各形の不合格のケースを一時の試験（`tmp_id_forms`。確かめの後で消した）で表示した。

`cargo test --locked -p fandhe-auth-db-tests --test ledger_fake tmp_id -- --nocapture`

| 壊した形 | 前の不合格（台帳 5 件・別々の台帳 1 件） | 後の不合格 |
|---|---|---|
| 読むたびに違う ID | 0・0 | 5・0 |
| ページと最後の番号の読みで違う ID | 0・0 | 5・0 |
| 追記の後で ID が変わる | 0・0 | 1・0 |
| どの台帳も同じ ID | 0・0 | 0・1 |

正しい形と番号が飛ぶ形は `distinct_ledger_ids_fail_ids_not_kept_in_the_store` で合格する。

core の型は `cargo test --locked -p fandhe-auth-core --lib db_contract::tombstone_ledger::tests` で、ページの ID の確かめと読み直しを外すと 17 件中 3 件が不合格（`batch_rest_ends_at_the_first_read_last_seq`・`batch_rest_refuses_a_page_of_another_ledger`・`batch_rest_rereads_the_head_only_when_later_records_are_seen`）、戻すと 17 件が合格。

### 限界と残り（2a）

- DB は ID を照らさない（上の太字）。
- ID の行を消して参照実装の適用をやり直すと、別の ID になる。2b の照合が入れば、その台帳は拒まれる側になる。
- 台帳の保存先を ID ごと写した複製は、ID では分けられない。

### 監査の指摘の直し（低 1〜4）

`suite::distinct_ledgers` の factory に、1 つ目の台帳を開き直したハンドル（`reopened`）を足し、ケース `AUDB-68/reopened-ledger-keeps-id` で同じ ID であることを見る。2 つの台帳は、保存先のほかは同じ設定で作る（factory の説明）。この節の表の「別々の台帳 1 件」は直しの前の件数で、直しの後は 2 件。

`cargo test --locked -p fandhe-auth-db-tests --test ledger_fake tmp_handle -- --nocapture`（一時の試験で、確かめの後で消した）。「前」は開き直しの比較を `if false` にして外した状態。

| 壊した形 | 前の不合格 | 後の不合格 |
|---|---|---|
| ハンドルごとに乱数で決める | なし | `reopened-ledger-keeps-id` |
| 接続の設定から返す（2 つの台帳は同じ設定） | `distinct-ledger-ids` | `distinct-ledger-ids` |
| どの台帳も同じ ID | `distinct-ledger-ids` | `distinct-ledger-ids` |
| 正しい形 | なし | なし |

設定から返す形は、直しの前から別々の台帳の比較で落ちる。直しで変わったのは、設定を揃えるという factory の条件を説明に書いた点。

次の形は契約テストでは見つけられない。コードで確かめる。

- ID を起動時に控える。
- ID と記録（または番号）を別々の 2 回の読みで取る。
- 設定から返し、factory が 2 つの台帳に別の設定を渡す。
- ホスト名や DB 名などの接続先から ID を計算する。同じ接続先の中身が別の台帳に入れ替わっても ID が変わらず、2b の照合をすり抜ける。
- 同じプロセスの中だけで ID を覚えておく。起動し直すと ID が変わり、2b の照合が入れば止まる側になる。

PostgreSQL の参照実装の 7 対象（`ledger_application_pg`・`ledger_backed_ops_pg`・`ledger_contract_pg`・`ledger_first_pg`・`ledger_multiprocess_pg`・`tombstone_ledger_pg`・`invitation_contract_pg`。`--ignored --test-threads=2`）は手元で 67 件が合格、不合格 0（対象はコミット `90841c12b` に監査の指摘の直しを加えた内容。流した時点では未コミット）。

### 版の上げと差分検査（2026-12-30）

- 上げる前の差分検査（`cargo semver-checks --release-type minor`）: base `aff878530785b67db634f24db62675c752944cf1`、head `8f0cb7967ff8cfb5eb6adf25668eaaa32ce8f070`。`core` は 2 件（`trait_method_added` の `TombstoneLedger::ledger_head`、`trait_method_missing` の `last_ledger_seq`）で、どちらも意図した置き換え。`secret`・`client`・`plugin-oidc`・`db-tests` は 0 件。
- 検査に出ない破壊的変更: `read_ledger_records_after` の返り値が `LedgerPage` になった。`suite::distinct_ledgers` を足し、台帳の表の合格の条件を厳しくした。どれも `CHANGELOG.md` に書いた。
- 版を 0.0.22 から 0.0.23 に上げた（`D-2026-12-25-4` の (3)(j)。利用者の答えは番号 177）。
- 上げた後の差分検査: base は上と同じ、head `9aad155aa4a17a1d46a3933f96e92aaa55840efd`。結果は上げる前と同じで、`core` の意図した 2 件だけ。
- 同じ `9aad155aa` で、上の PostgreSQL の 7 対象を流し直した。67 件が合格、不合格 0。その後のコミットは、この文書だけを変える。
