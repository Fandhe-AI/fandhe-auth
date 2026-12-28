# TASK-618: 台帳の印の記録

周期的に印を追記して台帳の番号を進めるための型と規則の記録（`AUDB-70`・`ORST-21`・`D-2026-10-17-57` の (3)）。
名前と形はすべて仮称で、Claude の案（人の確認待ち）。この記録は `AUDB-70` の充足や確定を示さない（`ACPT-7`・`CG-2`）。

## 1/8: 記録の種類と actor の規則（#1556）

- 種類 `LedgerEntryKind::Mark`、対象 `LedgerTarget::NoTarget`、構築子 `LedgerChange::automatic_mark()`。
- 印は空の記録で、番号の欄は足さない。これは記録者の読みで、利用者の決定の文ではない（`AUDB-70` の `D-2026-12-12-17` の (3)(a) に関する追記）。
- `accepts_actor` は印に自動の印だけを受ける。状態を変える種類は人の actor のまま（`AUDB-68`）。
- 拒否は `LedgerEntryError::AutomaticMarkRequired`。`write_ledger_first` に人の actor で印を渡すと、台帳も DB も呼ばない。
- 試験は `fandhe-auth-core` の単体と `tests/db_contract_*.rs`（`audb70_` で始まる試験と拒否の表）。

### 人の確認待ち

- 上の名前。
- 印を「対象なし」の列挙子で表すこと（`target()` の戻り値の型を変えないため）。
- 印に人の actor を拒むこと（`D-2026-10-17-57` の (3) の Claude の読み。安全側）。
- 誤りを `HumanActorRequired` と分けたこと。

### 残り

- 印の保存。PostgreSQL の参照実装と試験用の実装は、印の追記を `Unknown` で拒む（#1557）。PostgreSQL の参照実装は再適用も `Unknown` で拒む。→ 保存・追記・再適用は 2/8 で足した。
- 試験用の実装の再適用は印を拒まない（追記が拒まれるので、通常は印の記録が渡らない。#1558）。→ 2/8 で試験用の実装は印の追記と適用を受けるようになった。再適用に印の記録が渡ると、状態を変えずに適用済みと数える（拒まない）。印の再適用の契約と試験は #1558。→ 契約と基本のケースは 2/8 で足した。残る試験は #1558。
- 印の再適用の適用先（#1558）。→ 2/8 で、状態を変えず番号だけを記録する形にした。
- 番号の比較（#1559・#1560）。
- 検知できない窓（#1562）。
- 直前のクライアントの登録の記録の種類（#1590）。

## 2/8: 周期の追記の入口と設定（#1557）

- 設定 `AuthConfig` の `ledger_mark_interval`。初期値は 1 分（`AUDB-70`・`D-2026-10-17-25` の (2)）で、本番の開始から 3 か月の後に見直す。1 分を超える値と 0 は検査で拒む。
- 入口 `append_automatic_mark`（crate 内）。印を 1 件追記して番号を 1 つ使い、`apply_ledger_mark` で適用済みと記録する。
- 契約の操作 `LedgerApplicationStore::apply_ledger_mark`。適用済みの番号は続けて済んでいる所までしか進めず、未適用の記録も欠番も越えない。
- 再適用は、`accepts_actor` を満たす印を状態を変えず適用済みと数える。満たさない印は飛ばし、番号はその手前で止まる。
- 契約テストは `ledger_application::cases` に 5 件（`AUDB-70/` で始まる ID）を足して 8 件。本人の状態は trait から読めないので、番号と接続の一覧で確かめる。状態の表が変わらないことは PostgreSQL の試験だけが見る。
- PostgreSQL の参照実装は印を保存し、操作を実装した。対象の無い行は `target_id` が NULL。種類が印であることと対象なしの一致は制約で縛る。試験用の表は `CREATE TABLE IF NOT EXISTS` なので、前の形の表が残る DB には当たらない。
- 本体はタイマーを持たない。周期を回して入口を呼ぶのは組込み先の担当（`AUDB-70`・`ORST-21` の 2026-10-30 の追記）。入口の公開と本番の呼び出し元はまだ無い（#8146）。

### 人の確認待ち

- 名前（欄・入口・操作）。
- 周期の上限を初期値と同じ 1 分にしたこと（締める側だけを受ける。spec にあるのは初期値だけ）。
- 記録済みの番号と書き手の違いを `Err` にする義務と、再適用が記録済みの番号へ続けて進む義務を契約に足したこと。
- 済んだ番号の記録（番号と書き手）を消さない義務を `apply_ledger_mark` の契約に足したこと。
- 操作を必須（既定の実装なし）で足したこと。trait を実装する側には破壊的変更になる。契約側の走査 C2 の許可は増やしていない。

### 差分検査の記録（版の上げ）

- 版を `0.0.11` から `0.0.12` に上げた（手順は `task-717-version-bump.md`。`D-2026-12-25-4` の (3)(j)）。
- 上げる前に `cargo semver-checks -p <crate> --baseline-rev cc211c2d0d01b08a5b3c6e5c79e4f30fbd77f081 --release-type minor`（0.52.0）を、head `6c2b163df2a6fc4badef268dd78c5bb97fb53f78` で流した（作業ツリーの差分は試験側のコメント 2 行だけ）。
- `fandhe-auth-core` は `trait_method_added`（`LedgerApplicationStore::apply_ledger_mark`）の 1 件で、`CHANGELOG.md` の「破壊的変更」「移行」に対応する。`secret`・`db-tests`・`client`・`plugin-oidc` は 0 件。
- 2026-12-28 に main を取り込んだ後も、同じ指定で流し直した。base `37ea16bd9f17404af7dd1899783f7ff45abc366d`、head `8d69482dac55e9c1d55819986792507e9ac4c371`。結果は同じ（`fandhe-auth-core` の `trait_method_added` 1 件だけ。ほかの 4 crate は 0 件）。後の版の結果は PR #8144 の本文に置く。
- 版を上げた後の `api-diff` は走る検査が 0 件になり、その合格は互換を示さない。`cargo-public-api` による署名差分の補完は未実施。

### 残り

- 印の再適用の試験の残り（番号の単調さと、状態が変わる対象が 0 件の確かめ。#1558）。→ 3/8 で足した。
- 印の契約テストの残りと、並列の確定順の試験（#1563）。
- 最後に確かめた番号と比較（#1559・#1560）、検知できない窓（#1562）。
- 結果の分からない追記の読み直し（#2128）。
- 欠番があると適用済みの番号はその手前で止まる。欠番を済みと数える操作は #8145（規則は `AUDB-70` の `D-2026-12-12-17` の追記の (4)）。

## 3/8: 印の再適用の試験（#1558）

試験だけを足した。参照実装と本体の型は変えていない。

- `tombstone_ledger::cases` の `AUDB-70/mark-seq-increases`: 印と本人の停止が混ざる追記で、番号が毎回前より大きく、actor ごと読み返せること。欠番は許す。
- `ledger_application::cases` の `AUDB-70/reapply-marks-changes-nothing`: 先に未適用の印 1 件を `apply_ledger_mark` で適用し、続けて印だけの並び・同じ並びの 2 回目・古い並び・手前からの並びを再適用して、接続の一覧が変わらず、適用済みの番号が減る件数が 0 件であること。最後に適用済みの印を `apply_ledger_mark` でもう 1 回渡す。
- `crates/db-tests/tests/ledger_fake.rs`: 壊した形を 6 つ足し、狙ったケースで不合格になることを確かめる。
- `ledger_application_pg` の `audb70_reapplying_marks_changes_no_target`: 本人・資格情報・署名鍵・接続の状態の行を印の前後で比べ、対称差が 0 件であること。通知・登録などの表は行数だけを見る。状態を変える記録を陽性対照にする。

見ない範囲: 契約テストは trait から読める接続の状態と番号だけを見る。本人・資格情報・鍵の状態は PostgreSQL の試験だけが見る。並行の適用と再適用は見ない（#1563）。

### 検証

`--ignored` の 2 本は Docker が要り CI では流れない。手元で `--test-threads=2` で流し、`ledger_application_pg` は 17 件、`ledger_contract_pg` は 1 件が通った。並列の既定値では容器の起動の失敗（`StartFailed`）が 6 件出た。

2026-12-28 に手元で流した結果: `make lint`・`make test`（7599 件合格・不合格 0・`#[ignore]` 390 件）・`make check`・`make secret-scan` は終了コード 0。`api-diff` は道具（`cargo-public-api`）が無く未実施。版は上げていない（公開の型と関数の署名は変えていない）。

レビューの指摘で、未適用の印の初回の適用の後も接続の状態を確かめる形にした。直した後は `make lint`・`make check`・`cargo test -p fandhe-auth-db-tests`・`ledger_contract_pg`（`--ignored`）を流して通った。`make test` の全体は流し直していない。

### 人の確認待ち

- ケースの ID・関数名・偽の実装の名前。

### 残り

- 印の適用と再適用の並行・逆順の確定と、印の契約テストの一式（#1563）。
- 最後に確かめた番号と比較（#1559・#1560）、復元の検知の試験と検知できない窓（#1561・#1562）。
- 欠番を済みと数える操作（#8145）、印を追記する入口の公開（#8146）。
- 印に限らない再適用の 2 回連続・同時（#1552）。

## 4/8: 最後に確かめた番号（#1559）

DB の側に番号を 2 つ持つ（`AUDB-70`）。適用済みの番号は DB の更新と同じトランザクションで進み、確かめた番号は台帳の番号と一致したときだけ進む。

- `LedgerApplicationStore::confirmed_ledger_seq`: 読み取り。未確認は `None`。
- `LedgerApplicationStore::advance_confirmed_ledger_seq(last)`: `last` は呼び出し元が台帳から読んだ最後の番号。適用済みの番号を続けて済んでいる所まで進め、`last` と等しいときだけ確かめた番号を進める。戻り値は `LedgerSeqMatch`（今回一致した `Matched` か、`Unmatched` と操作の後の確かめた番号）。
- PostgreSQL の参照実装は `ledger_application_state.confirmed_seq`（0 は未確認）と、確かめた番号が適用済みの番号を越えない制約。
- 契約テストは `ledger_application::cases` に `AUDB-70/confirm-when-equal`・`confirm-refuses-difference`・`apply-keeps-confirmed` を足した。`TASK-617` 5/8（#8170）の 1 件と合わせて 13 件。偽の実装の壊した形を 9 つ足した。

見ない範囲: 台帳の読み取りから判定までの流れ・発行の停止・処理中の猶予（#1560）。この段は発行や認可の経路につながらない。並行・逆順の一式（#1563。PostgreSQL の試験は印の適用との並行の基本の形だけ）。実際の DB の復元は流していない。

### 人の確認待ち

- 名前（操作・列・ケースの ID）。HOST-26 の走査の検証の動詞（`confirm`）で始まる名前は避けた。走査の表は変えていない。
- 適用済みの番号が `last` を越えているときも進めないこと（`AUDB-70` の「一致したときだけ」の字句に合わせた）。書き込みが続くと一致しにくいので、読み直しと猶予の扱いは #1560 に引き継ぐ。
- 確かめる操作が適用済みの番号も追い付かせること、`CHECK` の制約、2 つを必須の操作にしたこと。

### 差分検査の記録（版の上げ）

- 版を `0.0.12` から `0.0.13` に上げた。#8159（open）も `0.0.13` を使うので、先にマージされた側に合わせて上げ直しが要る。
- `cargo semver-checks -p <crate> --baseline-rev cf0cc6d3b3bc01d1481547166dd50e9a2aed5274 --release-type minor`（0.52.0）を流した。版を上げる前は `core`・`db-tests`・`adapter-pg`（head はコミット前の作業ツリー）、版を上げた後は `secret`・`client`・`plugin-oidc`・`core`（中身は `b39307443cdf77e8f4e0a584a322cc984a2efb61` のコードと同じ）。
- `core` は `trait_method_added`（上の 2 操作）の 1 件（上げる前後とも）。ほかの crate は 0 件。
- レビューの指摘で `advance_confirmed_ledger_seq` の戻り値を `LedgerSeqMatch` に変えた後、同じ baseline で `core` を流し直した。`trait_method_added`（上の 2 操作）の 1 件だけ（中身はこの変更のコミット前の作業ツリー）。ほかの crate は流し直していない。
- 2026-12-28 に、コミット済みのコードと現在の base で流し直した（上の 2 項の baseline と作業ツリーの結果に代わる、今の比較）。base `8520950faa396b95881d6b56e5bcf51660035fcc`、head `2b3ae03a7ec8c01c8809503ce39d72cd091ef21e`（作業ツリーの差分なし。これより後のコミットはこの記録だけを変える）。同じ指定（0.52.0）で `core`・`db-tests`・`adapter-pg`・`secret`・`client`・`plugin-oidc` を流した。`core` は `trait_method_added` の 1 件（`LedgerApplicationStore::confirmed_ledger_seq` と `advance_confirmed_ledger_seq`）だけで、`CHANGELOG.md` の「破壊的変更」「移行」に対応する。ほかの 5 crate は 0 件。`LedgerSeqMatch` と契約テストのケースの追加は検査の項目に出ない。
- 2026-12-28 追記: 上の項の「これより後のコミットはこの記録だけを変える」は、その後のコミットで事実と違う。今の比較は次の項（base `dd6fccd5`・head `324fb49b`）が代わる。
- 2026-12-28 に main（#8159・#8168・#8170 ほか）を取り込み、版が base と同じ `0.0.13` のまま流し直した。base `dd6fccd56f87baf3943f8d39dbf3788785ab75d3`、head `324fb49be7d2c08948e0003eb565328068df1c16`。同じ指定（0.52.0）で `core`・`db-tests`・`secret`・`client`・`plugin-oidc` を流し、`core` の `trait_method_added` の 1 件（上の 2 操作）だけ、ほかの 4 crate は 0 件。その後に版を `0.0.14` に上げた（`0.0.13` は #8159 が使った）。版を上げた後の結果は PR の本文に置く。
- 2026-12-28 追記（いまの比較。上の各項に代わる）: 版を `0.0.14` に上げた後、main を取り込んで流し直した。base `e676cf4dfe8528a5ad2e94adb6b69c196f87192f`、head `de0b18c0cc0b7cbeef2bef58e3c04035b18dc59a`（作業ツリーの差分なし）。同じ指定（0.52.0）で `core`・`db-tests`・`secret`・`client`・`plugin-oidc` を流し、`core` の `trait_method_added` の 1 件（`LedgerApplicationStore::confirmed_ledger_seq` と `advance_confirmed_ledger_seq`。`CHANGELOG.md` の「破壊的変更」「移行」に対応する）だけ、ほかの 4 crate は 0 件。この項を足したコミットは `docs/records/` だけを変え、`crates/`・`Cargo.toml` は `de0b18c0` と同じ。
- 2026-12-28 追記（いまの比較。上の項に代わる）: main（`4732388b`。#8178）を取り込んだだけの版で流し直した。base `4732388b0107a96605bd620f0f1ce4fed48f51da`、head `c143b515fd9d386b8d8cbf713de5e7e4d147cd9d`。結果は上の項と同じ（`core` の `trait_method_added` の 1 件だけ、ほかの 4 crate は 0 件）。この項を足したコミットは `docs/records/` だけを変える。
- `make api-diff` は道具（`cargo-public-api`）が無く未実施。版を上げた後の合格は互換を示さない。

### 残り

- #1560 の呼び出し元は、`advance_confirmed_ledger_seq(last)` の戻り値が `Matched` でなければ今回は確かめられていないと扱う。`Unmatched` の `confirmed` が `last` と等しくても過去の一致で、今回の一致ではない。差の向きも示さないので、台帳の最後の番号と適用済みの番号を読み直して照合する。
- 比較と停止（#1560）、復元の検知の試験（#1561）、検知できない窓（#1562）。印の周期の内のバックアップや、番号の表を含まない一部の表だけの復元は、この番号でも見つからない。
- 欠番があると適用済みの番号が止まり、確かめた番号も進まない（止まる側。#8145）。
- 並行・逆順の一式（#1563）、印を追記する入口の公開（#8146）。
- この記録は `AUDB-70`・`ORST-21` の充足や確定を示さない（`ACPT-7`・`CG-2`）。


### AI の監査の指摘と直し（PR #8171）

高 0・中 1・低 3。直した内容は次のとおり。人のレビューではない（`CG-2`）。

- 中: 記録を添えた通常の操作が確かめた番号も進める実装を、契約の文も試験も止めていなかった。契約の文に「進めるのは `advance_confirmed_ledger_seq` だけ」を足し、PostgreSQL の試験 `removal_and_recovery_keep_the_confirmed_number` を足し、契約テストの表 `ledger_backed::cases` を足した（下の節。#8174）。
- 低: 渡す番号の読み方（呼ぶたびに読み直す・`Matched` の意味・台帳が空の扱い）と、番号の一致は中身の一致を示さない限界を、契約の文に足した。
- 低: 確かめる操作が未適用の記録を越えて適用済みの番号を進める形を直接見ていなかった。`confirm-refuses-difference` に確認を足し、偽の実装の壊した形を足した。

再監査は高 0・中 1・低 3（AI の監査）。中は上の義務を契約テストで見ていなかった点で、下の表を足した。低の扱いとして、`confirm.rs` に同じ番号で呼び直す理由の 1 行を足し、この節と `CHANGELOG.md` を実態に合わせた。

2026-12-28 追記: 表 `ledger_backed` の再監査は高 0・中 2（この PR の分）・低 5 で、ほかに以前からの中が 1 件（AI の監査）。直した内容は次のとおり。

- 中: 成功のケースが未適用 0 件から始まるため、記録の番号へ飛ぶ実装が合格していた。削除と復旧に、手前に未適用の記録を残すケースを足した。
- 中: 拒否で済みの番号の行だけを残す実装が合格していた。拒否の後に台帳の末尾の番号で確かめる操作を呼び、`Unmatched` と 2 つの番号の不変を見る。
- 以前からの中の一部: 成功の後に、記録を添えない同じ passkey の削除が拒否されることを見る（失効済みへの 2 回目の扱いは契約の仮置き）。
- 低: 型の一覧に `Seeded` を足した。`RecoveryFlowSeed` の doc に、入れた passkey が失効から見えることを書いた。この記録の件数と、古い記述を直した。

確認の監査（AI の監査）は、この PR の分が高 0・中 0・低 2（入口の文書の「見ない」の漏れと、PR の本文の更新）。以前からの中（途中の失敗・セッションの失効・記録を添えた失効済みの passkey の削除を契約テストが見ない）は #8176 で追う。

### 契約テストの表 `ledger_backed`（#8174）

- 入口は `suite::ledger_backed`。境界は `TombstoneLedger`・`LedgerApplicationStore`・`RevocationStore`・`RecoveryFlowStore`・`RecoveryFlowSeed`。新しい準備・読み返しの trait は足していない。既存の入口の境界は変えていない。
- 8 件: passkey の削除と復旧の完了のそれぞれで、手前の未適用の記録を越えない（`AUDB-68/…-stops-before-unapplied`）・確かめた番号が変わらない（`AUDB-70/…-keeps-confirmed`）・適用済みの番号が続けて済んでいる所まで進む（`AUDB-68/…-advances-applied`）・拒否した操作で両方の番号が変わらない（`AUDB-68/refused-…-keeps-numbers`。復旧の側の拒否の条件は `ORST-16`）。
- 確かめた番号の出発点は、表を流す前の値（ケースごとに新しい保存先なら未確認）と、確かめた直後の値。保存先を使い回すと未確認の出発点は流れない。
- 固定している条件: 本人 1 人に passkey 2 件、削除は残すセッションなしで 1 件、復旧は全件の記録、直列、失敗の注入なし、記録は台帳から読み戻したもの。手前の未適用の記録は、無関係な passkey の削除 1 件。
- 成功の 2 件（`…-advances-applied`）は、対象の passkey が失効していることも見る。
- 落とさない形: 続けて済んでいる所まで進める・欠番を越えない実装、番号を持つ行や表の形が違う実装、通常でない ID を追記の前に拒む台帳（台帳に載る ID は NUL を含めない）。
- 見ないもの: 番号を 2 つ以上飛ばして採る台帳で番号を進めない実装、並行、途中の失敗と成否不明、セッションの失効、記録を添えた失効済みの passkey の削除。途中の失敗・セッションの失効・記録を添えた失効済みの passkey の削除は #8176 で追う。
- 偽の実装の壊した形 16 個は、狙った 1 件だけで不合格になる。PostgreSQL の参照実装はケースごとに別のデータベースで 8 件とも通る。番号を進める SQL を一時的に壊すと、確かめた番号も進める形では `keeps-confirmed` の 2 件が、記録の番号へ飛ぶ形では `stops-before-unapplied` の 2 件が不合格になった（〔仮想〕。`ACPT-7`）。

### #1560 へ引き継ぐ点

- `Matched` だけで発行を再開しない。
- 一度見つけた差は、判定か運用担当の記録が済むまで残す。処理中の差が DB の確定だけで一致した場合は戻してよい（`ORST-13`）。
- 台帳の最後の番号が、適用済みの番号か確かめた番号より小さいときは、台帳の側の異常として止める。
- `Err`・`Unmatched`・台帳が空のときに、比較を飛ばして進まない。


## 追記: 欠番と適用しない記録（#8145）

`AUDB-70` の `D-2026-12-12-17` の追記の (4)（Claude の案と記録されている）に沿う。`AUDB-70` の確定でも充足の判定でもない（`ACPT-7`）。
上の「残り」の「欠番を済みと数える操作（#8145）」は、この追記で操作を足した（呼び出しの結線は残り）。

### 形

- 証拠の型: `LedgerGaps::from_ledger`（1 回読み、最後の記録より後の番号は含めない）と `DeclinedLedgerEntry::from_ledger`（番号を読み直し、適用すべき記録なら `None`）。台帳の読み取りの契約違反は型では防げない。
- 契約の操作: `LedgerApplicationStore::settle_ledger_gaps`・`decline_ledger_entry`（必須。義務は doc）。
- 参照実装: 区分の列 `disposition`（`applied`・`gap`・`declined`）と担当・時刻の列。適用は区分が `applied` の行だけを「適用済み」と読む。`CREATE TABLE IF NOT EXISTS` なので、前の形の表が残る DB には当たらない。
- 契約テストは、台帳に適用すべき記録がある番号にも欠番・「適用しない」の区分を残す。その番号より前からの再適用は、同じ保存先では `Err` になる（試験用の保存先が前提）。
- core は 2 操作を呼ばない。`ledger_write_paths_scan` で呼び出し 0 件を見る。

### 人の確認待ち

- 型・操作・ケース・偽の実装の名前。
- 「適用しない」に運用担当の ID を必須にしたこと。認証済みの人であることは型で示せず、呼び出し元の義務。
- 欠番の側にも「判定の結果か運用担当の記録を固定する前に呼ばない」（`ORST-13`）を置いたこと。
- 欠番・「適用しない」の番号に適用すべき記録が来たら `Err` にする義務。解き方は定めていない。
- 証拠の誤りを `StoreError` でなく `LedgerEvidenceError` にしたこと（契約側で `StoreError` の値を作らない走査に合わせた）。
- 「適用しない」を使ってよい条件と、止まった状態を誰がどう解くか（#7896。未決）。

### 残り

- 起動時と定期の比較からの呼び出し（#1559・#1560）、再適用の側の警報の規則（#2132）、並行・逆順の一式（#1563）。
- 独立のセキュリティ監査は、この段では流していない（実装した Agent の自己点検だけ）。


### 検証

2026-12-28 に手元で流した結果。

- `make lint`・`make test`（7628 件合格・不合格 0・`#[ignore]` 394 件）・`make check`・`make secret-scan` は終了コード 0。
- `--ignored` の `ledger_application_pg`（20 件）・`ledger_backed_ops_pg`（11 件）・`ledger_contract_pg`（1 件）・`ledger_multiprocess_pg`（3 件）は `--test-threads=2` で通った。版を上げる前に流した。
- `make api-diff`・`make lib-api` は道具（`cargo-public-api`）が無く未実施。
- `cargo semver-checks --release-type minor`（base `cf0cc6d3b3bc01d1481547166dd50e9a2aed5274`、head はコミット前の作業ツリー。版を上げる前後で同じ）は、`fandhe-auth-core` の `trait_method_added` の 2 操作だけ。`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件（版を上げた後に流した。版を上げる前は `core`・`db-tests` だけを流した）。
- 版は `0.0.13` から `0.0.14` へ上げた。上げ先は人の確認を経ていない。先にマージされた #8159 が `0.0.13` へ上げたので、`main` を取り込んで上げ直した。
- 上げ直す前に、`main` を取り込んだ head `80a127be42d965dac3581ef32ca85d38b4d9dc89`・base `c450ac18c18dbdd9c38d8ffcb10a2c39dba3da98` で同じ指定を流し直した。`core`・`db-tests`・`secret`・`client`・`plugin-oidc` の結果は上の項と同じ。
- `main` の取り込みの後に同じ指定で流し直した（base `e676cf4dfe8528a5ad2e94adb6b69c196f87192f`、head `1e0d9dc3e6f612c4edd9e91ed52aef8594831c66`。作業ツリーの差分なし）。`fandhe-auth-core` は `trait_method_added`（`settle_ledger_gaps`・`decline_ledger_entry`）だけで、`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件。上の 2 項の結果より、この項が新しい。
- 2026-12-28 追記（いまの比較。上の各項に代わる）: `main`（`5142c3a2`。#8171。版は `0.0.14`）を取り込んだ。base `5142c3a2a6e25bd29ab8c359bc94f7b88f478996`、head `2d4b2d3b76cad326af93cc3d04b07e5bc89fdc55`（版が base と同じ状態）で `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor` を流し、`fandhe-auth-core` の `trait_method_added`（`settle_ledger_gaps`・`decline_ledger_entry`）だけ、`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件だった。
- その後、版を `0.0.14` から `0.0.15` へ上げた。上げ先は人の確認を経ていない。上げた後の head `c22943e88ed85cf27f3259b433984fe3e48bb669`・同じ base・同じ指定でも結果は同じ。この追記を足すコミットは `docs/records/` だけを変える。`make api-diff` は道具（`cargo-public-api`）が無く未実施で、版を上げた後の合格は互換を示さない。
- 取り込みで `ledger_application` は 18 件（4/8 の 13 件に 5 件を足した）になった。版を上げた後の `make test` は 7734 件合格・不合格 0・`#[ignore]` 403 件。`--ignored` の `ledger_application_pg`（23 件）・`ledger_backed_ops_pg`（15 件）・`ledger_contract_pg`（1 件）・`ledger_multiprocess_pg`（3 件）は版を上げる前に `--test-threads=2` で通った。
- 残り: `settle_ledger_gaps`・`decline_ledger_entry` が確かめた番号を進めないことは、契約テストでは見ていない（契約の文は、進めるのは `advance_confirmed_ledger_seq` だけとしている）。
- 2026-12-28 追記（版の比較はこの項が上の各項に代わる）: `main`（`92bb3f42`。#8120。版は `0.0.15`）を取り込んだ。base `92bb3f422b4b56729fc79b5660c525d468c992ee`、head `6d7efeeefa615a19b9ddd166dda4ea2ae7b97b42`（版が base と同じ状態）で同じ指定を流し、`fandhe-auth-core` の `trait_method_added`（`settle_ledger_gaps`・`decline_ledger_entry`）だけ、`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件だった。版を `0.0.15` から `0.0.16` へ上げた（上げ先は人の確認を経ていない）。上げた後の head `756f11df6cddad2d40fe9c7c0892c2a39869fdb4`・同じ base・同じ指定でも結果は同じ。この追記を足すコミットは `docs/records/` だけを変える。`make api-diff` は道具（`cargo-public-api`）が無く未実施で、版を上げた後の合格は互換を示さない。
- 同じ取り込みの後: `make lint`・`make check`・`make test`（7765 件合格・不合格 0・`#[ignore]` 409 件）は終了コード 0。`--ignored` の `ledger_application_pg`（23 件）・`ledger_backed_ops_pg`（15 件）・`ledger_contract_pg`（1 件）は通った。`ledger_multiprocess_pg` はこの回は流していない。
- 2026-12-28 追記（版の比較と試験はこの項が上の各項に代わる）: `main`（`9f84c02e`。#8191。版は `0.0.15`）を取り込んだ。base `9f84c02ee713ea2bd044d19a30bba569ddba5e3e`、head `1d4cad89eb61bc452c0220d5e8a1eb1961116091`（版は `0.0.16`。作業ツリーの差分なし）で `cargo semver-checks -p <crate> --baseline-rev <base> --release-type minor`（0.52.0）を流した。`fandhe-auth-core` は `trait_method_added`（`settle_ledger_gaps`・`decline_ledger_entry`）の 2 件だけで `CHANGELOG.md` の「破壊的変更」に対応し、`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件だった。この追記を足すコミットは `docs/records/` だけを変え、記録した head から `crates/`・`Cargo.toml`・`Cargo.lock` を変えていない。同じ head で `make lint`・`make check`・`make test`（7769 件合格・不合格 0・`#[ignore]` 409 件）は終了コード 0。`--ignored` の PostgreSQL の試験は流していない。版を上げた後の `api-diff` の合格は互換を示さない。
