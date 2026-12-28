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
