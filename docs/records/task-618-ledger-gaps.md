# `TASK-618` 追記: 台帳の欠番を済みと数える操作（#8145）

`AUDB-70` の `D-2026-12-12-17` の追記の (4)（Claude の案と記録されている）に沿う。`AUDB-70` の確定でも充足の判定でもない（`ACPT-7`）。
[`task-618-ledger-mark.md`](./task-618-ledger-mark.md) の「残り」の「欠番を済みと数える操作（#8145）」の分で、呼び出しの結線は残り。

## 形

- 証拠の型: `LedgerGaps::from_ledger`（1 回読み、最後の記録より後の番号は含めない）。台帳の読み取りの契約違反は型では防げない。
- 限界: 使われなかった番号と失われた記録を区別できない。どの台帳から読んだかを持たない。
- 契約の操作: `LedgerApplicationStore::settle_ledger_gaps`（必須。義務は doc）。確かめた番号は進めない。担当と時刻は受け取らず残さない。
- 参照実装: 区分の列 `disposition`（`applied`・`gap`）。通常の操作・再適用・印は、区分が `applied` の行だけを「適用済み」と読む。`CREATE TABLE IF NOT EXISTS` なので、前の形の表が残る DB には当たらない。
- core は操作を呼ばない。`ledger_write_paths_scan` で呼び出し 0 件を見る。

## 「適用しない」記録の口を外した

この PR の前の版は、actor の規則を満たさない記録を「適用しない」と記録する `decline_ledger_entry` も足していた。使ってよい条件が決まる前にあると、台帳が先行している手掛かりを消せるので、契約・参照実装・契約テスト・偽の実装から外した（AI の監査の中の指摘）。追跡は #8184（前提 #7896）。

## 試験

- `ledger_application::cases` の 6 件: 後ろに記録が来るまで欠番にしない・未適用を越えない・後から来た記録を再適用と印で拒む（番号が欠番の手前で止まっている間と、番号が欠番を越えた後に来た記録の両方）・同じ番号の欠番の記録と再適用を同時に出す（`AUDB-70/settle-races-reapply`）・同じく印を同時に出す（`AUDB-70/settle-races-mark`）・確かめた番号を変えない。
- `ledger_backed::cases` の 4 件: 欠番の番号の記録を添えた passkey の削除と復旧の完了は `Err`（削除は、番号が欠番を越えた後と、手前に未適用の記録がある間の 2 通り。後の方では同じ番号の記録を含む再適用も拒み、passkey が残ることを見る）。同じ番号の欠番の記録と、削除（`AUDB-70/removal-races-settle`）・復旧の完了（`AUDB-70/recovery-races-settle`）を同時に出す。
- 同時に出すケースは、出す順を 2 通り（復旧の完了は欠番の位置 2 通りとの組で 4 通り）流し、勝つ側を決めない。成功は高々一方で、成功した側の効果があり、拒まれた側は、契約テストで読める範囲（2 つの番号・番号の行・対象の passkey・復旧の完了の可否・接続の状態）を変えない。実際の DB では重なりが確率的で、合格は重なりの証明にならない。
- 途中まで書いてから拒む形は、ぶつかる番号の前後に記録を置いて見る。残った番号の行は、後の適用が拒まれるか、番号が進むことで分かる。欠番の確定は、対象の番号が全部適用済みになった後にも、食い違いで拒むことを見る。
- 契約テストで見ない並びと時機: 適用済みの番号以下の欠番の記録と、末尾より後ろの新しい記録を 1 つの並びにし、新しい分だけ書いてから拒む再適用。欠番が適用済みの番号より後ろにある間の、削除と欠番の記録の同時。欠番と重なる番号が印のときの、再適用と欠番の記録の同時。
- 契約テストで見ないもの: 拒まれた操作が、接続と passkey 以外の状態（本人・署名鍵・セッション・通知・復旧コードの内訳）だけを書く形。欠番の操作が拒むときに任意の状態を書く形（番号しか受け取らない）。参照実装では削除の側の行の比較 `audb70_a_removal_recorded_at_a_settled_gap_is_refused` と、再適用の側の状態の表の比較 `audb70_settled_gaps_advance_the_number_and_refuse_late_records` が一部を見る。
- 復旧の完了が成功した後の復旧セッションの消費は、この表の準備では単独で確かめられない。`recovery_flow` の表の `AUDB-54/complete-retry-same-session`（成功の後の同じセッションでの完了が拒否される）と `AUDB-54/race-complete-same-session`（同時の完了の成功は 1 件）が見る（台帳の記録を添えない形）。
- PostgreSQL: 欠番どうし・欠番と記録を添えた削除の並行を足した。
- 契約テストは、台帳に適用すべき記録がある番号にも欠番の区分を残す。その番号より前からの再適用は、同じ保存先では `Err` になる（試験用の保存先が前提）。

2026-12-29 に手元で流した結果（`b881a922`。`main` は `3e33d45d` まで取り込み済みで、版を上げた後。〔仮想〕。確定に数えない・`ACPT-7`）。

- `cargo test --locked --no-fail-fast --workspace`: 合格 7886・不合格 0・ignored 418。
- `cargo test --locked --no-fail-fast -p fandhe-auth-adapter-pg --test ledger_application_pg --test ledger_backed_ops_pg --test ledger_contract_pg --test recovery_flow_pg --test ledger_first_pg -- --ignored --test-threads=2`: 計 50 件が合格。
- `make lint`、`make check` の中身 16 種、`make secret-scan`（指摘 0）、`make secret-expose` は終了コード 0。

## 落とす正しい形

欠番のケースは、台帳の読み取りから記録を隠す試験用の台帳（`Hidden`）で欠番を作る。自分の保存先の台帳と照らして「記録がある番号は欠番にしない」と拒む、より厳しい正しい実装も落とす。契約には番号を飛ばして追記する手段が無く、本当に飛び番のある台帳は作れない。

## 再適用は並びの中の飛びを越える（直していない）

`reapply_ledger_records` は、渡された並びの中の飛び番を、欠番の記録なしに越える（以前からの形）。#8145 の受け入れ条件「確定していない番号は済みにならない」とは合わない。越えない形にすると、次の文と当たる。

- `LedgerReapplyBatch` の「欠番を許すので、欠番と抜けは区別できない」（`D-2026-10-30-3`）。抜かさず渡すのは呼び出し元の義務。
- 欠番のある台帳では再適用だけでは末尾に届かなくなり、`AUDB-68/ledger-ahead-resolves`・#8144 の印を含む再適用・確かめた番号のケース（欠番があっても届く）が、欠番の操作の呼び出しを前提にする形に変わる。
- 確かめた番号のケース（`confirm.rs`）の前提「欠番があっても届く」と、PostgreSQL の試験の「並びの中の欠番では止まらない」が成り立たなくなる。
- その呼び出しの条件（`ORST-13` の固定の後）と結線は未決で、core は呼ばない。

扱いを決める人は利用者。追跡は #8190。

#8145 の受け入れ条件のうち、「適用しない」記録は #8184 に、再適用の経路の「確定していない番号は済みにならない」は #8190 に残る。この PR では #8145 を閉じない。

2026-12-29 の追記（#8190。上の文は記録した時点のもので、書き換えない。書いたのは Claude）:

- issue の「決定事項（2026-12-29）」（利用者の一括の答え。個々の問いへの答えではない）に従い、再適用の並びを台帳の読み取り（`LedgerReapplyBatch::from_ledger`・`rest_from_ledger`）からだけ作れる形にし、`new` を削除した。この決定は `D-2026-12-29-1` の (3)(b) に記録された。
- 正しく読んだ並びの欠番は、今までどおり越える（`D-2026-10-30-3` は変えない）。越えた番号は欠番と記録しないので、後から来た記録は適用できる。
- 残る限界: 台帳の実装が記録を落とせば分からない。別の台帳から作った並びを渡しても分からない。`TombstoneLedger` を自作して並びを作ることは型で防げない。別の台帳を照らす仕組みと、`rest_from_ledger` の終わりの上限は無い（#8234）。
  2026-12-30 の追記（上の文は記録した時点のもので、書き換えない）: `rest_from_ledger` は、初めに読んだ最後の番号で終える形になった（`D-2026-12-30-1` の (3)(g)。#8234 の 1 段目。`./t618-ledger-rest-end.md`）。
- 結線の条件は #2040 の本文に移した。
- core から再適用を呼ぶ経路は無い（`ledger_write_paths_scan` の `UNWIRED`。この扱いと名前は Claude の案で、人の確認待ち）。
- 版を上げる前の `cargo semver-checks --baseline-rev 9673e4f121b3538c1016e110777a9571e8d8c430 --release-type minor`（head は `main` のこの基準を取り込んだ `52b276cbc`）は、`fandhe-auth-core` の `inherent_method_missing`（`LedgerReapplyBatch::new`）の 1 件だけで、`secret`・`db-tests`・`client`・`plugin-oidc` は 0 件。版は 0.0.18 から 0.0.19 に上げた（0.0.18 は並行の PR #8225 が先に使った）。版を上げた後に同じコマンドを流し直し、結果は同じだった。`make api-diff` は `cargo-public-api` が無い環境のため流していない。
- 監査の指摘の直しの後に流し直した: 基準は `d506c29b24a6ba9cde6dcbb9f4455d0bb0c07d0e`（取り込み済みの `main`）、head は `3b3a55b9662823ad619d46ae8f2d837f28b50d91`（版の数字と対応表だけを基準の値に戻した一時のコミットで流した。push していない）。`fandhe-auth-core` の `inherent_method_missing`（`LedgerReapplyBatch::new`）の 1 件だけで、`secret`・`db-tests`・`client`・`plugin-oidc` は 0 件。この項を足したコミットは記録だけを変える。
- 独立の監査（AI による一次監査。安全の確定ではない）: この変更の分は高 0・中 0・低 4。低 3 件は直し、`rest_from_ledger` の終わりの上限は #8234 に入れた。以前からの中 1 件（別の台帳から作った並びを適用できる）は #8234 が追う。人のセキュリティレビュー（`TASK-83`）は未実施。
- PostgreSQL の試験（CI では流れない。同じ head で手元で流した）: `invitation_contract_pg` 14・`ledger_application_pg` 26・`ledger_backed_ops_pg` 16 が合格、失敗 0。

## 人の確認待ち

- 型・操作・ケース・偽の実装の名前。
- 「判定の結果か運用担当の記録を固定する前に呼ばない」（`ORST-13`）を欠番の側にも置いたこと。
- 呼ぶ前に欠番の番号を運用担当に見せる義務（Claude の案）。
- `settle_ledger_gaps` は誰が呼んだかを DB に残さない。欠番の操作を結線するときに監査に残すか（追跡: #8145）。
- 欠番の番号の記録が来たら `Err` にする義務。解き方は定めていない。
- 証拠の誤りを `StoreError` でなく `LedgerEvidenceError` にしたこと（契約側で `StoreError` の値を作らない走査に合わせた）。

## 残り

- 起動時と定期の比較からの呼び出し（#8145。比較の本体は #1560 で入り、欠番の操作は呼んでいない）、再適用の側の警報の規則（#2132）、並行・逆順の一式（#1563）、「適用しない」記録（#8184）、再適用の飛び（#8190）。

## 版の上げ（0.0.15 から 0.0.16）

- `cargo semver-checks -p <crate> --baseline-rev 3e33d45da666f038e751ec32ae6d8ae9e930eb5e --release-type minor` を流した。対象のコードは `b881a922e5210d6997bebe09f2a5f6db7f97f316` で、版の数字だけを基準の 0.0.15 に戻した一時の版で流した（`main` を取り込み直したので、取り込んだ版で流し直した。最初の結果は base `1e1a4f63`・head `03d4100b` で同じ 1 件）。
- `fandhe-auth-core` は `trait_method_added` の 1 件だけ（`LedgerApplicationStore::settle_ledger_gaps`。意図した変更で、`CHANGELOG.md` の「破壊的変更」「移行」に対応）。`db-tests`・`secret`・`client`・`plugin-oidc` は 0 件。
- この項を直したコミットは、この記録だけを変える。版を上げた後の `api-diff` は走る検査が 0 件で、その合格は互換を示さない。

2026-12-31 の追記（#8145。上の文は記録した時点のもので、書き換えない。書いたのは Claude）:

issue の 2026-12-31 の追記（番号 291。「推奨で進め、最後に利用者が確認する」扱いで、spec の決定 ID はまだ無い）に沿い、欠番を済みにする操作に、運用担当・見せた番号・監査の記録を必須にした。`AUDB-70`・`ORST-13`・`HAPR-3`・`AAUD-19`・`HOST-12` の確定でも充足の判定でもない（`ACPT-7`）。

- 型: `LedgerGapSettlement::new(gaps, 見せた台帳の ID, 見せた番号, 担当, 時刻)`。台帳の ID と番号（件数・順序）が欠番と一致するときだけ `Some`。`settle_ledger_gaps` はこの値だけを受ける。担当は `LedgerOperatorId` で、管理者（`Principal`）は含めない。名前を `confirm` にすると `attempt_gate_scan`（別の意味の動詞）と `free_text_judgement_scan`（再招待の人の確認の関数と同じ名前）に当たる。今回の口も人の確認の入口なので、走査の対象にするかは未決（下の「名前の記録」）。公開の作り口と `D-2026-12-11-5` の (3)(a)・(5)(c) の関係も人の確認待ち（追跡: #2040）。
- 契約: 上の「担当と時刻は受け取らず残さない」に代えて、次を実装の義務にした。

| 場面 | 扱い |
| --- | --- |
| 同じ欠番の 2 回目（別の担当を含む） | 番号の結果は同じ。記録は呼び出しごとに 1 件増え、前の記録は変えない |
| 同じ欠番を並行に 2 回、両方成功 | 記録は 2 件 |
| 区分の食い違い・台帳の ID の違い・未登録・競合で負けた側 | `Err` で、記録は 0 件 |
| 欠番が 0 件 | 台帳の ID を照らし、成功なら番号 0 件の記録を 1 件残す |
| 記録を書けない | `Err` で、区分・適用済みの番号・確かめた番号のどれも変えない |

- 監査の写し（`AuditStore`）には足さない。状態を変える操作の記録は操作と同じ単位で書くため。参照実装は表 `ledger_gap_settlements` に書き足すだけで、更新・削除の文は置かない。
- 契約テスト: `ledger_settlement::cases` の 3 件（`AUDB-70/settlement-is-recorded`・`settlement-record-failure-changes-nothing`・`refused-settlement-leaves-no-record`）と、壊した偽の実装 8 形。
- 型で防げない限界: `shown` に `gaps.numbers()` を写せば照合にならない。担当のバイト列が本当に人のものかは示せない。時刻は呼び出し元の値。同じ値を 2 回渡せる。判定の結果の固定の後に呼ぶことは呼び出し元の義務のまま。記録の書き換え・削除を防ぐ DB の権限の分離は組込み先の義務。拒否した呼び出しは記録しない。
- 代償: `settle_ledger_gaps` で欠番を済みにするたびに人の作業が要る。この守りが掛かるのはこの操作だけ。
- 限界: 再適用は、台帳を正しく読んだ並びの中の欠番を、担当の確認も監査の記録も無しに越える（`D-2026-10-30-3`・`D-2026-12-29-1` の (3)(b)）。番号 291 の前提「再適用が欠番で止まり」は今の動きと合わない。再適用の側にも人の確認か記録を求めるかは未決（決める人は利用者。追跡: #2040）。
- 限界: 監査の記録は業務の DB にあり、DB の復元で失われうる。成否不明（`StoreError::Unknown`）の `Err` では番号と記録の両方が残っていることがあり、呼び直すと記録は増える。
- 限界: 参照実装の表は、担当が空でないこと・台帳の ID の長さ・番号の列が `NULL` でないことだけを DB で検査する。番号が欠番だったかや時刻の範囲は DB では見ない（追跡: #2040）。
- 本体は呼ばない（`UNWIRED` のまま）。組込み先の運用のコマンドが呼ぶ。
- 残り: spec への記録、「適用しない」記録（#8184）、判定の結果の固定（`TASK-564`・`TASK-565`）、拒否の監査（#2040）。
- 確かめた結果（〔仮想〕。確定に数えない）: PostgreSQL の `function_privilege_pg`・`invitation_contract_pg`・`ledger_application_pg`・`ledger_backed_ops_pg`・`ledger_contract_pg`・`ledger_first_pg`・`type_roundtrip_pg`（`--ignored --test-threads=2`）は計 73 件が合格。独立の監査は流していない。
- `main`（`92e18b1da`）を取り込んだ後の手元の結果: workspace の全 package の試験（package に分けて流した）は不合格 0、`make lint`・`make secret-scan`・`make check` の各 target は終了コード 0。
- 版は上げていない。`cargo semver-checks -p <crate> --baseline-rev 92e18b1da1d37f0243a89b15312e5156df70b19c --release-type minor`（head `98dc33df1774fad8ae66430ffa99c87c193c511e`）は `core`・`secret`・`client`・`db-tests`・`plugin-oidc` とも 0 件。trait のメソッドの引数の型の変更は検出されないが、実際は破壊的変更。`make api-diff` は `cargo-public-api` が無い環境のため流していない。
- 名前の記録: 型の口を `confirm`、試験の補助の引数を生のバイト列にした版では、`attempt_gate_scan` の G1 と `free_text_judgement_scan` の R2b・R2c が当たった。走査の表と期待は変えず、口を `new`、補助の引数を番号にした。この口を人の確認の入口として走査の表に分類するかは、人が判断する。
- `main`（`109e53c0c`）を取り込んだ後の `cargo semver-checks`（同じ形、head `793c1884bb8586d15b49b5925915eca455852570`）は 5 crate とも 0 件。版は上げていない。
- `t718-mutations-fakes.md`・`t718-detect-storage.md` の件数には、今回の壊した形 8 つを足していない。
