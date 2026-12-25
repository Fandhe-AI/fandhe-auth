# TASK-219 再認証が失効の通知を出さないことの確認（4/8。#1117）

対象は `SESS-12` の (3)。関連は `RVPG-5`・`CLM-14`・`CLM-37`・`AUDB-62`・`AUDB-6`。spec の本文は写さない。
この記録は事実の整理で、判定・「確定」への変更は人が行う（`ACPT-7`）。

## 1. 確かめた範囲

契約ケース表 `session_renewal_notice_cases`（`crates/db-tests`。名前は仮称）。

| ケース | 内容 |
| --- | --- |
| `SESS-12/renew-adds-no-notice` | 1 つのセッションで値の入れ替えを 100 回続ける（回数は試験の値） |
| `SESS-12/rejected-renew-adds-no-notice` | 使い終えた旧い値・未知の値・期限ちょうど・他の行と重なるハッシュで拒否させる。陽性対照の後に、失効済みの値でも拒否させる（記録と通知が積み直されないことを見る） |

- 測ったもの: 送出に回る通知（送信者として貸出が `None` になるまで取り出した件数）、失効の記録、セッション宛ての通知、失効時刻、refresh の系列の失効。いずれも増えないことを見る。
- 陽性対照: 同じセッションを `revoke_session_with_notice` で失効させ、同じ数え方で通知が 1 件以上になることを見る。通知の宛先と系列は先に置く。
- 実行: `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_notice_fake`（〔モック〕。壊した実装が不合格になることの確認）。
- 実行: `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored`（試験専用の PostgreSQL の参照実装）。
- どちらも成功した。参照実装と偽の実装の合格は、組込み先の合格に数えない。

## 2. 未検証

- 変更のフィードの項目: core に項目を読む型も操作も無く、参照実装に表も無いので、0 件を測っていない。追跡先は `TASK-396`・`TASK-398` と、受け口の側で数える `TASK-377`。
- `logout_token` の実際の送出: 保存先と送出を結ぶ本番の経路が無い。言えるのは、元になる送信待ちの通知が 0 件までである。追跡先は `TASK-377`。
- 記録の種別（`reauth_ok`）、同時実行、途中失敗は見ていない。
- 入口 `reauthenticate_session` は本番の経路に結線していない。呼ぶ操作が値の入れ替え 1 回だけであることは、既存の単体試験 `both_triggers_renew_without_a_new_session` が見る。

## 3. `CLM-14` との整合（記録者の読み）

- 通知が出ないことは、再認証の後も同じ `sid` を使い続けることの前提になる。
- 系譜 ID が入れ替えで変わらないことは、`session_renewal_cases`（2/8）が見る。
- `sid` の導出（`derive_sid`）の入力は、用途の語・系譜 ID・クライアントの識別子で、セッション値を含まない（コードの読み）。
- 未検証: セッションの系譜 ID を `sid` の導出へ渡す結線と、再認証の前後の `sid` の一致（`TASK-336`）。

## 4. `CLM-37` との整合（記録者の読み）

- 0 件と言うのは、セッションを引き継ぐ経路だけである。入れ替えがスコープを変えないことは `session_renewal_cases`（2/8）が見る。
- 復旧セッションの再認証の拒否はまだ無い（#1119）。それまで本番の経路に結線しない扱いは変えない。
- 復旧の後の新しいログインで旧いセッションを終わらせて出る通知は、失効によるもので `SESS-10` の側である。この 0 件に含めない。

## 5. ステータス

`SESS-12`・`CLM-14`・`CLM-37`・`RVPG-5` のステータスは、この段では変えていない。変更は人が行う。

---

# TASK-219 再認証の完了の記録を値の入れ替えと同じ単位で残す（5/8。#1118）

上の 1〜5 節は 4/8 の時点の記録で、書き換えない（2 節の「記録の種別（`reauth_ok`）」と途中失敗は、この節が扱う範囲だけが変わる）。
実行したものは〔モック〕と試験専用の参照実装で、`SESS-12`・`AAUD-36`・`HOST-11` を満たした・確定したことにはならない（`ACPT-7`）。

## 6. 入れたもの

- `ChangeKind::Reauthentication`（仮称）を足し、入口 `reauthenticate_session` が `renew_session_value` に 1 件渡す。監査の種類 `reauth_ok` に当たる記録で、失効でも発行でもない。
- 契約テスト `session_renewal_record_cases`（2 件）: 成功 1 回につき再認証の記録が 1 件で失効・発行が 0 件、拒否では再認証の記録が 0 件。
- 参照実装: 再認証の記録がちょうど 1 件で失効を含まない入れ替えだけを受ける。

## 7. 確かめた範囲

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_record_fake --test contract_domains`（〔モック〕。壊した実装が不合格になること）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg --test session_renewal_record_pg -- --ignored`（試験専用の PostgreSQL）。行と記録の `xmin` の一致、記録の INSERT の前後の失敗の注入（各 20 回。試験の条件）で入れ替えも残らないことを見る。
- 成功した。参照実装と偽の実装の合格は、組込み先の合格に数えない。

## 8. 限界と未決

- 公開の契約表は「同じ単位で書くこと」を直接は判定できない。途中の失敗の確認は参照実装の試験だけが持つ。
- 未決（決める人は利用者）: 監査の記録を `Recorded` と `AuditEvent` のどちらで満たすか（`TASK-480` の発行の記録の未決 (c)）。`TASK-480` の先例に倣い `Recorded` で進めた。種別の名前も仮称。
- 範囲外: `AuditEventKind` への `reauth_ok` の追加と監査の項目（`TASK-487`）、`record_passkey_reauthentication` の記録の種別（`Issuance` の仮置きのまま。追跡先は未定で、決める人は利用者）、復旧セッションの拒否（#1119）、行・通知・監査の前後の件数をまとめる試験（#1120）。

---

# TASK-219 復旧で入ったセッションの再認証を拒む（6/8。#1119）

上の 1〜8 節は 4/8・5/8 の時点の記録で、書き換えない（2・4・8 節の「結線しない」「復旧セッションの拒否はまだ無い」は、この節が扱う範囲だけが変わる）。
実行したものは〔モック〕で、`SESS-12`・`LIFE-29` を満たした・確定したことにはならない（`ACPT-7`）。

## 9. 入れたもの

- 保存先の契約の `renew_session_value` と `record_session_reauthentication` は、保存済みのスコープが `Standard` の行だけを書く。
  条件は書き込みと同じ操作の中で判定し、core の入口は先に読まない（`AUDB-2`）。
- 復旧のスコープ・未保存・該当なしは区別せず `Rejection::Expired`（入口では `Invalid`。`THRT-25`）で、何も書かない。呼び出し側は新しいログインを求める（`SESS-12` の (6)）。
- `record_session_reauthentication` にも同じ条件を置いたのは、実装側の読み（厳しい側）である。
- 契約の条件は、PR の AI レビューの指摘（保存先の契約だけでは復旧セッションを拒めない）を受けて足した。利用者の決定ではなく、形は人の確認待ちである。
- 公開の trait の署名は変えていないが、実装に求める振る舞いは変わる。スコープを見ない実装は契約テストで不合格になる。
- 参照実装（`adapter-pg`）の 2 文に `scope = 'standard'` を足した。契約テストは、復旧と未保存の行の拒否を
  `AUDB-49/scope-once-not-widened` と `SESS-12/renew-dead-changes-nothing` で見る。ケースの数は変えていない。

## 10. 確かめた範囲

- `cargo test --workspace --locked`（〔モック〕）。
- 陰性対照: スコープを見ない偽の保存先（`session_renewal_fake`・`session_reauth_fake` の変異）は、該当のケースが不合格になる。
  復旧のスコープを通常と読む core の模擬の保存先では、拒否の検査が違反になる。
- 参照実装の `--ignored` の試験のうち、再認証・値の入れ替え・ダンプの走査に関わるもの（`session_contract_pg`・`session_insert_pg`・
  `session_renewal_record_pg`・`session_renewal_tokens_pg`・`profile_ops_pg`・`session_dump_scan_pg`・`storage_dump_pg`・
  `db_dump_surface_pg`・`token_contract_pg`・`auth_code_contract_pg`。PostgreSQL の範囲）。
- `make lint`・`make build`・`make test`・`make check` が成功した。
- 呼び出し側は先に `assign_session_scope` で `Standard` を保存する必要がある（ログインの完了の入口は保存しない）。

## 11. 未検証

- `acr` の実際の発行（`TASK-341`）。見たのはスコープが復旧のままであることまで。
- 再認証・新しいログインの前後の `sid`（`TASK-336`）、自社 RP の step-up の拒否（`CLM-37`）、HTTP の経路（`TASK-194`）。
- `adapter-pg` の `--ignored` の試験の全体（上に挙げたもの以外は流していない）。組込み先の実装。

## 12. 未決（決める人は利用者）

- 保存先の契約の条件の形（`Standard` だけを書くこと、拒否の種別を `Expired` にすること）。
- `LIFE-64` と `SESS-12` の (6)・`CLM-37` の読み合わせ。
- ステータスは変えていない。

---

# TASK-219 再認証の前後の行・通知・監査の件数の試験（7/8。#1120）

上の 1〜12 節は前の時点の記録で、書き換えない。実行したものは〔モック〕と試験専用の参照実装で、
`SESS-12`・`OPRV-25`・`OPRV-26` を満たした・確定したことにはならない（`ACPT-7`）。試験名の ID は対象を示すだけである。

## 13. 入れたもの

- 契約の表 `session_renewal_count_cases`（2 件。名前・ケース id は仮称）。同じ 1 回の再認証の前後で、行（印・系譜 ID・4 時刻・失効時刻）、
  `auth_time`、そのセッション宛ての通知、系列の失効、再認証・失効・発行の記録の件数を比べる。差は `auth_time` の更新と再認証の記録 1 件だけ。
- core の単体試験 `oprv25_both_triggers_advance_auth_time_and_leave_one_record`（`max_age=0`・`prompt=login` の両方）。
- 公開の trait と本番の振る舞いは変えていない。回数・時刻は試験の値で、要件の値ではない。

| 行 | ここで見る | 見ない（`TASK-281`） |
| --- | --- | --- |
| `OPRV-25` | 両方のきっかけが同じ入口を通ること。`auth_time` が完了の時刻へ進むこと | 画面、署名カウンタ、時刻の許容の範囲、ブラウザと API の回数 |
| `OPRV-26` | 再認証の後の `auth_time` が作成時刻と別に保存され、後で読んでも同じこと。絶対期限が延びないこと | `max_age` の判定、認可コードの発行の有無 |

## 14. 確かめた範囲

- `cargo test -p fandhe-auth-db-tests --locked`（`session_renewal_notice_fake`・`contract_domains`。〔モック〕）。
  偽の実装の行・`auth_time`・監査の変異 11 件は件数の表の 2 ケースが不合格になる。通知の変異は通知の表と同じ位置で不合格になる。
  拒否の入れ替えの変異は件数の表では検知しない（拒否を出さない。通知の表が持つ）。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored`（PostgreSQL の参照実装。10 件が合格。main を取り込んだ後に流し直し、終了コード 0・10 passed・0 failed）。
- `cargo test -p fandhe-auth-core --locked reauth_tests`（〔モック〕）。

## 15. 未検証

- 変更のフィード（`TASK-396`・`TASK-398`）、`logout_token` の実際の送出（`TASK-377`）。
- `AuditEventKind` の `reauth_ok`（`TASK-487`）。ここで数えたのは `ChangeKind::Reauthentication` の記録。
- 再認証の前後の `sid`（`TASK-336`）、`max_age` の判定と E2E（`TASK-281`）、組込み先の実装。
- 渡した時刻以外で書かれた記録。再認証・失効・発行の記録は、試験が渡した時刻（作成と再認証）だけを読み返して数えるので、実装が別の時刻で余分に書く記録は検知しない。
- 監査の件数の 20 回の繰り返し（`AAUD-36`）は 5/8 の表が、同じトランザクションで書くことは `session_renewal_record_pg.rs` が持つ。この表の繰り返しは 3 回。
- この表に固有の確認 3 つ（記録の合計・後の時刻での読み直し・期限の境界）だけを落とす変異は無い（`AUDB-4`）。#7812 で足す。
- ステータスは変えていない。

---

# TASK-219 件数の表に固有の確認を落とす変異（#7812）

上の 1〜15 節は前の時点の記録で、書き換えない（15 節の「固有の確認 3 つだけを落とす変異は無い」は、この節で変わる）。
実行したものは〔モック〕と試験専用の参照実装で、`SESS-12`・`OPRV-25`・`OPRV-26` を満たした・確定したことにはならない（`ACPT-7`）。

## 16. 入れたもの

偽の実装（`session_renewal_notice_fake`）の変異 4 件。通知の表は 2 ケースとも合格し、件数の表の 1 ケースだけが次の理由で不合格になる（`AUDB-4`）。
期限の境界は前後の 2 つの確認なので 2 件ある。名前は仮称。契約の表の期待は変えていない。

| 変異 | 固有の確認 | 不合格の理由 |
| --- | --- | --- |
| `DeniedValueWritesReauthRecord` | 記録の合計 | `end: 1 rows and 6 reauthentication records` |
| `LaterReadReportsCreated` | 後の時刻での読み直し | `read again: auth_time differs` |
| `AuthenticatesAtExpiry` | 期限ちょうど | `at expiry: value not denied` |
| `DeniesJustBeforeExpiry` | 期限の直前 | `before expiry: value not accepted` |

理由の完全一致は試験 `count_table_own_checks_catch_their_broken_stores` が見る。

## 17. 確かめた範囲

- `cargo test -p fandhe-auth-db-tests --locked --test session_renewal_notice_fake`（3 件が合格。〔モック〕）。
- 検知の感度: `renew_counts.rs` の 4 つの確認を 1 つずつ一時的に外すと、対応する変異が不合格 0 件になり試験が落ちた。外した変更は戻し、コミットしていない。
- `make lint`・`make build`・`make test`（6011 passed・0 failed・276 ignored）・`make check` が終了コード 0。
- `cargo test -p fandhe-auth-adapter-pg --locked --test session_contract_pg -- --ignored`（PostgreSQL の参照実装。10 passed・0 failed）。

## 18. 未検証

- `end:` の確認は行数も見るが、行数だけを落とす変異は足していない。
- 15 節のほかの未検証は変わらない。組込み先の実装は見ていない。
- ステータスは変えていない。
