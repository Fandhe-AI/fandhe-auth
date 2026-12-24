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

- `reauthenticate_session` と `record_passkey_reauthentication` は、書き込みの前にスコープを読み、保存済みの `Standard` だけを通す。
- 復旧セッション・未保存・該当なしは区別せず `Invalid`（`THRT-25`）で、何も書かない。呼び出し側は新しいログインを求める（`SESS-12` の (6)）。
- `record_passkey_reauthentication` にも同じ条件を置いたのは、実装側の読み（厳しい側）である。

## 10. 確かめた範囲

- `cargo test -p fandhe-auth-core --locked session_value`・`flow_session_value`（〔モック〕）。
- 陰性対照: 復旧のスコープを通常と読む保存先では、拒否の検査が違反になる。
- 門の呼び出し 2 か所を一時的に外すと、`session_value` で絞った `fandhe-auth-core` の `--lib` の試験のうち 12 件が不合格になることを確かめて戻した（`session_value::` の 10 件と、名前の部分一致で含まれる `api_key` モジュールの `flow_session_value_tests` の 2 件）。
- `make lint`・`make build`・`make test`・`make check` が成功した。
- 呼び出し側は先に `assign_session_scope` で `Standard` を保存する必要がある（ログインの完了の入口は保存しない）。

## 11. 未検証

- `acr` の実際の発行（`TASK-341`）。見たのはスコープが復旧のままであることまで。
- 再認証・新しいログインの前後の `sid`（`TASK-336`）、自社 RP の step-up の拒否（`CLM-37`）、HTTP の経路（`TASK-194`）。
- DB を使う試験（`--ignored`）は流していない。参照実装は変えていない。

## 12. 未決（決める人は利用者）

- 保存先の契約（`renew_session_value`・`record_session_reauthentication`）にも、復旧の行を拒否する条件を足すか。
- `LIFE-64` と `SESS-12` の (6)・`CLM-37` の読み合わせ。
- ステータスは変えていない。
