# TASK-325: ログアウトで記録の失効と Provider の失効をまとめる口（#8052）

対象は `crates/client` の `refresh_coalesce::session_logout`。失効の口は #8051 の `session_refresh::RefreshRevocationPort`（`t325-discarded-refresh.md`）を使う。型・関数の名前は仮称で、人の確認待ち。

## 出典

- 口を足すことと、Provider の失効に失敗してもログアウトを成立させることは、#8052 の本文に利用者の決定（一括の答え）として記録されている。spec への記録は未了で、この記録では `D-` の ID を使わない。（→ 2026-12-28: `D-2026-12-26-3` の (3)(h) に記録された。上の文は記録した時点のもの）
- 「手元の記録の失効が先」の順は、#8052 の本文では Claude の案。決定ではない。
- `OCL-56`・`AUDB-19`・`AUDB-20` は検討中のまま（ACPT-7）。模擬の合格は確定の根拠にしない。

## 設計

- `SessionLogoutStore`（`SessionTokenStore` を継ぐ別の trait）の `revoke_session` が、記録の失効・世代の加算・印の消去・refresh の取り出しを 1 つの原子的な操作で行う。既存の trait は変えていない（互換を保つ追加）。
- `SessionLogout::logout` は、記録を失効させてから `RefreshRevocationPort::revoke_refresh` を 1 回呼ぶ。失敗の型は `NotConfirmed` の 1 種類。排他は取らず、世代の一致も条件にしない。
- 記録の失効に失敗したら `Err(RecordNotRevoked)` で、Provider へは出さない。Provider の失敗は `Ok(Failed(_))` で返し、記録は戻さない。
- 失効の後の `begin_refresh`・`store_renewed` は `SessionTokenStore` の契約のままで、進行中の更新は記録を復活させない。

## 呼び出し側の前提

- key が本人のものかは組込み先が確かめる。future は最後まで走らせる（途中で捨てると Provider の失効が出ないことがある）。
- `Failed` の後、refresh を残さない保存先では呼び直しても `NotSent` になる。再試行は失効の口の実装が回数を限って行う。
  - （2026-12-30 追記。#8262）ログアウトが失効させた記録の refresh は、期限の内は残して返す義務になった（`D-2026-12-30-3` の (3)(a)）。残した値を消す条件も含め、`t325-logout-kept.md` を読む。
- `Err(RecordNotRevoked)` でも失効は確定していることがある。呼び直しが `NotSent` なら、Provider へは一度も出ておらず、refresh は有効なまま残りうる。
- 発行済みのアクセストークンが期限まで使えるかは Provider しだい。
- 同じ世代の束ねに入っていた要求は、保存の確定後のログアウトではアクセストークンを受け取りうる（既存の挙動。変えていない）。
- `Rejected`・`Unresolved` の後の、世代を条件にした失効の代わりにはしない。

## 試験（`tests/refresh_compare/entry/logout.rs`）

順序・2 つの口の失敗・記録が無い場合・印のある記録・別インスタンスの更新中・更新との重なりの全通り（保存のやり直し無し 12 通り、有り 17 通り）と名指しの 4 場面・失効の確定の後の `Err` と呼び直し・表示・`Send`（`logout` は 16 件）。
陰性対照は、条件を見ない保存先（記録が復活する順がある）と、消費済みの値では系列を失効しない Provider（保存のやり直しの前にログアウトが入り `StoreFailed` で終わる順で、新しい refresh が有効なまま残る。やり直し無しの順では更新の側が失効させるので残らない）。

手元の変異（#8051 を取り込んだ後の `src/` に 1 つずつ入れ、試験が落ちることを確かめて戻した。`refresh_compare` の `logout` の 16 件のうち落ちた件数）:

| 変異 | 落ちた件数 |
|---|---|
| Provider の失効を先にする（排他を取り `begin_refresh` で読んで送る） | 12 |
| `Failed` を `Accepted` にする | 1 |
| Provider の失敗を `Err` にする | 1 |
| 記録の失効が失敗しても Provider へ出す | 2 |
| Provider の失効を呼ばない | 9 |

取り込みの前の版では、`refresh_compare` の 146 件を続けて 20 回流して失敗 0（合計 204 秒）。取り込みの後は 154 件で、20 回の繰り返しは測り直していない。

## 残り

- 失効が確定して応答だけ失われた場合、refresh を返さない保存先では Provider の失効が出ないまま終わる。失効済みの記録の refresh を返すことを保存の口の義務にするかは決めていない（今は「返してよい」。利用者の判断）。追跡は `TASK-325`（#1457）。
  - （2026-12-30 追記。#8262）ログアウトが失効させた記録は、返す義務になった（`D-2026-12-30-3` の (3)(a)）。ログアウト以外で失効した記録は「返してよい」のままで、義務にするかは未決。
- 言えるのは手元の記録が復活しないことまで。ログアウトが渡した値を進行中の更新が先に消費していると、新しい refresh は更新の側の失効に任される。消費済みの値で系列を失効しない Provider では、更新が `StoreFailed`・`SupersededUnrevoked` で終わる場合や途中で捨てられた場合に残りうる。自社の `POST /revoke` を通した確認はない（#3629・#3630）。
- 更新の入口は、保存を捨てた新しい refresh を失効させる（#8051。残りは `t325-discarded-refresh.md`）。
- `SessionLogoutStore` の契約ケースを組込み先に渡す形は未決（`t325-store-provision.md`、#1457）。
  - （2026-12-30 追記）別の入口として足した（利用者の決定は `D-2026-12-30-1` の (3)(e)）。内容は `t325-logout-contract.md`。
- `HOST-26` の走査の表に足した `revoke_session` は「判定待ち」。ログアウトは #8051 が足した `revoke_refresh` の行（判定待ち。理由の文は捨てた refresh の分）の口でも refresh を送る。当たるかは利用者が決める。表の理由はこの記録が持つ（`attempt-gate-scan-task-815.md` は文書の予算を超えているので足していない）。
- 実際の Provider・DB では確かめていない。一式の結果と `OCL-56` の期待との対応は `t325-results.md`（ログアウトの口が入る前のもの）。追跡は `TASK-325`（#1457）。
- 失効の呼び出し箇所の固定（`crates/core/tests/deprovision_call_site_scan.rs`。`IDLK-11`）に、語 `revoke_refresh` と client の 4 行を足した。ログアウトは本人が明示に行う経路。更新が保存を捨てた値の失効は自動の呼び出しだが、外部の状態の変化を見る経路には当たらないと読む（どちらも Claude の読み）。
