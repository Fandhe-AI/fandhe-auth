# TASK-325: ログアウトで記録の失効と Provider の失効をまとめる口（#8052）

対象は `crates/client` の `refresh_coalesce::{session_logout, refresh_revocation}`。型・関数の名前は仮称で、人の確認待ち。

## 出典

- 口を足すことと、Provider の失効に失敗してもログアウトを成立させることは、#8052 の本文に利用者の決定（一括の答え）として記録されている。spec への記録は未了で、この記録では `D-` の ID を使わない。
- 「手元の記録の失効が先」の順は、#8052 の本文では Claude の案。決定ではない。
- `OCL-56`・`AUDB-19`・`AUDB-20` は検討中のまま（ACPT-7）。模擬の合格は確定の根拠にしない。

## 設計

- `SessionLogoutStore`（`SessionTokenStore` を継ぐ別の trait）の `revoke_session` が、記録の失効・世代の加算・印の消去・refresh の取り出しを 1 つの原子的な操作で行う。既存の trait は変えていない（互換を保つ追加）。
- `SessionLogout::logout` は、記録を失効させてから `RefreshRevocationPort::revoke_refresh` を 1 回呼ぶ。排他は取らず、世代の一致も条件にしない。
- 記録の失効に失敗したら `Err(RecordNotRevoked)` で、Provider へは出さない。Provider の失敗は `Ok(Failed(_))` で返し、記録は戻さない。
- 失効の後の `begin_refresh`・`store_renewed` は `SessionTokenStore` の契約のままで、進行中の更新は記録を復活させない。

## 呼び出し側の前提

- key が本人のものかは組込み先が確かめる。future は最後まで走らせる（途中で捨てると Provider の失効が出ないことがある）。
- `Failed` の後、refresh を残さない保存先では呼び直しても `NotSent` になる。再試行は失効の口の実装が回数を限って行う。
- `Err(RecordNotRevoked)` でも失効は確定していることがある。呼び直しが `NotSent` なら、Provider へは一度も出ておらず、refresh は有効なまま残りうる。
- 発行済みのアクセストークンが期限まで使えるかは Provider しだい。
- 同じ世代の束ねに入っていた要求は、保存の確定後のログアウトではアクセストークンを受け取りうる（既存の挙動。変えていない）。
- `Rejected`・`Unresolved` の後の、世代を条件にした失効の代わりにはしない。

## 試験（`tests/refresh_compare/entry/logout.rs`）

順序・2 種の失敗・記録が無い場合・印のある記録・別インスタンスの更新中・更新との重なりの全通り（保存のやり直し無し 12 通り、有り 17 通り）と名指しの 4 場面・表示・`Send`。
レビューの指摘の後に、失効の確定の後に `Err` を返して呼び直す 1 件を足した（`logout` は 17 件。下の表と実行時間は足す前の値で、測り直していない）。
陰性対照は、条件を見ない保存先（記録が復活する順がある）と、消費済みの値では系列を失効しない Provider（捨てた新しい refresh が有効なまま残る順がある）。

手元の変異（`src/` に 1 つずつ入れ、試験が落ちることを確かめて戻した。`refresh_compare` の `logout` の 16 件のうち落ちた件数）:

| 変異 | 落ちた件数 |
|---|---|
| Provider の失効を先にする（排他を取り `begin_refresh` で読んで送る） | 11 |
| `Failed` を `Accepted` にする | 1 |
| Provider の失敗を `Err` にする | 1 |
| 記録の失効が失敗しても Provider へ出す | 1 |
| Provider の失効を呼ばない | 8 |

`refresh_compare` の全 146 件を続けて 20 回流し、失敗 0、合計 204 秒。`logout` の 16 件だけを流すと試験の実行は 0.01〜0.03 秒。

## 残り

- 失効が確定して応答だけ失われた場合、refresh を返さない保存先では Provider の失効が出ないまま終わる。失効済みの記録の refresh を返すことを保存の口の義務にするかは決めていない（今は「返してよい」。利用者の判断）。
- 言えるのは手元の記録が復活しないことまで。進行中の更新が捨てた新しい refresh が無効になるのは、消費済みの refresh を渡しても系列全体を失効する Provider の場合だけ。自社の `POST /revoke` を通した確認はない（#3629・#3630）。
- 捨てた新しい refresh を更新の入口が失効させる処理は #8051。
- `SessionLogoutStore` の契約ケースを組込み先に渡す形は未決（`t325-store-provision.md`、#1457）。
- `HOST-26` の走査の表に足した `revoke_refresh`・`revoke_session` は「判定待ち」。当たるかは利用者が決める。表の理由はこの記録が持つ（`attempt-gate-scan-task-815.md` は文書の予算を超えているので足していない）。
- 実際の Provider・DB では確かめていない。一式の実行と `OCL-56` に照らした記録は #1465。
- 失効の呼び出し箇所の固定（`crates/core/tests/deprovision_call_site_scan.rs`。`IDLK-11`）に、語 `revoke_refresh` と client の 3 行を足した。本人が明示に行うログアウトで、外部の状態の変化を見て自動で呼ぶ経路ではない（Claude の読み）。
