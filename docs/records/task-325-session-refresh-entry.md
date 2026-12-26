# TASK-325 1/8: RP 向けの更新の入口の記録

対象は `fandhe-auth-client` の `refresh_coalesce::session_refresh`（`OCL-56`・`AUDB-19`・`AUDB-20`）。模擬の試験は確定の根拠にしない（ACPT-7）。

## 条件つきの読み取りと保存

`SessionTokenStore` の `load_refresh` と `store_renewed` は、記録が有効で世代が更新の判断に使った値と同じときだけ、値を返し、保存する。失効・ログアウトした記録は世代によらず読み取りも保存も不成立。排他の取得か読み取りの時点で世代が違えば Provider へ出さず `SharedRefresh::RenewedElsewhere`（他の更新のほか失効・書き換えを含み、更新の成功もセッションの有効も意味しない。読み直す側が失効の有無を確かめる）、Provider の応答の後に保存が不成立なら `SessionRefreshError::Superseded` を返す。原子性と失効の扱いは口の実装の義務で、型では保証できない。

## 残り

- `Superseded` のとき Provider 側の回転は済んでおり、新しい組は捨てる。捨てたアクセストークンは期限まで、捨てた refresh は系列が失効されていなければ、Provider 側で有効なまま残りうる。
- ログアウトさせる側が Provider の系列も失効させることは前提で、この crate は確かめず、行わない。
- `StoreFailed` は保存できたかが分からない。呼び出し側が記録を読み直す。

上の 3 点は `TASK-325` 3/8（#1460。複数インスタンスでの排他）の計画で扱いを確かめる（Claude の案）。
