# TASK-605 再試行の対象となる失敗の分類（`AUDB-29`）

`TASK-605` の記録。1/8 で分類の表を置く。後続の段（2/8〜8/8）は同じファイルに追記する。
設計の記録で、判定・確定への変更は人が行う（`ACPT-7`）。参照実装の合格を組込み先の実装の合格に数えない。
`AUDB-29` は 2026-12-03 の置き場の予定の追記があるが、受け先の記録までは今の行の要求が有効である（`D-2026-12-03-20` の (4)(c)(i)）。
`AUDB-31`・`AUDB-32` は移管済み（実行は組込み先）で、ここでは参照実装の分類として引くだけである。

## 1/8 の分類

置き場は `crates/adapter-pg/src/retry_class.rs`（試験専用の参照実装。名前は仮称で、人の確認待ち）。
値（再試行の回数・間隔の漸増と上限）は持たない。設定値で、値は 7/8 で利用者が決める。
既存の各ストアの `classify` は変えていない。ループへの結線と `StoreError` への写しは後続の段で行う。

| 分類 | SQLSTATE | 扱い | 根拠 ID |
| --- | --- | --- | --- |
| `RestartTransaction` | `40001`・`40P01` | 巻き戻して最初から上限つきで再試行。巻き戻った中で読んだ値を成功として返さない | `AUDB-29` |
| `RestartAfterBackoff` | `55P03` | 待機の上限を設けた構成で、間隔を空けて最初から再試行 | `AUDB-31`（移管済み。実行は組込み先） |
| `RollbackAndReclassifyOrigin` | `25P02` | `ROLLBACK` の後、中断の元の誤りで分類し直す（元が無い・元も `25P02` なら対象外） | `AUDB-31`（移管済み。実行は組込み先） |
| `ReconnectAfterBackoff` | `53300` | 再試行ではなく、間隔を空けて再接続 | `AUDB-31`・`AUDB-32`（移管済み。実行は組込み先） |
| `NotRetried` | 上記以外・コードなし | 再試行しない。完了不明・接続断・一意制約違反を再試行に倒さず、各ストアの既存の分類に委ねる | `AUDB-5`・`AUDB-28`・`AUDB-30` |

## 2/8 上限つきの再試行のループ

置き場は `crates/adapter-pg/src/retry.rs`（試験専用の参照実装。名前は仮称で、人の確認待ち）。依存は足していない。

- 再試行の引き金は `RestartTransaction`（`40001`・`40P01`）だけ。`StoreError::Retryable` は見ない（`PoolTimedOut` も写すため）。
  `Unknown`（`AUDB-28`）・`Rejected`（`AUDB-30`）・コードなし・接続断系は 1 回で止め、誤りを変えない。
  `55P03`・`25P02`・`53300` は 2/8 では再試行せず写した誤りを返す（判定は `should_restart` の 1 か所）。
- 設定値は `RetryPolicy`。`max_attempts` は最初の試行を含む総数（`NonZeroU32`）、`interval` は再試行の前の間隔。`Default` と既定値は置かない。値は 7/8 で利用者が決める。
- 上限を超えたら `StoreError::Retryable` を返す（`AUDB-82` の (3)・`AUDB-5`。検討中）。
- 待ちは `sleep` を引数で注入する（ランタイムの依存を足さない）。
- 値は `commit` の成功した試行からだけ返り、失敗した試行の値は返さない。
- 後続: 各ストアへの結線と SERIALIZABLE の契約一式は 4/8、巻き戻った値の専用の試験は 3/8、`55P03`・`25P02` は 5/8、`53300` は 6/8、分布の記録は 8/8。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29`・`AUDB-82` を確定にしない（`ACPT-7`）。

## 3/8 巻き戻った試行の値を返さない

置き場は `crates/adapter-pg/src/retry.rs`（入口 `run_tx_from_start`・分離レベル `TxIsolation`）。依存は足していない。

- 各試行の開始・`commit`・`rollback` をループの側が持ち、本体（`AsyncFnMut(&mut PgConnection)`）の値は `commit` が成功した後にだけ外へ出す（`AUDB-29`）。
  `commit` の失敗では値を捨てる。`40001`・`40P01` は最初から再試行し、接続断などは `NotRetried` で `StoreError::Unknown`（`AUDB-28`）。
  本体の失敗では `commit` を呼ばず、`rollback` の完了を待ち、元の誤りを保つ。
- 再試行の判定と上限は内側の共通のループ 1 か所（`should_restart`・上限で `Retryable`）。`run_from_start` の外から見た振る舞いは変えていない。
- 分離レベルは `TxIsolation`。`Default` は置かず、呼び出し側が選ぶ。`Serializable` は各試行の `BEGIN` の直後に固定の文で上げる。
- 変異 M16-1（巻き戻った後に先に読んだ値を成功として返す）は `tests/serialization_rollback_pg.rs` の非公開の関数だけに置く。feature・公開 API で切り替えない（`DPOL-30`〜`32`）。
- `40001` の起こし方: A が SERIALIZABLE で最初の読みを流す → B が同じ state を消費して commit → A が条件付きの更新を流す。合図は 1 回目の試行だけで待つ。
  対照は A の試行が 2 回・拒否が `AlreadyConsumed`・成功が B の 1 件、変異は成功 2 件になることを同じ判定で比べる。注入できなかった回は不合格にする。
- Docker 不要の単体試験は `settle_attempt` の 4 経路と M16-1 のモデル〔モック〕。検知の根拠は PostgreSQL の結合試験（`make it-db`。CI 外）。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29`・`AUDB-82` を確定にしない（`ACPT-7`）。
- 後続: 各ストアへの結線と SERIALIZABLE の契約一式は 4/8、`55P03`・`25P02` は 5/8、`53300` は 6/8、値の決定は 7/8、分布の記録は 8/8。
