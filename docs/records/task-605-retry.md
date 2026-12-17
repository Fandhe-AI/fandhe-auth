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

## 4/8 SERIALIZABLE での契約一式

置き場は `crates/adapter-pg/tests/serializable_consume_once_pg.rs`（試験専用。名前は仮称で、人の確認待ち）。依存は足していない。
`src/retry.rs` は変えた: `run_tx_from_start` を `run_from_start` を内側で呼ぶ形にし、再試行の判定・上限・間隔の骨組みを `run_from_start` の 1 か所にした（`AUDB-29`。目的は 3/8 の記録の「内側の共通のループ 1 か所」を保つこと）。

- 構成: 接続の既定の分離レベルを接続オプションで SERIALIZABLE にし、プールが `SHOW transaction_isolation` で通常の接続とトランザクションの中の両方を確かめる。
- 結線の形: 外側の試験側の包みで、`StoreError::Retryable` のときだけ操作を最初から繰り返す。各ストアの内部への結線は未実装。
  既知の限界: 外側は `StoreError` しか見えず、ストアは `PoolTimedOut` も `Retryable` に写す。プールの接続数は同時の呼び出し数以上にして混ぜない。
- 値で受ける入力は複製できないので、試行ごとに入力を作り直す（招待・refresh の回転）。値で受ける操作（取り消し・再発行）は外側から再試行できない。
- 試験の値（上限 128・間隔 1ms・各対象 3 回）は要件の値ではない（`AUDB-23`）。値は 7/8 で利用者が決める。
- 一度だけの消費: 6 対象 × 3 回 × 2 プロセス × 32 接続の競合で、成功がちょうど 1 件（`AUDB-15`・`ADB-7`）。招待は副作用が 1 組であることも読み返す。
  再試行に入った呼び出しが 0 件なら不合格にする（SERIALIZABLE が効いていない疑い。`AUDB-6`）。
- 契約のケース表: `webauthn_state`（2）・`device_request`（4）・`token` の回転（2）・`recovery_code` の再発行（4）を流す。
  未実行の表: 読み返し・注入の trait が要る表（auth_code・recovery_code の本表・invitation・token の再利用と注入）。8/8 で扱う。
- 実測（Docker・PostgreSQL 17.12。1 回の実行の値で、実行ごとに変わる）: 一度だけの消費で再試行に入った呼び出しは約 570〜630 件、上限超過は 0 件。
  対象ごとの試行回数の分布は `retry-dist` の行に出る（対象名と件数だけ）。auth-code・refresh は 1 回の呼び出しで 20 回を超える試行が出た。
  ケース表（再発行の同時のケース `AUDB-49/reissue-concurrent` を含む `reissue_cases()` の全件）を流し、1 件も除外せず、`failed == 0` を要求する。
  同時の再発行のケースは、各ストアの内部が未結線のため外側の再試行だけでは 40001 が呼び出し側へ出る恐れがあるが、実測は未検証。落ちた回は不合格として出力する。
  ストア内部の結線の要否は 8/8（#1471）で利用者に伺う。
  2026-12-16 の追記（上の文は記録した時点のもので、書き換えない）: main の取り込みの後に Docker で流した。3 回中 3 回、
  `AUDB-49/reissue-concurrent` の 1 件だけが落ちた（他のケースと一度だけの消費の試験は合格）。原因は確かめていない。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29` を確定にしない（`ACPT-7`）。
- 後続: `55P03`・`25P02` は 5/8、`53300` は 6/8、値の決定は 7/8、全表の実行と上限超過の件数の記録は 8/8。ストア内部への結線は未定。

## 5/8 `55P03` と `25P02` の注入

置き場は `crates/adapter-pg/src/retry.rs`（`AttemptError::with_origin`・`should_restart` の拡張）と
`crates/adapter-pg/tests/lock_abort_injection_pg.rs`（試験専用。名前は仮称で、人の確認待ち）。依存は足していない。

- `55P03`（`RestartAfterBackoff`）は、`interval` を空けて最初から再試行する（`AUDB-31`。移管済み。実行は組込み先・`AUDB-29`）。上限に達したら `StoreError::Retryable`。
- `25P02` は、本体が握った元の誤りを `with_origin` で渡し、`ROLLBACK` が済んだ後にループが元の誤りの SQLSTATE で分類し直す。
  元が `40001`・`40P01`・`55P03` なら再試行し、`53300`（6/8 まで再試行しない）・対象外・元が無い・元も `25P02` は 1 回で止めて渡した誤りを変えない。
  元の誤りの分類だけを持ち、SQLSTATE の文字列は持たない（`SECR-23`）。`53300` の再接続は 6/8。
- 注入: `55P03` は相手が行ロックを持ったまま、`lock_timeout` を設けた接続の更新を待たせて起こす。
  `25P02` は本体が元の誤りを握ったまま次の文を流して起こす。注入できなかった回は不合格にする（`AUDB-6`）。
- シナリオ: A（`55P03` の後に相手が commit。再試行で消費済みの拒否）・B（相手が rollback。再試行で成功）・C（`55P03` が続き上限で `Retryable`）・
  D（元が `55P03` の `25P02`。再試行の前に中断したままの接続が 0 件）・E（元が `40001` の `25P02`）・F（元が対象外 `23505`、または元を渡さない。1 回で止まり行は未消費）。
  どれも成功がちょうど 1 件であることを `classify_state` で数える。
- 実測（Docker・PostgreSQL 17.12。1 回の実行の値）: 7 シナリオ × 5 回が全て合格、注入の未達 0 件。
  試験の値（上限 3・間隔 1ms・`lock_timeout` 200ms・各 5 回）は要件の値ではない（`AUDB-23`）。値は 7/8。
- 既知の限界:
  - 各ストアの `classify` は `55P03`・`25P02` を `Unknown` に写したままで、ストア経由ではこの再試行に乗らない。結線は未定。
  - PostgreSQL では中断したトランザクションへの `COMMIT` が誤りを返さずに `ROLLBACK` で終わる。本体が誤りを握りつぶして `Ok` を返す使い方は契約の違反で、ループからは見分けられない。
  - 4/8 の記録の「8/8（#1471）」は番号の誤りで、8/8 は #1474（元の文は書き換えない）。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29`・`AUDB-31` を確定にしない（`ACPT-7`）。
- 後続: `53300` は 6/8、値の決定は 7/8、全表の実行と分布の記録は 8/8。

## 2026-12-16 の追記（#6949。再発行の同時のケース）

- 原因: 試験の包み（`serializable_consume_once_pg.rs` の `RecoveryStore`）が再発行を再試行の包みに通さず、40001 が `Retryable` のまま呼び出し側へ出て、`AUDB-49/reissue-concurrent` が 3 回流して 3 回とも落ちた（`concurrent reissue not ok`）。
- 直し方: 再発行の入力を部品に分け、試行ごとに作り直して `restart` に通す。再試行の規則は `run_from_start` の 1 か所のまま。ケース・上限・期待は変えない（`AUDB-6`）。取り消しは同時のケースが無いので通さない。
- 実測（1 回の実行の件数。要件の値ではない）: `cargo test -p fandhe-auth-adapter-pg --locked --test serializable_consume_once_pg -- --ignored audb29_serializable_contract_cases_pass --nocapture`（Docker）を 3 回流し、毎回 1 件成功・終了コード 0。出力は `cases table=recovery_reissue executed=4 failed=0`。再構築後に id・秘密値・種類が元と一致する検査（`rebuild_reissue`）も入れて流した。
- ストアの内部への再試行の結線は未決のまま（TASK-605 8/8）。参照実装の合格は `AUDB-29`・`AUDB-49` を確定にしない（`ACPT-7`）。

## 6/8 `53300` の間隔を空けた再接続

置き場は `crates/adapter-pg/src/retry.rs`（`ReconnectPolicy`・`connect_with_backoff`・`run_tx_reconnecting`。名前は仮称で、人の確認待ち）と
`crates/adapter-pg/tests/reconnect_backoff_pg.rs`（試験専用）。依存は足していない。

- 再接続は、トランザクションの再試行の回数に数えない。接続を取る段で別の設定 `ReconnectPolicy`（総数・最初の間隔・倍率・上限。`Default` なし）と別の計数で回し、
  本体は接続が取れて `BEGIN` が通るまで走らない。`should_restart(ReconnectAfterBackoff)` は `false` のまま（`AUDB-31`・`AUDB-32`。移管済み。実行は組込み先）。
- 総数に達したら `StoreError::Retryable`（何も始まっていないので `Unknown` にしない。`AUDB-82` の (3)・`AUDB-5`。検討中）。`53300` 以外の接続の失敗は取り直さず 1 回で `Retryable`。
- 間隔は前の間隔の `growth` 倍で、`max_interval` で頭打ち。`saturating_mul` でオーバーフローしない。揺らぎ（jitter）は入れていない。
- sqlx のプール（0.9.1）は `53300` を接続の段で自前に取り直して隠す（間隔は固定で設定できない）。そのため接続を作る関数を注入する形にした。待ちの注入は再試行と再接続で別の引数。
- 注入: 試験ごとに起動する DB の接続の枠（`max_connections`）を同じ利用者の接続で埋め、`53300` が出たら 1 本だけ閉じて枠を 1 つ空け、
  枠を持つ接続を開いたまま 2 本目を張って起こす。ロールを作らないので、SQL 本文に実行時の値を埋め込まない（`AUDB-43`）。
  プールは先に全ての接続を開いて保つ。注入できなかった回は不合格にする（`AUDB-6`）。
- シナリオ: R1（再接続の待ちの中で枠が空き成功。試行 1・再試行の待ち 0・本体 1 回）・R2（待つ間に相手が消費。拒否され成功がちょうど 1 件）・R3（枠が空かず総数で `Retryable`。本体 0 回・待ちの列が規則どおり）。
  どれも成功を `classify_state` で数える。単体試験の変異のモデル〔モック〕は、`53300` を再試行に倒すと本体の実行回数と再試行の待ちで見分けられることを示す。
- 実測（Docker。1 回の実行）: 3 シナリオ × 5 回が全て合格、注入の未達 0 件。試験の値（総数 10 または 4・最初の間隔 5ms または 2ms・倍率 2・上限 40ms または 5ms）は要件の値ではない（`AUDB-23`）。値は 7/8。
- 既知の限界:
  - 各ストアやプールの経路は、この再接続に乗らない。結線は未定。
  - 元の誤りが `53300` の `25P02` は、1 回で止まるまま。
  - 揺らぎが無い。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29`・`AUDB-31`・`AUDB-32` を確定にしない（`ACPT-7`）。
- 後続: 値の決定は 7/8（#1473）、全表の実行と分布の記録は 8/8（#1474）。

## 8/8 試験一式と再試行の分布

置き場は `crates/adapter-pg/tests/common/serializable.rs`（分布の集計・再試行の包み・SERIALIZABLE のプール。4/8 の試験から原文のまま移し、上限・間隔を引数にした）、
`serializable_consume_once_pg.rs`（#1473 記録の値（承認未確認）の分布の試験を追加）、`serializable_tables_pg.rs`（読み返し・注入の trait が要る表）。名前は仮称で、人の確認待ち。
`src/`・`Cargo.toml`・依存は変えていない。`Default` は #6961 の予定で、この段は定数で値を置いた（置き換えは別の作業）。

- 2 つの設定: 試験の値（総数 128・間隔 1ms。要件の値ではない。`AUDB-23`）と、#1473 のコメントの記録の値（総数 10・間隔 100ms）。後者の承認は確かめていない。
- 実行（Docker・PostgreSQL。1 回の実行の値で、実行ごとに変わる。2026-12-17）: 終了コードは全て 0。
  - `cargo test -p fandhe-auth-adapter-pg --locked --test serializable_consume_once_pg -- --include-ignored --nocapture --test-threads=1`: 8 件合格。
  - `cargo test -p fandhe-auth-adapter-pg --locked --test serializable_tables_pg -- --ignored --nocapture`: 1 件合格（auth_code_injection を含む 6 表）。
- 6 対象 × 3 回 × 64 呼び出しの競合（二重の消費は 0 件）:
  - 試験の値: 再試行に入った呼び出し 601 件、上限超過 0 件。auth-code は 2〜32 回、refresh は 2〜3 回、invitation は 2 回、state・device-code・recovery-code は 1〜2 回。
  - #1473 記録の値（承認未確認）: 再試行に入った呼び出し 635 件、**上限超過 116 件**（auth-code だけ。192 呼び出しのうち、10 回目で終わった 125 件に上限超過 116 件を含む）。ほかの 5 対象は 0 件（refresh は 3 回、invitation は 2 回までで収まった）。
    試験は失敗が上限超過だけであることを確かめ、0 件を表明しない。
- 所見: 64 本が同じ行を奪い合う負荷では、#1473 記録の値（承認未確認）で auth-code が尽きる。負荷は試験の値で要件の値ではない（`AUDB-23`）。値が可用性の目標に合うかは人が判定する（`ACPT-7`）。値も負荷も変えていない。
- 読み返し・注入の trait が要る 6 表（試験の値。2026-12-17 の再実行）。`executed` と `failed` は `cases table=...` の行:
  - auth_code `executed=3 failed=0`、auth_code_injection `executed=2 failed=0`、recovery_code `executed=3 failed=0`、invitation `executed=4 failed=0`、token_reuse `executed=1 failed=0`、token_injection `executed=2 failed=0`。除外したケースは無い（`AUDB-6`）。
  - 同じ実行の分布（再試行に入った呼び出し 25,901 件、上限超過 0 件）: auth-code は呼び出し 15,700 件で最大 56 回（p50 16・p99 48。試験の値の上限内）、invitation は最大 2 回、recovery-code は最大 2 回、token は 1 回。
  - 作り直せる入力は参照のまま、値で受ける入力（交換の発行物・消費・回転）は部品から組み直して包みに通した。組み直せなければ成功に倒さず `Unknown`。
- 4/8 から引き継いだ 8/8 の分: (a) 上の 6 表を SERIALIZABLE で実行した。(b) 上限超過の件数を記録した（上）。(c) は未決。
- 未決（決める人は利用者）:
  - ストア内部への再試行の結線の要否。各ストアの `classify` は `55P03`・`25P02` を `Unknown` に写したまま、プールの経路は再接続に乗らないまま（5/8・6/8）。
  - #1473 記録の値（承認未確認）で auth-code が尽きることをどう扱うか（値・負荷の見直し）。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29` を確定にしない（`ACPT-7`）。

## 2026-12-17 の追記（#6961。既定値）

- 置いた値は TASK-605 7/8（#1473）の結果のコメントの決定による（利用者が 2026-12-17 の対話で選んだ選択肢を Claude が記録したもの）。`RetryPolicy::default()` は総数 10・間隔 100 ms、`ReconnectPolicy::default()` は総数 5・最初の間隔 1 秒・倍率 1.6・上限 20 秒。どちらも設定で変えられる（`new`・`with_growth_ratio`）。上の「`Default` なし」「値は 7/8」の記述は記録した時点のもので、書き換えない。
- 出どころの参照: #1473 の結果のコメント（2026-12-17 付）。決定者の記録は、利用者の対話での選択を Claude が書き留めたもので、独立した承認の記録（レビューや issue の承認）は別にない。人の確認が取れるまで、この値は暫定で本番相当の値として扱わない（`ACPT-7`）。
- 倍率 1.6 は整数の倍率では表せないため、倍率を分子 ÷ 分母の比で持つ形にし、`with_growth_ratio`（1 未満は `None`）と `growth_numerator()`・`growth_denominator()`（旧 `growth()` の置き換え。公開 API の互換を壊すので `!` を付ける）を足した。`new` の署名と既存の試験の値・期待は変えていない（`AUDB-6`）。計算は `u128` のナノ秒で行い、オーバーフローしない。
- 待ちの合計: 再接続は 4 回で 1 s・1.6 s・2.56 s・4.096 s の合計 9.256 秒（上限 20 秒には届かない）。再試行は 9 回 × 100 ms = 900 ms。揺らぎ（jitter）は今も無い（6/8 の既知の限界のまま）。可用性の目標との突き合わせは 8/8（#1474）で見直す。
- 試験: `retry_policy_default_values`・`reconnect_policy_default_values`・`reconnect_default_interval_sequence`・`reconnect_default_exhausts_after_five_connects`・`retry_default_exhausts_after_ten_attempts`・`growth_ratio_below_one_is_rejected`・`growth_ratio_integer_matches_new`。
- 参照実装の合格は組込み先の合格に数えず、`AUDB-29`・`AUDB-82` を確定にしない（`ACPT-7`）。`AUDB-31`・`AUDB-32` は移管済みのまま（実行は組込み先）。
