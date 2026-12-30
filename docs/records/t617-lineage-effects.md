# 記録を添えた削除・復旧の完了の、系列と `jti` の失効（`TASK-617` の残り・#8243）

2026-12-29 の記録。表・ケース・口の名前は仮称で、人の確認待ち。合格は `AUDB-18`・`AUDB-68`・`ORST-16` の確定にならない（`ACPT-7`）。

## 足したもの

- 表 `contract::ledger_backed::lineages::lineage_cases`（11 件）。`suite::ledger_backed` の入口は 3 表 28 件。
- 読む口と置く口は既存のもの: `RefreshReuseReadBack`・`SessionOwnedRefreshSeed`・`AgentLineageSeed`・`TokenStore`。本番の型には足していない。
- 足した置く口（仮称）: `lineages::SessionRevocationMarkSeed::mark_session_revoked`（失効の印だけを立てる。系列・通知・記録は変えない）と、`lineages::AgentRevocationMarkSeed::mark_agent_registration_revoked`（登録の失効の印だけを立てる。同じ）。
- `RecoveryFlowStore::complete_recovery` の説明に、本人のセッションと登録の系列を失効させる文を足した（仮置き・人の確認待ち）。

| ケース | 見ること |
|---|---|
| `AUDB-18/recorded-removal-revokes-lineages` | 削除が本人のセッションの系列を全部失効させる（`keep_session` なしと、別の本人のセッションを渡した形） |
| `AUDB-18/recorded-removal-keeps-kept-lineages` | 残すセッションと登録の系列は変えず、ほかは失効させる |
| `AUDB-18/recorded-recovery-revokes-lineages` | 復旧の完了が本人のセッションと登録の系列を全部失効させる |
| `AUDB-18/revoked-passkey-removal-revokes-lineages` | 失効済みの passkey の記録つきの削除が、後から置いた系列を失効させる（`keep_session` の有無の 2 通り。残す側は変えない） |
| `AUDB-18/interrupted-recorded-removal-keeps-lineages` | 削除の各注入点で、系列と `jti` の記録が変わらない |
| `AUDB-18/interrupted-recorded-recovery-keeps-lineages` | 復旧の完了の各注入点で、同じ |
| `AUDB-18/recorded-removal-revokes-revoked-keep-lineages` | 失効済みの `keep_session` は残す対象にならず、その系列も失効させる |
| `AUDB-18/recorded-recovery-revokes-revoked-session-lineages` | 復旧の完了が失効済みのセッションの系列も失効させる |
| `AUDB-18/interrupted-recorded-kept-removal-keeps-lineages` | `keep_session` つきの削除の各注入点で、系列と `jti` の記録が変わらない |
| `AUDB-18/interrupted-recorded-revoked-passkey-removal-keeps-lineages` | 失効済みの passkey の削除の各注入点で、同じ（`keep_session` の有無の 2 通り） |
| `AUDB-18/recorded-recovery-revokes-revoked-registration-lineages` | 復旧の完了が失効済みの登録の系列も失効させる |

系列の組は機械的に作る。セッションの系列は 0 本、履歴（新しい・回転済み・期限切れ・失効済み）ごとの 1 本、3 本、履歴と発行先 2 つの全部の 8 本。
8 本の形は、どちらのセッションにも両方の発行先を置く。本人の登録は 2 件（クライアントを 1 つずつ。系列の発行先は登録のクライアント）で系列は 3 本。
別の本人のセッション・登録の系列も毎回置く。失効は置いた `jti` の全件の記録で見て、残った値の回転の拒否でも見る。
失効した系列の消費済みの値は、正しい発行先で出して `ReuseDetected` になることを最後に見る。未消費の行を消すことだけは契約に無いので問わない（消費済みの行と消費済みの印は残す）。
削除の `keep_session` は、なし・本人のセッション・別の本人のセッション・保存先に無い値・失効済みの本人のセッションを渡す。
操作の時刻は 1,010、その後の読み戻しと回転の時刻は 10,000。

## 期待の根拠

- 削除: `RevocationStore::revoke_credential_with_notice` の doc（失効させたセッションの系列を失効させ、`keep_session` と登録の系列は変えない）。
- 失効済みの `keep_session`: 同じ doc の「`keep_session` が失効済みなら残す対象にならず、その系列も失効させる」。
- 失効済みの passkey: 同じ doc の「本人の認証手段が失効済みでも、残るセッションと系列を失効させ、番号を済みにして `Ok`」。
- 保存先に無い `keep_session`: 「`keep_session` 以外は失効」から読んだ（Claude の読み）。
- 消費済みの値: `TokenStore::rotate_refresh` の doc の「消費済みの値の提示は、系列が失効済みかどうかによらず `Ok(ReuseDetected)`」。
- 復旧の完了: 上で足した仮置きの文。元の doc は「セッション等の失効」までで、系列の範囲は #8243 の受け入れ条件と `LIFE-32` から読んだ（Claude の読み）。
- 失効済みのセッション・失効済みの登録の復旧の 2 ケースは、その仮置きの文を「失効済みの持ち主も含む」と読む期待で、#8256 の答えで変わりうる。

## 見ないもの

追跡先が #8256 のもの:

- 通知の件数（系列ごとの数え方が仮置き）。
- `keep_session` でない失効済みのセッションの系列の、削除での扱い（契約の文に無い）。
- 確定の後に系列だけを別に失効させる形。
- 失効と `jti` の記録の時刻の値、失効済みの系列の時刻を書き直す形、記録の二重（読む口が無い。`RefreshReuseReadBack` は件数だけで、記録は異なる `jti` の数）。
- 回転と、記録つきの削除・復旧の同時実行。

ほかに見ないもの:

- 系列と credential の結び付き（契約に無いので、別の credential の対照は置けない）。
- アクセストークンの `jti`、台帳の再適用での系列の失効（#7896）。
- 台帳の番号・通知・セッションが同じ単位で戻ることは `effects::effect_cases` が見る。

## 限界

- 数の上限: 本人のセッションは 3 つ（失効済みの passkey のケースは、1 回目の削除で失効した 1 つと、後に足す 2 つ）、セッションの系列は 8 本、登録の系列は 3 本、置く前の回転は 1 回まで。これを超える数で崩れる実装は見ない。
- 注入点ごとの違い: 偽の実装は操作の文の並びを持たないので、区別するのは `BeforeCommit` だけ（その位置だけで残る形を変異にした）。ほかの位置ごとの違いは、CI に載らない PostgreSQL の試験だけが流す。

## 壊した形（`crates/db-tests/tests/mutation/ledger_lineages.rs`）

42 件。落ちるケースの集合と、理由の末尾の件数まで固定した。系列を見ない表（`cases`・`effect_cases`）では全部が合格する。

- 削除: 失効させない・最初だけ・最後だけ・別の発行先を残す・セッションごとに 1 つの発行先だけ・残すセッションの 2 つ目の発行先を失効・`jti` を記録しない・最後の `jti` だけ記録・記録だけして失効させない・行を消して記録しない・消費済みの行を消して残りを記録・全件を記録した後で消費済みの行を消す・登録の系列も失効・残す系列も失効・別の本人も失効・失効済みの passkey で失効させない・失効済みの passkey で `keep_session` があると失効させない・失効済みの `keep_session` を残す・別の本人の `keep_session` で失効させない・保存先に無い `keep_session` で失効させない・登録の系列の回転を拒む。
- 復旧の完了: 失効させない・最初だけ・最後だけ・最初の登録だけ・最後の登録だけ・失効済みのセッションの系列を残す・失効済みの登録の系列を残す・`jti` を記録しない・登録の系列を残す・別の本人も失効・読み戻しだけ失効で回転は通す・消費済みの印を失う。
- 途中で止めた操作: 削除と復旧の完了の、系列の失効が残る・`jti` の記録が残る・コミットの直前だけ残る形。`keep_session` つき、失効済みの passkey の削除、失効済みの passkey の `keep_session` つきの削除だけで残る形。

正しい形の対照は、順が違う・`Retryable` を 1 回おきに返す・失効のときに記録した後で未消費の行を消す。どれも全ケースに合格する。偽の実装は、置く口で登録のクライアントとの一致を求める。

直す前の表（`b8a6d9f0` の 6 ケース）との比較（1 回目の直し）。足した 15 件のうち 9 件は 6 ケース全部に合格し、6 件は一部が落ちた。

- 全部合格: 行を消して記録しない・消費済みの行を消す・最初の登録だけ・最後の登録だけ・失効済みの `keep_session` を残す・失効済みのセッションの系列を残す・残すセッションの 2 つ目の発行先・`keep_session` つきの途中・失効済みの passkey の削除の途中。
- 一部が落ちた: 別の本人の `keep_session`・回転は通す・登録の回転を拒む・コミットの直前の 2 件・セッションごとに 1 つの発行先（失効済みの passkey のケースだけが落とした）。

直す前の表は登録 1 件に 2 つの発行先を置いていたので、置く口で一致を求める正しい保存先は 6 ケース全部が準備で失敗した（上の比較は、偽の実装の一致の確かめを一時的に外した）。

直す前の表（`13bae79c` の 10 ケース）との比較（2 回目の直し）。足した 6 件は 10 ケース全部に合格した。
未消費の行だけを消す正しい形は、10 ケース全部が失効済みの履歴の行の数の比較で失敗した。今の表は、失効済みの履歴では行の数を比べない。

## PostgreSQL の参照実装

2026-12-30 に手元で `ledger_backed_ops_pg`（`--ignored --test-threads=2`）を流し、16 件が合格した（表は 28 ケース。CI では流れない）。参照実装の合格は組込み先の合格に数えない。
