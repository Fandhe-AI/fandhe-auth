# 記録を添えた削除・復旧の完了の、系列と `jti` の失効（`TASK-617` の残り・#8243）

2026-12-29 の記録。表・ケース・口の名前は仮称で、人の確認待ち。合格は `AUDB-18`・`AUDB-68`・`ORST-16` の確定にならない（`ACPT-7`）。

## 足したもの

- 表 `contract::ledger_backed::lineages::lineage_cases`（6 件）。`suite::ledger_backed` の入口は 3 表 23 件。
- 読む口と置く口は既存のもの: `RefreshReuseReadBack`・`SessionOwnedRefreshSeed`・`AgentLineageSeed`・`TokenStore`。本番の型には足していない。
- `RecoveryFlowStore::complete_recovery` の説明に、本人のセッションと登録の系列を失効させる文を足した（仮置き・人の確認待ち）。

| ケース | 見ること |
|---|---|
| `AUDB-18/recorded-removal-revokes-lineages` | 削除が本人のセッションの系列を全部失効させる（`keep_session` なしと、別の本人のセッションを渡した形） |
| `AUDB-18/recorded-removal-keeps-kept-lineages` | 残すセッションと登録の系列は変えず、ほかは失効させる |
| `AUDB-18/recorded-recovery-revokes-lineages` | 復旧の完了が本人のセッションと登録の系列を全部失効させる |
| `AUDB-18/revoked-passkey-removal-revokes-lineages` | 失効済みの passkey の記録つきの削除が、後から置いた系列を失効させる |
| `AUDB-18/interrupted-recorded-removal-keeps-lineages` | 削除の各注入点で、系列と `jti` の記録が変わらない |
| `AUDB-18/interrupted-recorded-recovery-keeps-lineages` | 復旧の完了の各注入点で、同じ |

系列の組は機械的に作る。セッションの系列は 0 本、履歴（新しい・回転済み・期限切れ・失効済み）ごとの 1 本、3 本、履歴と発行先 2 つの全部の 8 本。
本人の登録の系列 2 本と、別の本人のセッション・登録の系列を毎回置く。失効は全 `jti` の記録で見て、残った値の回転の拒否でも見る。

## 期待の根拠

- 削除: `RevocationStore::revoke_credential_with_notice` の doc（失効させたセッションの系列を失効させ、`keep_session` と登録の系列は変えない）。
- 復旧の完了: 上で足した文。元の doc は「セッション等の失効」までで、系列の範囲は #8243 の受け入れ条件と `LIFE-32` から読んだ（Claude の読み）。

## 見ないもの

- 通知の件数（系列ごとの数え方が仮置き）。
- 失効済みのセッションに残る系列の削除での扱い（契約の文に無い）。
- 系列と credential の結び付き（契約に無いので、別の credential の対照は置けない）。
- アクセストークンの `jti`、台帳の再適用での系列の失効（#7896）。
- 台帳の番号・通知・セッションが同じ単位で戻ることは `effects::effect_cases` が見る。

## 壊した形（`crates/db-tests/tests/mutation/ledger_lineages.rs`）

21 件。どれも系列を足す前の表（`cases`・`effect_cases`）では合格し、系列の表の狙いのケースだけで落ちる。落ちるケースの集合と、理由の末尾の件数まで固定した。

- 削除: 失効させない・最初だけ・最後だけ・別の発行先を残す・`jti` を記録しない・最後の `jti` だけ記録・記録だけして失効させない・登録の系列も失効・残す系列も失効・別の本人も失効・失効済みの passkey で失効させない。
- 復旧の完了: 失効させない・最初だけ・最後だけ・`jti` を記録しない・登録の系列を残す・別の本人も失効。
- 途中で止めた操作: 削除と復旧の完了のそれぞれで、系列の失効が残る・`jti` の記録が残る（別の書き込みで行う形）。

正しい形の対照は、逆順に失効させる形と、操作と読み出しが 1 回おきに `Retryable` を返す形。

既存の壊した形のうち `RevokedRemovalRefused` は、`revoked-passkey-removal-revokes-lineages` でも落ちる。

## PostgreSQL の参照実装

2026-12-29 に手元で `ledger_backed_ops_pg`（`--ignored --test-threads=2`）を流し、16 件が合格した（表は 23 ケース。CI では流れない）。参照実装の合格は組込み先の合格に数えない。
