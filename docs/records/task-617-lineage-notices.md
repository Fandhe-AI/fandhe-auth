# TASK-617: 系列の失効の通知の数え方と、失効済みのセッションの系列（#8256）

2026-12-31 の記録。対象は `AUDB-18`・`AUDB-47`。決定は `D-2026-12-31-3` の (3)(s)(t)(u)。試験の合格は、行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 契約に書いたこと

- 系列の失効の通知は、新しく失効した系列ごとに 1 件。既に失効済みの系列には書かない（(3)(s)）。
- passkey の削除は、`keep_session` に渡していない失効済みのセッションに残る系列も失効させる。`jti` も記録する（(3)(t)）。
- 復旧の完了が失効済みのセッション・登録の系列も含むことは、推奨で進めた扱いで、利用者の最後の確認の前。spec の決定ではない。#8256 のコメントには問いだけがあり、答えは書かれていない。
- 期限切れで未失効の系列も「新しく失効した系列」に数える（Claude の案。参照実装は期限を見ない）。

## 足した契約テスト

- `AUDB-47/credential-delete-revoked-session`: 台帳の記録を付けない削除。印だけ立てたセッションの系列が失効し、通知が 1 件積まれる。`keep_session` が無い形と、別の有効なセッションを残す形。
- `AUDB-18/recorded-removal-revokes-revoked-session-lineages`: 記録を付けた削除の同じ形。通知の出る失効対象が残るように、有効なセッションを 1 件足して組む。
- `ledger_backed::lineages::lineage_cases`: 系列ごとの通知の数（読み返し `RefreshLineageNoticeReadBack`。仮称）。通知の宛先と中身は見ない。

## 壊した形

直す前の表では、足した壊した形（偽の実装の 7 つと、記録なしの削除の 1 つ）はどれも合格した。直した後は次のとおり落ちる。

| 壊した形（偽の実装） | 落ちるもの |
|---|---|
| 渡していない失効済みのセッションの系列を残す（記録あり） | 記録を付けた削除の新しいケースだけ |
| 同じ形（記録なし） | `credential-delete-revoked-session` だけ |
| 通知を操作ごとに 1 件・系列ごとに 2 件・`jti` ごと・失効済みの系列にも | 系列の失効を見る 8 ケース（通知の数） |
| 復旧が登録の系列の通知を書かない | 復旧の 3 ケース |
| 失効済みのセッションの系列の通知を書かない | 失効済みの持ち主を含む 3 ケース |

PostgreSQL の参照実装を一時的に壊した確認（確認の後に戻した）:

- 削除が失効済みのセッションの系列を残す: 記録を付けた表の 2 ケース（失効済みの `keep_session`・新しいケース）と、記録なしの表の 2 ケースが落ちた。
- 系列の通知を 1 操作 1 件にする: 記録を付けた表の系列の失効を見る 8 ケースが、通知の数で落ちた。

## 追跡先の移し方

- 回転と記録つきの削除・復旧の同時実行: #1563。
- 失効の時刻の値と二重、未使用の行を消す保存先、再利用で同じセッションの別の系列、削除の後の API Key の失効の番号: #8304。
- 再適用の同じ操作でのセッション・refresh・登録の失効: #8324。

## まだ見ていないもの（#8364 へ移した。移し先は Claude の案）

- 記録を付けた削除で残したセッションの作成時刻と絶対期限（`SESS-34`）を見ていない。
- 台帳の記録を付けない復旧の完了の後の、消費済みの値の再利用の判定を見ていない。
- 確定の後に系列だけを別に失効させる形の調査をしていない。
- 交換で始まる系列の、再提示の失効の通知の件数と、系列の通知を見ていない。

## ほかの記録への注（大きさの上限のため、ここに書く）

- `task-594-rotation.md` の「通知なしの `revoke_session` の後のコードの再提示」は、系列の通知の数え方が (3)(s) で決まった。通知なしの失効の後の再提示の扱いは #2370 へ移す（(3)(u)）。
- 接頭辞 `task-608-` を付けた `principal-revocation.md` が仮置きと書く系列の通知の数え方は、(3)(s) で決まった。

## 追記（2027-01-01・#8364）

上の「まだ見ていないもの」の 4 件の扱い。試験の合格は行の確定にも組込み先の合格にも数えない（`ACPT-7`）。名前と id は仮称で人の確認待ち。

### 足した契約テスト

| 表 | ケース |
|---|---|
| `ledger_backed::lineages::lineage_cases` | `SESS-34/recorded-removal-keeps-acting-session-times`、`AUDB-18/recovery-without-record-revokes-lineages` |
| `revoked_lineage_notice_cases` | `AUDB-47/session-revocation-lineage-notices`、`AUDB-47/own-session-revocation-lineage-notices`、`AUDB-47/agent-registration-revocation-lineage-notices` |
| `revoked_lineage_interrupted_cases` | `AUDB-18/interrupted-session-revocation-keeps-lineages`、`AUDB-18/interrupted-agent-registration-revocation-keeps-lineages` |
| `code_lineage_notice_cases` | `AUDB-18/exchange-lineage/code-replay-notices`、`AUDB-18/exchange-lineage/reuse-notices`、`AUDB-47/exchange-lineage/session-revocation-notices` |

- 作成時刻と期限の読み返しは、削除の表の `CredentialDeleteSessionTimesReadBack` を使う。`lineage_cases` と `suite::ledger_backed` の型に足した。
- `suite::token` は 3 表を流し、型に `RefreshLineageNoticeReadBack` と `RevocationInterruptedRevoke` を足した。途中の失敗の表は `suite::revocation` でなく `suite::token` に置いた。系列を置く口と読み返しは `suite::token` の型にそろっていて、増える型が 1 つで済む（`suite::revocation` に置くと 6 つ増える）。
- 注入点 `RevokeInjection::AfterRevoke` は、系列の失効と `jti` の記録の書き込みより後と、doc に明記した。
- 通知の数の 2 表は、期限の切れた系列を含まない。期限切れで未失効の系列の数え方は上の Claude の案のままで、この 2 表では見ない。
- 壊した形は、通知なし・2 件・失効済みや対象外の系列にも・呼び直しでも、などで、狙いのケースが落ちる（`crates/db-tests/tests/` の偽の実装）。

### 確定の後に系列だけを別に失効させる形の調査

- 記録を付けた削除・復旧の完了: 途中で止める口が本番と同じ並びを流し、系列の点が別の書き込みより後にあれば、既存の `AUDB-18/interrupted-recorded-*-keeps-lineages` が落ちる形になる。
- コードの再提示と、登録が持ち主の系列の refresh の再提示は、途中で止める口があり、既存の表が系列まで見る（`AUDB-52/exchange-lineage/interrupted`・`AUDB-55/reuse-injection`）。
- 1 件のセッションと登録 1 件の失効は、上の途中の失敗の表を足した。止めた後にもう一度流した失効で `jti` が全件記録されることも見る（登録 1 件の失効の `jti` の記録は、これまでどの表も数えていなかった）。偽の実装では、持ち主の失効だけが確定する形・系列の失効や通知や `jti` の記録だけが残る形・注入が効かない形が落ちる。
- どの口も、全部の点が最初の確定の前にある作りは分からない。2 回に分けて確定する実物の保存先では確かめていない。
- ログインでの値の入れ替えは、既存の `AUDB-2/rotate-injection` が途中で止めて系列まで見る。
- 自分のセッションの個別の失効・接続単位の失効・系列 1 本の失効と、セッションが持ち主の系列の refresh の再提示は、途中で止める口が無い。戻った後の読み返しでは区別できない。`RevocationStore` の doc の「組込み先がコードで確かめること」に書いた。口を足すかは決めていない（利用者に伺う）。

### 以前の記録との対応（大きさの上限のため、ここに書く）

`t617-lineage-effects.md` が「見ない」とした 2 つのうち、記録を付けた削除の後の残すセッションの作成時刻と絶対期限（`SESS-34`）は見るようにした。確定の後に系列だけを別に失効させる形は、上の調査の範囲で見る。

### 参照実装の読み返し

`crates/adapter-pg` の系列の通知の読み返しは `refresh_tokens` の行から系列を引く。行を消さないこの参照実装だけに使う前提を doc に書いた。
