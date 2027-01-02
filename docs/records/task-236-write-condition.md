# TASK-236 書き込みの時の操作中のセッションの条件

同じ場所の鮮度の記録（`TASK-236`）の続き。根拠は `SESS-38`・`AUDB-49`・`AUDB-2`・`LIFE-28`・`LIFE-29`・`D-2026-12-26-1` の (3)(l)。

## 1. 復旧コードの発行（#7991。2026-12-26）

- `RecoveryCodeReissue` が `ActingSessionCondition` を持ち、`reissue_recovery_codes` の実装は、発行と同じ原子的な操作の中で条件を確かめる。鮮度の窓は見直さない。
- セッションなしの発行の道は無い。最初の発行も同じ入口を通る。復旧の完了は `RecoveryFlowStore::complete_recovery` で、今回は変えていない。
- PostgreSQL の参照実装は、本人のアドバイザリロックの後に操作中の行を `FOR SHARE` で読み、その後で旧いコードを失効させる。

検証（2026-12-26。参照実装・試験専用の実装での確認で、組込み先の合格にも確定にも数えない。`ACPT-7`）:

- 条件の契約ケース 3 件（`reissue_condition_cases`）を、メモリの実装と PostgreSQL の参照実装で通した。
- 競合の試験（`recovery_code_session_race_pg.rs`。`--ignored`）は 2 件とも通った。`FOR SHARE` を外す手元の変異では 2 件とも失敗した（変異はコミットしていない）。

残り・未決（決める人は利用者）:

- passkey の追加（#7990）・削除（#7992）の分と、5 操作の走査・記録のまとめ（#7993）。
- ほかの書き込みに条件を足すか、アイドルの期限（`SESS-19`）を条件に含めるか。
- 名前と置き場（`LIB-15`）、拒否に `AlreadyConsumed` を使うこと、条件を衝突より先に判定すること（Claude の案）は、人の確認待ち。
- `AUDB-49`・`LIFE-28`・`LIFE-29`・`SESS-38` のステータスは変えていない。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

## 2. 確認と書き込みを分けた実装を落とすケース（#8065。2026-12-27）

事後の確認（1 章の実装への追記）:

- #8044 のマージ（`9d0e02dfd`。2026-12-26）の後の監査は高 0・中 0・低 3。出典は #8065 の本文。AI による一次監査で、安全の確定ではない（`CG-2`）。
- `main` の `f1be3a7c` を取り込んだ head `080bdb81` で流し直した PostgreSQL の試験（`--ignored`）は `recovery_code_pg`・`recovery_sha256_pg`・`recovery_code_session_race_pg`・`recovery_code_contract_pg`・`profile_ops_pg`・`storage_dump_pg`・`storage_dump_m4_2_pg`・`serializable_consume_once_pg` で、終了コード 0。ほかの `--ignored` は流していない。出典は #8044 の本文。

この変更（名前と形は Claude の案で、人の確認待ち）:

- 口 `RecoveryCodeInterleavedReissue`・`CredentialInterleavedAddition`・`OwnRevocationInterleavedChange` と型 `InterleavedOperation`・`InterleavedOutcome` を足し、復旧コードの発行の表を 3 件から 5 件、passkey の追加の表を 5 件から 7 件、個別失効の表を 7 件から 9 件にした（確認の後の失効と値の入れ替え）。
- 値の入れ替えのケースは、`SessionId` が変わらず同じ行を指し続ける実装だけは成功を許す（`SessionId` と値の関係は未決。`TASK-213`）。passkey の表にも `renew_session_value` を使う形が入った。
- 復旧コードと passkey の挟むケースは `Retryable` を許さず、`AlreadyConsumed` だけを合格にする。個別失効は、未知の対象と同じ拒否か、何も反映しない `Retryable` を許す。
- PostgreSQL の参照実装は、試験の DB にだけ入れるトリガーと advisory lock で、実際の操作を commit の前で止める（`tests/common/acting_change.rs`。`src/` は変えていない）。
- `recovery_code_session_race_pg` に、全失効・復旧の完了・値の入れ替えを相手にする試験（相手が先・発行が先）を足した。

検証（2026-12-27。参照実装・試験専用の実装の確認で、組込み先の合格にも確定にも数えない。`ACPT-7`）:

- 分けた偽の実装（復旧コード・passkey・個別失効）は、足したケースで不合格になる。復旧コードと passkey は足す前のケースを全て通り、個別失効は足す前の同時のケースでも落ちる。
- `--ignored` の `recovery_code_session_race_pg`（3 回追加で流した）・`recovery_code_contract_pg`・`credential_additional_pg`・`session_contract_pg`・`recovery_code_pg`・`recovery_sha256_pg`・`recovery_start_concurrent_pg`・`profile_ops_pg`・`serializable_consume_once_pg`・`storage_dump_pg` は終了コード 0。
- 手元の変異（コミットしていない）: `LOCK_ACTING` の `FOR SHARE OF s` を外すと、復旧コードと passkey の挟むケースと、全失効・値の入れ替えを相手にする競合の試験が落ちる。復旧の完了は本人の advisory lock で直列になるので落ちない。`LOCK_OWN_SESSIONS` の `FOR UPDATE OF s` を外すと、個別失効の挟むケースと同時のケースが落ちる。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

残る限界と未決（決める人は利用者）:

- 口を正しい位置に挟まない実装（契約の操作を呼ばずに拒否を返す形を含む）は検知しない。`SessionId` が入れ替えで変わらない実装の分割は、失効のケースだけが見る。複数接続・複数プロセスの並行（`AUDB-15`）は実装の試験が持つ。
- PostgreSQL の競合の試験を CI に載せるか。招待の `InterleavedWrite` を共通の型へ寄せるか。
- `SESS-38`・`AUDB-2`・`AUDB-49`・`AUDB-54`・`SESS-29` のステータスは変えていない。

### 監査と AI レビューの指摘の直し（#8129。2026-12-27）

監査の結果は高 0・中 2・低 6（呼び出し元の報告。AI による一次監査で、安全の確定ではない。`CG-2`）。AI レビューは P1（試験の復旧コードの秘密部を `String` で持って `.await` を跨ぐ）と P2（`drive` の待ちの上限と相手の特定）。

直したこと（上の記述は直しの前の版のもので、書き換えない）:

- 復旧コード・passkey の追加・招待の挟むケースは、何も反映しない `Retryable` を許す。何も変わっていないことを確かめてから、同じ条件の普通の操作を上限つき（`save_retrying`）で呼び直し、その結果で判定する。上の「`Retryable` を許さず」はこの形に改めた。偽の実装に、書かずに返す形（通る）と、書いて返す形・返し続ける形（落ちる）を足した。招待の偽の実装は、書かない形と書く形の 2 つ。
- 値の入れ替えで成功するケース（復旧コードと passkey）は、書き込みが反映されたことを読み返す。書かずに成功を返す偽の実装が落ちる。
- 個別失効の挟むケースは、`Retryable`・拒否のときに、対象宛ての通知と失効の時刻の記録が増えていないことを読み返す。表の境界に `SessionRevocationReadBack` と `SessionNoticeTargetSeed` を足した（`suite::session` の境界には既にある）。
- passkey の追加と個別失効に、書き込みを先に始める逆順の試験を足した（`drive_write_first`。`acting_change` の doc と CHANGELOG の移行にも書いた）。
- `drive` は、待つ接続を `pg_blocking_pids` の相手で特定し（2 本以上は不合格）、確定の後の待ちに 30 秒の上限を置く。
- 競合の試験の復旧コードの秘密部は `SecretString` で持つ。偽の実装のセッション ID は `SessionId` で持つ。`expect_not_accepted` は保存先の誤りを別の文にする。

検証（2026-12-27。対象はこの PR の直しの後の版で、同じ内容を `d31a365a` としてコミットした。参照実装・試験専用の実装の確認で、組込み先の合格にも確定にも数えない。`ACPT-7`）:

- `--ignored` の `recovery_code_session_race_pg`（4 件）・`credential_additional_pg`（3 件）・`session_own_revoke_pg`（7 件）・`session_contract_pg`（16 件）・`recovery_code_contract_pg`（4 件）・`invitation_contract_pg`（7 件）は全て通った。足した逆順の試験 2 件は 5 回繰り返して全て通った。
- 手元の変異（コミットしていない）: passkey の追加と個別失効の確認と書き込みを 2 つのトランザクションに分けると、足した逆順の試験が落ちる。このとき passkey の追加の表は全て通り、個別失効の表は挟むケースを通る（同時のケースだけが落ちる）。`LOCK_ACTING` の `FOR SHARE OF s` を外す変異と `LOCK_OWN_SESSIONS` の `FOR UPDATE OF s` を外す変異は、直しの後の版でも落ちる。

- 監査の 2 回目（`d31a365a`）は高 0・中 0・低 4 で、直した（`efc90948`）。3 回目（低の直しと、#8118・#8130 を重ねた内容）は高 0・中 0・低 2 で、記録と PR の本文の追記だけ。
- #8118・#8130 を重ねた内容で流し直した結果: `cargo test --workspace --locked` は 7545 passed・0 failed・369 ignored。PostgreSQL の `--ignored` は `recovery_code_session_race_pg`（4 件）・`credential_additional_pg`（3 件）・`session_own_revoke_pg`（7 件）・`session_contract_pg`（16 件）・`recovery_code_contract_pg`（4 件）・`invitation_contract_pg`（7 件）・`recovery_flow_contract_pg`（1 件）が全て通った。`make check` の中身・`make lint`・`make secret-scan`・`make secret-expose` は終了コード 0。
- 監査の 4 回目（#8133 の件数の表と合わせた内容）は高 0・中 0・低 2 で、記録の追記と、値の入れ替えで `SessionId` が変わらない偽の実装を件数の表にも流す確かめを足した。
- #8133 と合わせた最終の内容で流し直した結果: `cargo test --workspace --locked` は 7551 passed・0 failed・378 ignored。PostgreSQL の `--ignored` は 9 対象・51 件（`session_own_revoke_pg` 8・`session_own_revoke_race_pg` 4・`session_own_revoke_deadlock_pg` 3・`credential_additional_pg` 3・`recovery_code_session_race_pg` 4・`session_contract_pg` 17・`recovery_code_contract_pg` 4・`invitation_contract_pg` 7・`recovery_flow_contract_pg` 1）で失敗 0。確認と書き込みを分ける変異は、合わせた後の版では流し直していない（逆順の試験の門と確かめは変えていない）。（→ 2026-12-28: この「最終の内容」は #8135・#8136 を取り込む前の版を指す〔PR #8129 の監査の 5 回目の指摘〕。取り込んだ後の head では PostgreSQL の試験を流し直していない〔PR #8129 の本文〕。上の文は記録した時点のもの）

残る限界:

- PostgreSQL の参照実装は挟むケースで `Retryable` を返さないので、呼び直しの道は偽の実装だけが通る。
- 個別失効の読み返しは、対象宛ての通知と失効の時刻の記録だけ。同時のケース（`mutual-revocation-ends-only-one`）の負けた側の `Retryable` は、勝った側の記録と数で分けられないので読み返していない。
- `drive` は書き込みの接続の番号を保存先から受け取れないので、割り込みの接続を直接の相手にして待つ 1 本を書き込みとみなす。試験の DB をほかが使わないことが前提。

## 3. 5 操作の入口の走査と、操作ごとの残り（#7993。2027-01-01）

### 3.1 走査

場所は `crates/core/tests/important_operation_gate_scan.rs`（`sess_38_entries_use_only_conditional_writes` と対照の `the_scan_detects_unconditional_writes`。表の名前は仮置き。`LIB-15`）。

- 保存の操作の名前は、名が `Store`・`Ledger` で終わる trait の操作と、`ledger_append.rs` の行頭の `pub(crate) async fn`・`async fn` から導く（`main` の `b8ac0f8de` を取り込んだ版で trait 26 件〔操作の無い `RateLimitStore` を含む〕・名前 112 個）。
- 5 操作の入口のファイルに現れる操作と件数が、表と完全に一致する。削除は台帳先行の入口 `remove_credential_ledger_first` の本体も固定する。
- 入口の関数は `into_acting_session()` を 1 回だけ、関門の後で呼ぶ。入力の型は `acting: ActingSessionCondition` を持ち、契約の操作はその型を受ける（連絡先は契約が無いので型だけ）。
- `start_passkey_add` は表に入れない。state の発行と消費（`WebauthnStateStore`）は補助関数の中で、credential を増やさず、条件を持たない。

限界:

- 発見的な走査で、別名・マクロ経由・ほかの module の補助関数の中の書き込みは見えない。人のレビュー（`TASK-83`）の代わりにならない。
- 5 操作の入口のファイルと削除の中継だけを見る。新しいファイルに足した入口は、`SITES` にある語を呼ぶときだけ落ちる。
- 契約の操作や入力の型に、条件を無視させる引数・欄を足す変更は見ない（条件の欄と型の名前が残れば通る）。
- 行の途中のコメント・ブロックコメント・文字列の中の名前も数える。余分な名前は落ちる側だが、消した呼び出しの代わりに残すと通る。
- 名が `Store`・`Ledger` で終わらない trait の操作は見ない。`ledger_append.rs` の `async fn` でない補助関数も見ない。
- 連絡先は条件つきの値を `ContactChangeEffect` に渡すところまで。招待は `invitation_issue.rs` の保存の実装（`StoreIssue`）まで見るが、`InvitationIssueEffect` の別の実装は見ない。
- 保存の実装が条件を守るかは契約テストが見る。
- 削除は台帳先行で、追記の前は事前確認だけである。追記の後に DB が条件の不成立で拒否すると記録は台帳に残り、再適用で適用される（`ledger_append.rs` の `remove_credential_ledger_first` の doc・#1573）。走査は `write_ledger_first` の件数を固定するだけで、これは見ない。

### 3.2 操作ごと

契約テストは `crates/db-tests/src/contract/`、メモリの実装は `crates/minimal-host/src/memory_store/`、PostgreSQL の参照実装は `crates/adapter-pg/`。

| 操作 | 契約の操作と入力の型 | 契約テスト | 実装（メモリ／PostgreSQL と試験） | 残り |
| --- | --- | --- | --- | --- |
| passkey の追加（#7990） | `register_additional_credential`・`CredentialAddition` | `credential/additional.rs` | `credential.rs`／`src/credential.rs`・`credential_additional_pg.rs` | 通知 #2498・監査の記録 #2451 |
| passkey の削除（#7992・#8390） | `revoke_credential_with_notice`・`CredentialRevocation` | `credential/additional/delete_condition.rs`・`revocation/credential_delete.rs` | `session.rs`／`src/revocation.rs`・`credential_additional_pg.rs`・`principal_scope_pg.rs` | #8324・#1573（済むまで入口を外へつながない）・`TASK-614` |
| 復旧コードの発行（#7991） | `reissue_recovery_codes`・`RecoveryCodeReissue` | `recovery_code/acting_session.rs` | `flow.rs`／`src/recovery_code.rs`・`recovery_code_contract_pg.rs`・`recovery_code_session_race_pg.rs` | この操作に固有の残りは挙げない |
| 連絡先の変更（#7989） | 契約の操作は無い・`ContactChange`（`contact_change.rs`） | 無い | 無い | 保存の契約と実装は `TASK-253`（#1732。#1734〜#1736） |
| 招待の発行（#7989） | `issue_invitation`・`InvitationIssuance` | `invitation/issue.rs` | `identity.rs`／`src/invitation.rs`・`invitation_contract_pg.rs` | 降格で招待が使えなくなる確かめ #8213 |

招待の保存は #7993 の本文では `TASK-245` の残りとしているが、契約・契約テスト・実装は `056faf669`・`26dad48e8` で入っている（#1723 は closed）。

### 3.3 #8044 の監査から引き継いだ 2 点

- 競合の契約テスト: 復旧コードと passkey の追加は、確認の後の失効・値の入れ替えを挟むケースが #8065（PR #8129）で入った。削除の表は形が違い、順の 2 つの削除と重ねた 2 つの削除を見る。確認と書き込みを分けた偽の実装（`DeleteSplitsCheckAndWrite`）は重ねた削除のケースで落ちる。ログアウトや値の入れ替えを確認と書き込みの間に挟む口は削除の表に無く、追加・復旧コードと同等ではない。口を足すと `db-tests` の公開の形が変わるので、ここでは足していない。
- 外向きの種類: 書き込みの時点の拒否（`Rejected(AlreadyConsumed)`）を「セッションが無効」へ写す関数は無い（`ReauthGateRefusal::fold` は関門の拒否だけ）。本番の経路への結線の前に要る残りである。
- 上の 2 点（削除の表の口と、拒否を写す関数）の追跡先は #8407（#7965 の子）で、5 操作を本番の経路へつなぐ前に済ませる（分け方と時期は Claude の案で、決定ではない）。

### 3.4 事実と未決（決める人は利用者）

- `finish_passkey_add` は、条件つきの登録の前に state を消費する。登録が条件で拒否されると、本人は開始からやり直す。追跡先は #8407（#7965 の子）で、その本文の扱いは「推奨で進めた（番号 379。今のまま変えない。最後に利用者が確認する）」。利用者の個別の答えではない。
- 5 操作のほかの書き込みに同じ条件を足すかは未決で、伺う時期は、その操作を公開の口か本番の経路につなぐ前（#7965）。今の入力の型は次のとおり。
  - 条件を持つ: `OwnSessionRevocation`・`InvitationRevocation`・`PrincipalSuspension`・`PrincipalResumption`・`ReinvitationIssuance`（#8399）。
  - 条件を持たない: `ApiKeyStore` の発行・失効、`approve_device_request`・`deny_device_request`、`revoke_agent_registration_with_notice`、`rename_credential`、`link_external_identity`・`unlink_external_identity`、復旧の開始・完了（`RecoveryStart`・`RecoveryCompletion`。セッションのある操作かは問わず、欄の有無の事実）。この一覧は網羅ではない。
- `SESS-38`・`SESS-45`・`AUDB-2` のステータスと確定の範囲は変えていない（`ACPT-7`）。

### 3.5 検証

2027-01-01。組込み先の合格にも確定にも数えない（`ACPT-7`）。

- `cargo test -p fandhe-auth-core --locked` は終了コード 0（4735 passed・0 failed・1 ignored）。走査は 6 件。`make lint`・`make check`・`make secret-scan`（0 件）は終了コード 0。
- 手元の変異（コミットしていない）: `recovery_code_reissue.rs` に `R::revoke_unused_recovery_codes` の参照を足すと、新しい走査と、`SITES` に同じ語を足した出現の固定（`sess_38_writes_have_no_other_call_site`）が落ちた。`finish_passkey_add` を `register_credential` へ戻すと新しい走査も落ちた。
- 手元の変異（コミットしていない）: `ledger_append.rs` に非公開の `async fn` を足して削除の中継から呼ぶと、`sess_38_entries_use_only_conditional_writes` だけが落ちた（`relay surface`）。
- 走査はソースを実行時に読むので、上の `recovery_code_reissue.rs` と `ledger_append.rs` の変異は、組み直さずに組んである走査へ流した。
- `src/` と契約は変えていないので、PostgreSQL の `--ignored` の試験は流していない。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

## 4. 書き込みの拒否の写し先と、削除の割り込みのケース（#8407。2027-01-01）

3.3 の「写す関数は無い」「口は無い」は記録した時点の文で、この章で足した。名前は全て仮称で人の確認待ち（`LIB-15`）。分け方は Claude の案で、決定ではない。

### 4.1 変更

- `ReauthGateRejection::of_acting_write`（crate 内。公開 API は変わらない）: `Rejected(AlreadyConsumed)` だけを「セッションが無効」へ写す（`THRT-25`・`SESS-45`）。渡すのは `ActingSessionCondition` を受ける書き込みの結果だけ。呼ぶ箇所は走査の `SITES` で固定した。
- 5 操作の入口の誤りに `session_rejection` を足し、どの列挙子が条件つきの書き込みの結果かを固定した。連絡先は保存の契約が無いので関門の分だけで、書き込みの拒否は `ContactChangeEffect` の呼び出し側が `of_acting_write` に通す。
- 削除の `Unconfirmed` は内部に残す。`session_rejection` が `Some` でも「削除されなかった」を意味しない。
- 削除の表に、確認と書き込みの間にログアウト・値の入れ替えを挟む 2 件を足した（6 件。口は `CredentialInterleavedRevocation`。`AUDB-2`）。値の入れ替えで旧い `SessionId` が同じ行を指し続ける実装だけは成功を許す（本人とは別の行で、旧い ID の失効が新しい値に及ぶかを見て判定する）。
- 走査の `production()` は、試験の module の開きから行頭の `}` の行までだけを取り除く。

### 4.2 検証

組込み先の合格にも確定にも数えない（`ACPT-7`）。件数と終了コードは PR 本文に載せる。

- 走査の対照は、直す前の `production()` で落ちた。
- 偽の実装: 同時の削除どうしは直列で割り込みに対してだけ分ける `DeleteSplitsAgainstSession` は、足した 2 件だけで落ちた。
- PostgreSQL の手元の変異（コミットしていない）:
  - 操作中の確認を別のトランザクションに分けると、逆順の試験と重ねた削除のケースが落ちた。挟む 2 件は通った（`contract::acting_change` の doc の限界のとおり）。
  - `LOCK_PRINCIPAL_SESSIONS` の `FOR UPDATE OF s` を外すと、挟む 2 件（`injection not effective`）・重ねた削除・逆順の試験が落ちた。

### 4.3 限界と未決（決める人は利用者）

- 削除の表は通知と変更の記録を見ない。口を正しい位置に挟まない実装は検知しない。
- 削除の `Unconfirmed` の条件の拒否を、外向きで関門の拒否と同じ種類にすること。追跡先は #7965。
- 契約の上の `AlreadyConsumed` は、追加の未登録の本人、招待の発行の発行者の失格、削除の本人のものでない passkey も含み、区別せず「セッションが無効」へ写る。追跡先は #7965。
- `finish_passkey_add` の state の先の消費は変えていない（推奨で進めた扱い。番号 379。利用者の個別の答えではない）。
- 5 操作のほかの書き込みに同じ条件を足すかは未決で、伺う時期は、その操作を公開の口か本番の経路につなぐ前（#7965）。再招待の発行は写す対象にしていない。
- 5 操作はどこにも結線していない（`TODO(#1573)`・`TODO(#8324)`・`TASK-614`）。
- 5 操作の書き込みの拒否を `record_failed_attempt_after` に分類して渡す本番の呼び出しは無い。試験 `a_refused_acting_write_is_not_recorded_as_reuse` の前半は試験内の分類による doc の約束の例示で、固定するのは `session_rejection` が `Some` になることまで（本番の分類が `ReuseDetected` に当てないことは固定しない）。
- 版は上げていない（`make api-diff` は署名の変化の終了コード 3 で、破壊的と判定する 1 ではない。`task-717-version-bump.md` の手順 1）。破壊的変更の印と `CHANGELOG.md` の移行の文は付けた。
- `security-auditor` の監査は未実施（この段の実行環境にサブエージェントを起動する手段が無い）。実装者の自己確認だけで、安全の確定ではない（`CG-2`）。
