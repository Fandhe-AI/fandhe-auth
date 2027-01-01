# 無操作の期限をほかの操作にも当てる（#8096・TASK-224）

根拠: `SESS-19`・`SESS-38`・`AUDB-2`・`D-2026-12-27-2` の (3)(a) と #8096 の本文（2026-12-29 の追記を含む）。
結果は参照実装（PostgreSQL・メモリ）と偽の実装の範囲で、行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

## 対象の洗い出し（1 つ目の段）

SQL は `crates/adapter-pg/src/`、メモリは `crates/minimal-host/src/memory_store/`、偽の実装は `crates/db-tests/tests/`。

| 操作（契約の trait） | 参照実装の SQL | メモリ | 偽の実装 | 足したケース |
| --- | --- | --- | --- | --- |
| `AuthCodeStore::exchange_auth_code` | `auth_code.rs` の `EXCHANGE`・`CLASSIFY` | `auth_code.rs` | `refresh_idle_fake.rs` | `session_idle_exchange_cases` の 5 件 |
| `CredentialStore::register_additional_credential` | `session.rs` の `LOCK_ACTING` | `own_session.rs` の `require_acting` | `credential_lifecycle_fake.rs` | `SESS-19/addition-acting-idle` |
| `RecoveryCodeStore::reissue_recovery_codes` | `session.rs` の `LOCK_ACTING` | `own_session.rs` の `require_acting` | `recovery_code_reissue_fake.rs` | `SESS-19/reissue-acting-idle` |
| `InvitationStore::issue_invitation` | `invitation.rs` の `ISSUE` | `redemption.rs` | `invitation_issue_fake.rs` | `SESS-19/issue-acting-idle` |
| `InvitationStore::revoke_invitation` | `invitation.rs` の `REVOKE` | `redemption.rs` | `invitation_issuer_fake.rs` | `SESS-19/revoke-acting-idle` |
| `RevocationStore::revoke_own_session_with_notice` | `revocation.rs` の `LOCK_OWN_SESSIONS` | `own_session.rs` の `require_acting_row` | `session_own_revoke_fake.rs` | `SESS-19/revoke-own-acting-idle` |
| `RevocationStore::revoke_principal_sessions_with_notice` | `revocation.rs` の `LOCK_PRINCIPAL_SESSIONS` | `revocation.rs` の `end_principal_sessions` | `session_own_revoke_fake.rs` | `SESS-19/revoke-others-acting-idle` |

端末の失効の 2 操作は、操作している側だけに条件を足した（`D-2026-12-28-5` の (3)、`D-2026-12-29-1` の (3)(a)）。失効させられる側が無操作の期限切れでも成立することは、同じケースで見る。
他の端末の失効は条件の型（`ActingSessionCondition`）を持たず、`keep_session` を操作している側として扱う。本体の呼び出しは `revoke_other_sessions` だけで、そこでは現在のセッションを渡す。
残す行が絶対期限切れで無操作の期限の内なら、今までどおり成立する（この段では変えていない）。（→ 2026-12-30: 2 つ目の PR で拒否に変えた。下の「他の端末の失効の絶対期限とスコープ」）
2026-12-30: `keep_session` の絶対期限とスコープは、この操作ではまだ見ない。条件を足すことは利用者の答えで決まった（`D-2026-12-30-6` の (3)(i)。番号 162）。#8096 の 2 つ目の PR で入れる。（→ 同日に入れた。下の「他の端末の失効の絶対期限とスコープ」）
2026-12-30: 他の端末の失効は残す行も先にロックするので、本人の行を後で取る復旧の完了とは逆順になりうる。そのときは `Retryable` になる。
`PrincipalScopeSeed` の準備は、セッションを操作の時刻で無操作の期限の内に置く義務を足した。

`ActingSessionCondition` を使うが、この段で直すコードが無いもの:

- 連絡先の変更（`crates/core/src/contact_change.rs` の `ContactChangeEffect`）: 条件を持つだけで、保存の trait と実装がまだ無い（TASK-253）。実装する時の条件は `ActingSessionCondition` の doc に従う。

`ActingSessionCondition` を使わない重要な操作（決定が必要。変えていない）:

- passkey の削除（`delete_passkey_with_session`）: 書き込みは `revoke_credential_with_notice` で、操作中のセッションの条件を引数に持たない（`passkey_delete.rs` の `TODO(#7965)`）。（→ 2027-01-01: passkey の削除の書き込みに操作中のセッションの条件が入った〔#7992〕。上の文は記録した時点のもの。今の形は `docs/records/t618-ledger-operations.md` の 2027-01-01 の追記）
  手前の確認は認証時刻の読み取りで、無操作の期限の分は 2 つ目の段で扱う。書き込みの条件にはならない。

2 つ目の段（未着手）: 再認証の記録、スコープの割り当て、値の入れ替え、認証時刻の読み取り、本人のセッションの一覧、復旧セッションの長さの上限の契約テスト。（→ 2026-12-30: 再認証の記録・スコープの割り当て・値の入れ替え・認証時刻の読み取り・一覧は 3 つ目の PR で入れた。下の節。復旧セッションの長さの上限の契約テストは残る）

決定の一覧に無い、セッションの有効性を見る書き込み（変えていない）: 復旧の開始と完了（復旧セッション）。認可コードの発行は、契約がセッションの有効性を条件にしない。
復旧の開始と完了の無操作の期限は、今の参照実装では絶対期限より先に来ないので実害が無い。組込み先が短い長さを書く場合は #8096 の 2 つ目の段で見る。（→ 2026-12-30: 本体の入口は復旧セッションを 15 分までに限るので、この範囲では正しい。保存の口を直接呼んで 1 時間より長い期限を置くと、無操作の期限が先に来て、照会は拒否し完了は通る。#8096 で見る）

## 決めたことでなく、そろえたこと

- 条件は未失効・絶対期限と同じ 1 つの操作の中で見る。和を `i64` で表せない行は満たさない（#1135 と同じ形）。
- 交換の拒否は、契約の doc の「結び付いたセッションが無効なとき」と同じ（`Expired`。どの行も変えず、コードを消費しない）。消費済みの再提示は、時刻とセッションの状態によらず再利用として系列を失効させるまま。
- 成立した書き込みが最後の操作の時刻を進めることは、契約にも決定にも無いので足していない。ケースも見ない。

## 確かめ

- 偽の実装の壊し方（条件なし・ちょうどを通す・長さ 30 分固定・飽和の和・拒否で時刻を進める、交換は期限を消費済みより先に見る形も）は、前からあるケースには合格し、足したケースだけで落ちる。
- 作成時刻か認証時刻を起点にする壊し方は、延長の場面を足す前の表に合格し、足した後は延長の場面で落ちる。ログイン直後の行では 2 つの時刻は同じで、偽の実装は両者を区別しない。
- 重複を条件より先に見る壊し方（追加・再発行・招待の発行）と、端末の失効の壊し方（条件なし等に加え、失効させられる側にも条件を足す・拒否で対象・記録・通知を変える）も、足す前の表に合格した。
- 交換の壊し方 3 つ（切れたセッションの不一致の提示がコードを消費する・スコープを期限より先に見る・期限の後の再提示で系列を失効させない）は、偽の交換に照合とスコープを足した上で、前からあるケースで落ちる。
- 直す前のメモリと PostgreSQL の参照実装は、5 つの操作すべてで足したケースが不合格だった。
- 足したケースの置き場は既存の表なので、表を流す回数は増えない。

## 準備の行が絶対期限の確かめを隠していた件

- 準備の SQL と準備の口が、無操作の長さを「期限 − 作成」と 1 時間の小さい方にしていた。期間が 1 時間以下の行は無操作の期限が絶対期限と同じ時刻になり、絶対期限の条件が欠けても拒否された。
- 長さをいつも 1 時間にした（`adapter-pg` の `SEED`、メモリの `seed_*` と試験の準備、`refresh_idle_fake.rs`）。コードの期限の表（`expiry_boundary`）はセッションの作成をコードの期限の 30 分前にした。期待は変えていない。
- 参照実装の SQL から絶対期限（コードの期限の表はコードの期限）の条件を外すと、直す前は `refresh_lineage_pg`・`auth_code_pg`・`token_contract_pg` の失効と期限切れのケース・`expiry_boundary_pg` が合格し、直した後はそれぞれ不合格になった。外した条件は戻した。
- 変えていないもの: `token.rs` の `SEED_SESSION`（期間が 24 時間で重ならない）、復旧セッションの作成（参照実装の操作で、準備ではない）。

## PostgreSQL の結果（直した後）

- `adapter-pg` の `--ignored --test-threads=2`。`refresh_concurrent_ratio_pg` を除く 124 対象を流し、122 対象が合格、2 対象が不合格（終了コード 101）。
- `session_renewal_tokens_pg`: 交換のケースの件数の期待が古かった（5 を 6 に直した）。流し直して 6 件合格（終了コード 0）。
- `principal_scope_pg`: 不合格は 7 件。土台の準備がセッションを操作の 1 時間前（無操作の期限ちょうど）に作る。変更前（e07fcbccb）でも 1 件（回転が `Expired`）が落ち、残り 6 件は他の端末の失効に足した条件が残す行を期限切れとするため。準備を直した #8270 の版のファイルを当てた複製では 12 件合格（終了コード 0）。

## main を取り込んだ後の PostgreSQL の結果（2026-12-30）

`14953e99a` で、`adapter-pg` の `--ignored --test-threads=2` を 125 対象（`fault-injection` つき）すべて流した。

- 124 対象が合格（372 件）。上の 2 対象も合格した。
- `refresh_concurrent_ratio_pg` の 1 件が不合格（終了コード 101）。10 回の実行時間の最大が 40.0 秒、最小が 10.5 秒で、比の上限 3 倍を超えた。デッドロックは 0 件。同じ計算機で別のビルドと試験が並行していた。原因は確かめていない。
- その 1 件だけを `c88b76988` で 2 回流し直した。
  - 1 回目は不合格（終了コード 101）。最大 40.6 秒、最小 9.8 秒。1〜8 回目は 9.8〜12.8 秒で、遅い 2 回は別の試験を始めた頃と重なる。負荷は記録していない。
  - 2 回目は合格。最大 15.5 秒、最小 5.8 秒（2.7 倍）。計算機の 1 分の平均負荷は 2.8〜5.3 だった。デッドロックは 2 回とも 0 件。
- 回転の実装（`rotate_refresh` の SQL）は、この PR で変えていない。

## 他の端末の失効の絶対期限とスコープ（2026-12-30。2 つ目の PR）

根拠: `D-2026-12-30-6` の (3)(i)（番号 162。厳しくする向き）と (4)(j) の読み。結果は参照実装と偽の実装の範囲で、行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

- 直した所: 契約の文（`revocation.rs`）、PostgreSQL の `LOCK_PRINCIPAL_SESSIONS`、メモリの `end_principal_sessions`、ケース `SESS-28/revoke-others-acting-validity`。
- 未割り当てのスコープも拒否する（作業者の読み）。決定は種類を「通常か復旧用か」と書く。1 件を選ぶ失効と本体の `revoke_other_sessions` は未割り当てを拒否していて、条件をそろえるという決定の理由に合わせた。違えば利用者の判断で直す。
- 足す前の表（11 件）に合格し、足した後はそのケースだけで落ちる壊し方: 絶対期限を見ない、ちょうどを通す、復旧用を通す、未割り当てを通す、失効済みや他の本人の残す行でも拒否する、拒否で 1 件失効させる、拒否で記録を書く、残す行が無い呼び出しに当てる、失効させられる側にも当てる。
- 失効させられる側の未割り当てを残す形は、前からの `SESS-19/revoke-others-acting-idle` が落とすので、壊し方は期限切れと復旧用を残す形にした。
- 拒否で系列だけを失効させる形は、このケースでは見ない（新しい条件では系列を読み返さない）。無操作の期限の拒否の系列は `SESS-19/expired-keep-lineages` が見る。
- 条件の確認と失効を 2 つの操作に分けた形（`AUDB-2`）も、このケースでは見ない（順に呼ぶだけで、途中に変更を挟む口が無い）。無操作の期限の条件も同じ。上の項とあわせて #8096 で追う。
- PostgreSQL では、`LOCK_PRINCIPAL_SESSIONS` の条件を 1 つずつ崩した（絶対期限を外す、ちょうどを通す、スコープを外す、復旧用を通す、未割り当てを通す）。どれもこのケースだけが不合格になり、戻した形は合格した（`session_contract_pg` の個別失効の表）。
- PostgreSQL の表は同じ保存先を使い、記録の件数を時刻で数えるので、このケースの操作の時刻はほかのケースと重ねない。
- `revocation_notice_pg` の準備は、残すセッションに通常のスコープを持たせた（期待は変えていない）。

## 再認証・値の入れ替え・スコープ・認証時刻・一覧（2026-12-30。3 つ目の PR）

根拠: `SESS-19`・`D-2026-12-27-2` の (3)(a)。結果は参照実装と偽の実装の範囲で、行の確定にも組込み先の合格にも数えない（`ACPT-7`）。

| 操作 | 参照実装の SQL | メモリ | 拒否の返し方 | ケース |
| --- | --- | --- | --- | --- |
| `record_session_reauthentication` | `REAUTH` | `session_value.rs` の `reauthenticable` | `Expired` | `SESS-19/reauth-idle` |
| `assign_session_scope` | `ASSIGN_SCOPE`・`CLASSIFY_SCOPE` | `put_session_scope` | `Expired`（保存済みの行でも） | `SESS-19/scope-assign-idle` |
| `session_authentication` | `READ_AUTH` | `session.rs` | `Ok(None)` | `SESS-19/auth-read-idle` |
| `renew_session_value` | `RENEW` | `reauthenticable` | `Expired` | `SESS-19/renew-idle` |
| `list_principal_sessions` | `LIST_PRINCIPAL` | `session.rs` | 行を出さない | `SESS-19/list-idle` |

- 条件は、未失効・絶対期限と同じ 1 つの文（メモリは同じロック）の中で見る。
- `rotate_session_with_notice` には足していない。旧い行への操作は失効で、決定は失効に条件を足さない。足すと、無操作の期限が切れた旧い行が失効せず、記録・通知・系列の失効が出なくなる。この形（条件を足した実装）を落とすケースは無い。
- 一覧から外れた行は 1 件を選ぶ失効の画面に出ない。本人単位の失効と他の端末の失効は今までどおり対象にする。
- `keep_session` を含む失効の操作、復旧の開始と完了、成立した書き込みが最後の操作の時刻を進めるか、復旧セッションの長さは変えていない（#8096）。
- ケースは前からある 3 つの表に足し、表を流す回数は増やしていない。`reauthentication_cases` の型の条件に `SessionValueHashSource` が増えた。
- ケースの本人と系譜の先頭の番号は 0xFD。
- 足す前の表に、各操作の条件を壊した偽の実装（条件なし・ちょうどを通す・長さ 30 分固定・飽和の和・拒否で時刻を進める・作成時刻起点・認証時刻起点）は合格した。例外は、値の入れ替えの 30 分固定だけで、前からある 2 件も落とした。足した後は、その操作のケースが落ちる。認証時刻の読み取りを作成時刻か認証時刻の起点にした形は、延長した行を読み返す再認証とスコープのケースも落ちる。
- 前からある壊し方の期待の番号は、足したケースの分を増やした。合格に変わった番号は無い。
- 前からあるケースの準備を 1 つ変えた。`SESS-18/lifetime-within-limit-accepted` は、延長せずに絶対期限（24 時間）の直前の一覧を見ていた。一覧が切れた行を出さなくなるので、直前まで 10 分おきに延長して保つ形にした。期待（直前は 1 件、期限ちょうどは 0 件、時刻は渡した値）は変えていない。そのために `session_lifetime_cases` の型の条件に `SessionValueHashSource` が増え、`touch_session` も呼ぶ。準備の口 `SessionPresentedSeed` が置く行の無操作の期限の長さは 10 分より長くする。
- 静的な走査（`HAPR-9`）は、`pub(super)` の関数の名前に判定の語があると型の条件まで解こうとする。再認証のケースは、ほかの再認証のケースと同じく `reauth.rs` の非公開の関数に置いた。走査は変えていない。
- 参照実装では、6 つの文（`LIST_PRINCIPAL`・`REAUTH`・`RENEW`・`READ_AUTH`・`ASSIGN_SCOPE`・`CLASSIFY_SCOPE`）の条件を 1 つずつ外した形と、ちょうどを通す形の 12 通りで、その操作のケースだけが落ちた（`session_contract_pg`。手で 1 回流した結果で、常設の変異ではない）。
- 足したケースが見ないもの: 条件の確認と書き込みを 2 つの操作に分けた形（`AUDB-2`）、期限の和を表せない行の拒否でスコープや値が変わる形。#8096 で追う。
- 拒否で変更の記録だけを書く形（HOST-11）は、監査の指摘の後に `AAUD-36/rejected-renew-leaves-no-record` に段を足して塞いだ。値の入れ替え・再認証の記録・スコープの保存を、無操作の期限だけが切れた行に出し、記録が 0 件であることを見る。足す前の表は、この形の偽の実装 3 つに合格した。
- 同じ指摘で、このケースの表の行の寿命を 1 時間から 55 分にした。無操作の期限と同じ時刻だと、絶対期限の拒否のときだけ記録を残す形が合格するためである（直す前は合格し、直した後は不合格になることを偽の実装で確かめた）。
- ほかの表の重なりは、メモリの参照実装で、セッションの有効性を見る 12 か所の絶対期限の条件を 1 つずつ外した形と、無操作の期限も外した形を比べて調べた（`minimal-host` の試験。手で 1 回流した結果）。両方を外したときだけ落ちるのは無操作の期限そのものを見るケースで、絶対期限の境界が隠れたケースは残っていない。限り: 1 つのケースは最初の不合格の段で止まる。メモリが流さない表と、参照実装の SQL そのものは、この比べ方では見ていない。PostgreSQL の試験が自分で置く行は、読んで確かめた範囲で、絶対期限の時刻で拒否を見るものが無いか、延長してから見る（`session_clock_skew_pg`）。
