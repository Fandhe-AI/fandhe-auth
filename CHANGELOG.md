# 変更記録

この repo の公開 crate の変更記録。形は [Keep a Changelog 1.1.0](https://keepachangelog.com/ja/1.1.0/) に沿う。

- `LIB-9` により、deprecated にした項目と削除した項目には、置き換え先と移行の手順を `Deprecated`・`Removed` の節に書く（`D-2026-12-18-4` の (3)(d)）。
- 公開した版はまだ無い。`LIB-9` は最初に公開した版から当てる（同 (3)(b)）。

## [Unreleased]

### Added

- **破壊的変更**: `fandhe-auth-core` の `db_contract::LedgerApplicationStore` に、台帳の番号と一致したと最後に確かめた番号を読む `confirmed_ledger_seq` と、適用済みの番号が渡した番号と等しいときだけ進める `advance_confirmed_ledger_seq`（戻り値は今回一致したかを表す `LedgerSeqMatch`）を必須の操作として足した（既定の実装は無い。`TASK-618` 4/8・`AUDB-70`・`ORST-21`。名前は仮称で人の確認待ち）。PostgreSQL の参照実装（`fandhe-auth-adapter-pg`。試験専用）は `ledger_application_state` に列 `confirmed_seq` と制約を足した。
  確かめた番号を進めるのは `advance_confirmed_ledger_seq` だけで、記録を添えた通常の操作・再適用・印の適用は進めない。渡す番号は呼ぶたびに台帳から読み直し、`Matched` は番号の一致だけで中身の一致を示さない。
  移行: この trait を実装する型は 2 つの操作を足す。記録を添えた passkey の削除と復旧の完了が確かめた番号を進めないことは、下の表 `contract::ledger_backed::cases` が見る。表の定義は初期化の SQL だけで、既存の表は変えない。既存の表に列を足すときの初期値は 0（未確認）にし、適用済みの番号を写さない。
- **破壊的変更**: `fandhe-auth-db-tests` の表 `contract::ledger_application::cases` に、確かめた番号のケース 3 件を足して 12 件にした（`TASK-618` 4/8・`AUDB-70`・`LIB-12`。名前は仮称で人の確認待ち）。
  移行: 適用済みの番号が渡した番号と違うのに進める・戻す、確かめる操作で未適用の記録を越えて適用済みの番号を進める、適用や再適用で確かめた番号を進める、適用済みの番号を確かめた番号として返す、過去に確かめた番号と等しいだけで今回一致したと返す実装は不合格になる。
- **破壊的変更**: `fandhe-auth-db-tests` に、記録を添えた passkey の削除と復旧の完了を流して台帳の 2 つの番号を見る表 `contract::ledger_backed::cases`（6 件）と入口 `suite::ledger_backed` / `ledger_backed_report` を足した（`TASK-618` 4/8・`AUDB-68`・`AUDB-70`・`ORST-16`・`LIB-12`。名前は仮称で人の確認待ち）。既存の入口の境界は変えていない。
  移行: この表を流すには、1 つの型に `TombstoneLedger`・`LedgerApplicationStore`・`RevocationStore`・`RecoveryFlowStore` と準備の `RecoveryFlowSeed` を実装する（型が分かれていれば委譲の包みを作る）。`RecoveryFlowSeed` で入れた passkey は `RevocationStore` の失効からも見えるようにする。記録を添えた削除や復旧の完了で確かめた番号を進める、適用済みの番号を続けて済んでいる所まで進めない、拒否した削除や復旧の完了で番号を変える実装は不合格になる。番号を 2 つ以上飛ばして採る台帳では、番号を進めないことは見つけられない。
- **破壊的変更**: `fandhe-auth-db-tests` の表 `contract::tombstone_ledger::cases` に `AUDB-70/mark-seq-increases` を足して 5 件に、`contract::ledger_application::cases` に `AUDB-70/reapply-marks-changes-nothing` を足して 9 件にした（`TASK-618` 3/8・`AUDB-70`・`LIB-12`。名前は仮称で人の確認待ち）。
  移行: 印の追記で番号を増やさない実装、印を actor なしで保存する実装、印の適用や再適用で接続の状態を変える・適用済みの番号を戻す実装は不合格になる。
- **破壊的変更**: `fandhe-auth-core` の `AuthConfig` に、台帳の印を追記する周期の欄 `ledger_mark_interval`（既定 1 分。1 分を超える値と 0 は拒否。`with_ledger_mark_interval`）を足した（`TASK-618` 2/8・`AUDB-70`）。本体は周期を回さない。
  移行: 既定のままなら変更は不要。
- **破壊的変更**: `fandhe-auth-core` の `db_contract::LedgerApplicationStore` に、印を適用済みとして記録する必須の操作 `apply_ledger_mark` を足した（既定の実装は無い。`TASK-618` 2/8）。PostgreSQL の参照実装（`fandhe-auth-adapter-pg`。試験専用）は印を保存する。台帳の表の `target_id` を NULL 可にして制約を足した。表の定義は初期化の SQL だけで、既存の表は変えない。
  移行: この trait を実装する型は `apply_ledger_mark` を足す。印を保存しない実装は成功を返さない。`Err` は安全側の仮の形で、契約テストには合格しない。印を保存する実装は次を満たす。記録済みの番号と書き手の ID が違えば何も書かず `Err`。番号の行をロックしてから適用済みの記録を読み直して進める（か同じ強さの方法）。済んだ番号の記録（番号と書き手）も消さない。
- **破壊的変更**: `LedgerApplicationStore::reapply_ledger_records` は、`accepts_actor` を満たす印を、状態を変えず番号を適用済みと記録する。飛ばした記録で止まらなければ、並びの先に記録済みの番号が続く所まで進める（並びの先では、記録の無い番号〔未適用・飛ばした記録・欠番〕は、どれも越えない。`TASK-618` 2/8・`AUDB-70`）。PostgreSQL の参照実装は印を含む並びを適用する。台帳の表に、種類が印であることと対象なしが一致する制約を足した。
  移行: 実装は、印を含む並びを失敗にせず、上の規則で数える。actor の違う印は今までどおり飛ばす。
- **破壊的変更**: `fandhe-auth-db-tests` の表 `contract::ledger_application::cases` に、印の適用と再適用のケースを 5 件足した（3 件から 8 件。名前は仮称で人の確認待ち）。
  移行: 上の 2 項を満たさない実装は不合格になる。
- `fandhe-auth-core` の `db_contract` に、台帳の印の記録の種類 `LedgerEntryKind::Mark`、対象なし `LedgerTarget::NoTarget`、構築子 `LedgerChange::automatic_mark`、誤り `LedgerEntryError::AutomaticMarkRequired` を足した（`TASK-618` 1/8・`AUDB-70`）。印は空の記録で、actor は自動の印だけを受ける。既存の種類の actor の規則は変えていない。同梱の参照実装（PostgreSQL）と試験用の実装は印をまだ保存せず、`StoreError::Unknown` で拒む。名前は仮称で人の確認待ち。→ 保存・追記・印の再適用は 2/8 で足した（上の項）。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::tombstone_ledger::race::judge_ledger_race` の合格の条件を厳しくした（`TASK-617` 3/8・`AUDB-68`・`ORST-3`・`LIB-12`）。同じプロセスの番号の逆転（`not_increasing`）と、途中の写しより後から現れた記録（`late_records`）を不合格にし、順を比べる対象が無い実行、最後の記録より前の写しが無い実行、停止させた実行で後始末より後の追記が無い実行も不合格にする。`ProcessAppends` に欄 `last_after_stop`、`LedgerRaceTally` に欄 `order_checked`・`not_increasing`・`early_snapshots`・`late_records`・`stopped`・`resumed` を足した。名前は仮称で人の確認待ち。
  移行: 控えの事象は起きた順に `ProcessAppends::record` で足す。停止させた側には、後始末の後に読んだ最後の番号を `last_after_stop` に入れる。途中の写しは、最後の記録より前に 1 つ以上取る。
- **破壊的変更**: `fandhe-auth-db-tests` の復旧の開始の契約テストを、並行・割り込み・再発行との競合まで広げた（`TASK-257`・`LIFE-24`・`LIFE-28`・`AUDB-2`・`AUDB-12`・`HOST-11`・`LIB-12`）。表 `contract::recovery_flow::start_race_cases`（5 件）と口 `RecoveryFlowInterleavedStart` を追加し、`suite::recovery_flow`（`_report` を含む）の境界に `RecoveryCodeStore` とこの口を足した。`AUDB-54/race-start-same-code` は 64 並列を 10 本人に行い、使ったコードの再提示の拒否も見る。開始の成功の判定は、変更の記録が増えることも求める。`LIFE-28/start-vs-reissue` は、読み返しの使用済みと失効の件数も照合する（使用済みの行は変わらず、使用済みの増分は成立数に等しい。未使用の旧い行は、失効の印で残す形と消す形が合格）。再発行の後の旧いコードと、競合で負けた開始（`race-start-same-code`・`start_race_cases` の 5 件）の拒否は、存在しないコードの拒否と同じであることを照合する（`LIFE-28`・`THRT-25`）。`race-start-same-code` と `start_race_cases` の 5 件は、競合の後の変更の記録と失効の通知の増分が、競合の無い操作の増分と同じであることも照合する（件数は固定しない。負けた開始は何も残さない）。`start-vs-reissue` の同時の開始と再発行、`race-start-same-code` の開始は、`Retryable` を上限つきで呼び直して判定する（`AUDB-30`）。`fandhe-auth-core` の `RecoveryFlowStore::start_recovery` の doc には、コードの確認と消費を同じ原子的な操作で行う義務（`AUDB-2`）と、再発行で失効したコードも同じ拒否にする義務（`LIFE-28`・`THRT-25`）を書き足した（署名は変わらない）。名前は仮称で人の確認待ち。
  移行: `RecoveryCodeStore` と `RecoveryFlowInterleavedStart` を実装する。口は、渡された操作を、コードの確認の後・書き込みの前に最後まで進める（義務は `contract::acting_change` の doc）。ロックを確定まで持つ保存先は、操作を先に始め、書き込みが待ちに入ったことを確かめてから確定させる。この形は確認と書き込みを 2 つのトランザクションに分ける実装を見分けないので、書き込みを先に始める逆順の試験も持つ。開始は、変更の記録を同じ単位で書く。読み返しの失効の件数は、使用済みの行に失効の印があればそれも数える。接続を 64 本まで同時に使える設定で流すか、接続の待ちが誤りにならないようにする。割り込みのケースで呼び直した開始を拒否するときは、記録を含めて何も書かない。 負けた開始は、存在しないコードと同じ拒否を返し、記録も通知も書かない。再発行は使用済みの行を変えない。旧い行を消すときは、未使用の行だけを消す。口には必須のメソッド `start_recovery_held_before_consume`（名前は仮称）もあり、開始を先に始めてコードの確認の後・消費の書き込み（行のロックを含む）の直前で止め、渡された操作を終わるか待ちに入るまで進めてから開始を放して、開始の結果・操作の結果・操作が開始より先に確定したか（`HeldStartOutcome`）を返す。止めた開始は `start_recovery` と同じ文の並びを通し、止める仕掛けは操作の側に効かせない。確認と消費が 1 つの原子的な操作で間に止められない保存先は、その操作の直前で止めてよい。`Retryable` はそのまま返し、返す側は何も書かない。
- `fandhe-auth-db-tests` に、台帳への同時の追記の駆動・集計・判定 `contract::tombstone_ledger::race`（`planned_entry`・`run_appenders`・`read_records_after`・`tally_ledger_race`・`judge_ledger_race` と型 `AppendEvent`・`ProcessAppends`・`LedgerRaceTally`）を足した（`TASK-617`・`AUDB-68`）。互換を保つ追加で、ケースと既存の入口は変えていない。名前は仮称で人の確認待ち。
- `fandhe-auth-db-tests` に、台帳の保存先の候補を差し替えて同じ契約テストを流す組 `contract::ledger_pair::LedgerPair` と、候補 1 つに `tombstone_ledger`・`ledger_application` をまとめて流す入口 `suite::ledger_candidate`・`suite::ledger_candidate_report`（報告 `suite::LedgerCandidateReport`）を足した（`TASK-617`・`AUDB-68`）。互換を保つ追加で、ケースと既存の入口は変えていない。名前は仮称で人の確認待ち。
- **破壊的変更**: `fandhe-auth-db-tests` に、個別失効が書くものの件数の表 `contract::session::own_session_revocation_effect_cases`（3 件。名前は仮称で人の確認待ち）を追加し、`suite::session` の表にも入れた（`TASK-231`・`SESS-29`・`AUDB-62`・`LIB-12`）。成立は指した 1 件だけに失効の記録 1・そのセッション宛ての通知 1・系列の失効を残し、拒否と同時の負けた側は何も書かないことを求める。`fandhe-auth-core` の `renew_session_value`・`rotate_session_with_notice` の doc には、識別子を保つ義務を書き足した（`SESS-37`。署名は変わらない）。
  移行: `revoke_own_session_with_notice` は、失効・記録・系列の失効・通知を同じ単位で書き、拒否では何も書かない。入れ替えは行の識別子を変えず、回転は渡された記録の識別子をそのまま保存する。
- `fandhe-auth-client` に、ログアウトで手元の記録の失効の後に Provider の refresh の失効を求める口 `refresh_coalesce::session_logout::SessionLogout` と、保存の口 `SessionLogoutStore` を足した。失効の口は下の `RefreshRevocationPort` を使う（`TASK-325`。#8052）。記録の失効の失敗はログアウトの失敗、Provider の失敗は成立したログアウトの結果 `ProviderRevocation::Failed` で返す。既存の公開 API は変えていない。名前は仮称で人の確認待ち。
- **破壊的変更**: 招待の発行を、登録済みの本人の連絡先と電話番号だけの招待について拒否する（`TASK-245` 2/8・`LIFE-18`・`D-2026-12-27-1` の (3)(e)（連絡先の形）・`D-2026-12-27-2` の (3)(e)（電話番号だけの招待の既定の拒否）・`LIB-9`）。`fandhe-auth-core` に `db_contract::PhoneOnlyInvitation`、`InvitationIssuance::with_phone_policy`、設定 `AuthConfig::with_phone_only_invitation`・`phone_only_invitation`（既定は拒否）を追加した。`InvitationIssuance::new` は電話番号の連絡先を `None` にする。`fandhe-auth-db-tests` に表 `contract::invitation::issue::issue_contact_cases`（4 件）を追加し、`suite::invitation` にも入れた。このため `suite::invitation`・`invitation_report` と `issue_contact_cases` は、`PrincipalStore` と `PrincipalSeed`（招待を経ずに連絡先を保存した本人を置く準備）も求める。契約テストの表と準備の口の名前は仮称で人の確認待ち（設定の名前・置き場・型は決まった）。
  移行: 電話番号の招待を発行するには、設定で許し、その値を `with_phone_policy` に渡す。`InvitationStore::issue_invitation` の実装は、比較用キー（`Contact::comparison_key`）が登録済みの本人の連絡先と一致する発行を、同じ 1 操作の中で `Rejected(AlreadyRegistered)` にし、行も記録も書かない。未消費の招待どうしの重複をどう扱うかは、この契約では決めない（未決。決める人は利用者）。`LIFE-7/issue-no-overwrite` は、同じ連絡先の 2 件目の受理を求めなくなり、代わりに、同じ値の再発行を拒否しても元の招待の連絡先の保存した値が変わらないこと、別の連絡先の招待が残って消費できること、消費済みの招待が未消費に戻らないこと（消費で行を消す保存先だけは、同じ値の新しい招待としての成功も許す）を見る。`InvitationIssueReadBack::count_invitation_rows` は消費済みの行も数える。`suite::invitation` を流す保存先は、`PrincipalStore` と `PrincipalSeed` を実装する。
- **破壊的変更**: `fandhe-auth-core` の `db_contract::SessionScopeAssignment` は通常のスコープの保存だけを作る。`new(id, scope, at_ms)` を削除し、`standard(id, at_ms)` を足した（`scope()` は常に `Standard`。`TASK-753`・`IDLK-16`・`LIFE-29`・`D-2026-12-27-3` の (3)(f)・`LIB-9`）。復旧のスコープを後から付けられなくする。名前は仮称で人の確認待ち。
  移行: 通常のスコープは `SessionScopeAssignment::standard(id, at_ms)` で保存する。復旧のセッションは `RecoveryFlowStore::start_recovery` で作る。
- **破壊的変更**: `fandhe-auth-db-tests` の `suite::session`・`suite::token`・`suite::credential`・`suite::invitation`・`suite::recovery_code` と、表 `reauthentication_cases`・`session_renewal_cases`・`own_session_revocation_cases`・`session_scope_cases`・`additional_cases`・`issue_cases`・`reissue_condition_cases` の境界に、試験の準備の口 `contract::session::SessionRecoveryScopeSeed` を足した（`TASK-753`・`IDLK-16`・`LIB-12`）。`AUDB-49/scope-once-not-widened`・`AUDB-49/reauth-concurrent` は中身を変えた（ID と件数は同じ）。名前は仮称で人の確認待ち。
  移行: 試験の型に `SessionRecoveryScopeSeed` を実装する（スコープが未保存で未失効の行だけを復旧のスコープにし、無ければ `Err`）。置く行は `start_recovery` が作る復旧セッションと同じ保存の形にする。これらの表は `session_authentication` で読み返すので、この操作も実装する。
- **破壊的変更**: `fandhe-auth-db-tests` の `suite::recovery_flow` の境界に `SessionStore` を足し、表 `contract::recovery_flow::started_session_scope_cases`（1 件。`IDLK-16/started-recovery-scope-not-widened`）も流すようにした（`TASK-753`・`IDLK-16`・`LIFE-29`・`AUDB-49`・`LIB-12`）。`start_recovery` が作った復旧セッションへの通常のスコープの保存が `already_registered` で拒否され、復旧のスコープが残ることを確かめる。名前は仮称で人の確認待ち。
  移行: 保存先の型に `SessionStore` を実装する（このケースが呼ぶのは `assign_session_scope` と `session_authentication`）。復旧のセッションは、スコープが保存済みの行として扱う。この扱いは `RecoveryFlowStore::start_recovery` の doc にも書いた。
- **破壊的変更**: `fandhe-auth-db-tests` の 3 つの表に、操作中のセッションの条件の確認の後・書き込みの前に失効・値の入れ替えを挟むケースを足した（`TASK-236`・`SESS-38`・`AUDB-2`・`LIB-12`）。`contract::recovery_code::reissue_condition_cases` は 5 件、`contract::credential::additional::additional_cases` は 7 件、`contract::session::own_session_revocation_cases` は 9 件になる。公開の口 `RecoveryCodeInterleavedReissue`・`CredentialInterleavedAddition`・`OwnRevocationInterleavedChange` と型 `contract::acting_change::InterleavedOperation`・`InterleavedOutcome` を足し（名前は仮称で人の確認待ち）、`suite::recovery_code`・`suite::credential`・`suite::session`（`_report` を含む）の境界に入れた。復旧コード・passkey の追加・招待の挟むケースは、何も反映しない `Retryable` を許し、同じ条件の普通の操作を上限つきで呼び直した結果で判定する。
  移行: 流す型に該当する口を実装する。渡された操作を、条件の確認の後・書き込みの前に最後まで進める（義務は `contract::acting_change` の doc）。ロックを確定まで持つ保存先は、操作を先に始め、書き込みが待ちに入ったことを確かめてから確定させる。操作を先に始める形を使う保存先は、書き込みを先に始める逆順の試験でロックが確定まで続くことも確かめる（分けた実装はこの形では見分けられない）。passkey の追加の表を流す型は `SessionStore::renew_session_value` の実装も要る。個別失効の表を直接呼ぶ型は `SessionRevocationReadBack` と `SessionNoticeTargetSeed` も要る（`suite::session` の境界には既にある）。
- **破壊的変更**: `fandhe-auth-client` の `SessionRefresher` は、保存を捨てた新しい refresh を Provider で失効させる。失効の口 `RefreshRevocationPort`・`RefreshRevocationFailed` を足し、`run` は Provider の口の型にこの実装を求める。失効を確かめられないときは `SessionRefreshError::SupersededUnrevoked` を返す（`TASK-325`・`OCL-56`・`AUDB-19`・`AUDB-20`）。名前は仮称で人の確認待ち。
  移行: Provider の口の型に `RefreshRevocationPort` を実装する（全セッションを失効させる口はつながない）。`Superseded` だけを見ている分岐に `SupersededUnrevoked` を足す（`#[non_exhaustive]` なのでコンパイルでは気付けない）。保存の層で送り直している `store_renewed` は、その後の不成立を `Err` にする。貸出の期限に失効の口の時間を含める。
- **破壊的変更**: `fandhe-auth-db-tests` の `suite::recovery_flow` の境界に試験の準備の口 `contract::recovery_flow::RecoveryFlowUnscopedSessionSeed` を足し、表 `contract::recovery_flow::unscoped_session_cases`（1 件。`IDLK-16/complete-unscoped-session`）も流すようにした（`TASK-753`・`IDLK-16`・`LIB-12`）。スコープが未保存のセッション（外部ログインの完了直後の形）では、本人のものでも復旧を完了できないことを確かめる。名前は仮称で人の確認待ち。
  移行: `RecoveryFlowUnscopedSessionSeed` を実装する。完了は、スコープが未保存のセッションを、未知のセッションと同じ拒否で断り、何も変えない。
- **破壊的変更**: `fandhe-auth-minimal-host` の外向き通信の契約テストのケース `OutboundCase::Redirect` を強めた（`TASK-401` 8/8・`HOST-7`・`RVPG-51`・`LIB-12`）。POST の 300・304〜306 と、同じ host の絶対 URL の `Location` を足し、別の host の移動先は、要求が 0 件で、接続が同じ設定で 3xx を返さない（200 の）受け口へ送ったときより多くないことを求める（同じ host の移動先は要求の件数だけを見て、接続の件数は見ない）。要求を送らずに前もって接続するだけの実装は、その 200 の送出（後の 0.2 秒の待ちを含む）の間に張るなら不合格にしない。元の受け口は接続を閉じず、同じ接続へ続けて書く 2 件目の要求も数える。GET の 302・303 と POST の 301・302・303・307・308 は、scheme を省いた別の host の `Location` も流す。3xx の件数はクライアントを捨ててから、接続が閉じるのを待たずに数える（使っていない接続を残してもよい）。GET の 302 と POST の 308 は接続を閉じる受け口でも流し、閉じられた後に送り直すか追う形を不合格にする。受け口は `Connection: close` の要求と `keep-alive` の無い HTTP/1.0 の要求には応答の後に書く側を閉じる。CA の限定と名前の照合のケースも、接続を開いたまま持つ実装を `Setup` にせず、前もって張った TCP の接続を使って握手する実装を不合格にしない。続けて、生の口と `ConnectionOutbound` で包んだ口へ 20 件ずつ送り、件数の一覧 `RedirectTally` を `OutboundReport::redirects` で読めるようにした。試験専用クライアントと模擬の受け口は `TCP_NODELAY` を付ける。名前と印の要否は人の確認待ち。
  移行: 3xx は状態コードのまま `Ok` で 1 回返し、3xx を理由に別の host の移動先へ接続せず、どの移動先にも要求を送らず、同じ要求を送り直さない（3xx を受けた接続へ続けて書くことも含む）。同じクライアントで何件目でも同じに扱う。
- **破壊的変更**: `fandhe-auth-db-tests` の `session::session_list_cases` の `SESS-37/listed-handle-is-the-stored-one` は、識別子を付けて保存した行に一覧が `None` を返すと不合格にする（`TASK-231`・`SESS-29`・`SESS-37`・`LIB-12`・`D-2026-12-26-4` の (3)(d)）。同梱の参照実装（試験専用）とメモリ実装は、識別子をハッシュにせずそのまま保存し、一覧で返すようにした（緩める向き。DB を読まれると識別子も見える。失効には本人の有効なセッションが別に要る）。参照実装の列 `handle_sha256` は、形の制約と一意制約を付けた列 `session_handle` に替えた（表の定義は初期化の SQL だけで、既にある表は直さない）。公開の型と関数の署名は変えていない。
  移行: 保存先は、`SessionRecord::handle` の値をそのまま保存し、一覧の行に `with_handle` で付けて、`revoke_own_session_with_notice` に対応する。ハッシュだけを持つ既存の行は元の値を戻せないので、識別子を値なし（NULL）にする（その行は他の全セッションの失効か期限切れで切れる）。このケースは値の入れ替え（`renew_session_value`）と回転（`rotate_session_with_notice`）の後の一覧も見るので、この表を流す保存先はその 2 つにも対応し、行の識別子を入れ替えで変えず、回転で作る行にも保存する。識別子は生成の形の全部（`-`・`_`・大文字小文字・数字、末尾 `A`・`Q`・`g`・`w`）を受ける。保存先（DB）のログにも識別子を出さない（PostgreSQL の例: 違反の `DETAIL` を出さない `log_error_verbosity = terse`。文のログを有効にするなら `log_parameter_max_length = 0`）。同梱の開発用の PostgreSQL の構成（`dev/postgres`）は、この 2 つを起動の引数に入れた（違反の `DETAIL` はサーバーのログに出なくなる）。形に合わない保存値は、`None` に倒さず `StoreError::Unknown` を返す（契約の案で、人の確認待ち）。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::session::session_write_record_cases` に、発行の種別が無い記録で `insert_session` を呼ぶケース `HOST-12/insert-bad-kinds` を足した（4 件。`suite::session` も流す。名前は仮称で人の確認待ち。`TASK-718`・`HOST-11`・`HOST-12`・`LIB-12`）。
  移行: `insert_session` は、`Issuance` の無い記録を何も書かず `StoreError::Unknown` で拒む。重複の判定より先に種別を見る。この表を単独で流す型には `SessionRevocationReadBack` の実装も要る。
- **破壊的変更**: `fandhe-auth-minimal-host` の外向き通信の契約テスト（`run_outbound_contract`・`assert_outbound_contract`）で、CA の限定を正しい証明書・信頼しない CA の各 20 件にし、名前の不一致のケース `OutboundCase::NameMismatch` を足した（9 件。`TASK-401` 7/8・`HOST-7`・`RVPG-50`・`LIB-12`）。`OutboundViolation` に `SucceededWithWrongName`・`HandshakeCount` を追加した。契約テストが厳しくなるので印を付ける側に倒した（印の要否と名前は人の確認待ち）。
  移行: 名前の一致しない証明書を `OutboundError::Tls` で拒み、握手を終えない。拒否を記憶して接続を省かない。
- **破壊的変更**: `fandhe-auth-db-tests` に、期限の範囲の表 `contract::session::session_lifetime_cases`（3 件）を追加し、`suite::session` の表にも入れた（`TASK-223`・`SESS-18`・`HOST-17`・`LIB-12`）。期限が作成時刻以前の行と、作成から 24 時間を超える行を、保存先が `StoreError::Rejected` で拒否して何も残さないことを確かめる。ちょうど 24 時間は通す。試験の準備の口 `SessionPresentedSeed` は、行を作る関数を通らない書き込みの代わりにも使う。名前は仮称で人の確認待ち。
  移行: 保存先に 2 つの検査（表の制約など。保存の操作と `SessionPresentedSeed` の書き込みの両方に掛かるもの）を足し、違反を `Rejected` で返す。`Unknown` は不合格になる。試験の準備で置く行は、期間を 24 時間以内にする。既にある表に制約を足すときは、違反する行を先に調べる。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::identity_link::unlink::unlink_cases` に、同時の解除のケース `AUDB-74/unlink-concurrent-inactive-remains`・`AUDB-74/unlink-concurrent-with-passkey` を足した（15 件。`suite::identity_link` も流す。`TASK-753`・`IDLK-8`・`IDLK-20`・`LIB-12`）。
  移行: 解除の実装は、本人の行を固定した同じ単位の中で、有効な手段だけを数え直す。競合だけを理由に `LastLoginMethod` を返さない。
- **破壊的変更**: `fandhe-auth-db-tests` の `suite::principal`・`suite::principal_report` に境界 `PrincipalProfileReadBack`・`PrincipalWriteInterrupted` が増え、本人の表 `contract::principal::profile::profile_cases`（13 件）を追加した（`TASK-718`・`LIFE-5`・`AUDB-49`・`HOST-11`・`HOST-12`・`LIB-12`）。本人が無いときの拒否、上書きの拒否、記録を捨てないこと・同じ単位で書くこと、`assign_principal_role` を確かめる。別の本人が持つ連絡先の拒否では、拒否された側に記録も行も残さないことも確かめる。連絡先と role の両方を持つ本人（両方の順）、Administrator への上書きの拒否、記録の保存だけの失敗（`PrincipalWriteInjection::RecordWrite`・`HOST-12`）、同じ本人への同時の保存（`AUDB-15`）も確かめる。同じ種別の記録 2 件を 1 件にまとめないことも確かめる。同時のケースは `Retryable` を上限つきでやり直し、逐次のケースの `Retryable` は不合格にする。拒否の分類と記録の種別は未決で、変われば期待も直す。名前は仮称で人の確認待ち。
  移行: `suite::principal` を流す型は 2 つの trait を実装し、表に合わない実装は実装の側を直す。`PrincipalSeed` は連絡先・role・変更記録がどれも 0 件の本人を置く。`PrincipalWriteInterrupted` は `RecordWrite` を含む 3 点を、本物の書き込みと同じ順・同じ単位で失敗させる（試験専用の参照実装の `PrincipalFault` にも `RecordWrite` を足した）。`principal::cases` だけを流す場合は変更不要。
- `fandhe-auth-core` に module `client_registry` を公開した。検査済みの設定を必須にした登録の読み込みの入口 `load_registrations` と、型 `RegistrationEntry`・`RegistrationValue`・`LoadedRegistrations`（件数だけ）・`RegistrationLoadError`・`RegistrationLoadErrorKind`・`RegistrationLifetimeLimits`・上限の 3 型（`TASK-726`・`SESS-25`・`OCL-7`。名前は仮称）。
  `Ok` が保証しない検査があり（入口の rustdoc）、後から検査や必須の項目を足すと、`Ok` だった登録が拒否になる破壊的変更になりうる。
- **破壊的変更**: `fandhe-auth-core` の招待の検証を、公開の関数 `invitation::verify_invitation` の 1 本にまとめた（試行の制限の口 → 形の検査 → 照会 → 判定。`TASK-815`・`HOST-26`・`D-2026-12-27-1` の (3)(f)）。`check_invite_value`・`decide_invite_start` と型 `InviteValueChecked`・`InviteStartAccepted` は、併存の期間を置かず削除した。結果は検証した値を持つ `VerifiedInvitation`、誤りは `InvitationVerifyError`（`Invalid`・`LookupFailed`）。照会の操作 `InvitationStore::find_invitation`（必須のメソッド。既定の実装は置かない）と、契約テストの表 `contract::invitation::lookup::lookup_cases`（5 件。名前は仮称で人の確認待ち。`suite::invitation` にも入る）を足した。
  移行: 2 段の呼び出しを `verify_invitation(gate, store, presented, format, now_ms)` に置き換える。`InvitationStore` の実装は必須のメソッド `find_invitation` を契約の doc のとおりに実装する（実装しないとコンパイルできない。固定の誤りを返すだけの実装は `suite::invitation` が不合格になる）。包むだけの実装は転送する。口の許可の使い回しと `find_invitation` の直接の呼び出しは、型では防げない。
- `fandhe-auth-minimal-host` に、設定と登録の両方を検査する `MinimalHost::with_registrations`・`registration_count` と誤りの型 `HostBuildError` を追加した（`TASK-726`）。
- **破壊的変更**: `fandhe-auth-core` の `db_contract::SessionRecord::at_login`・`at_login_without_active_auth` に無操作の期限の長さ `idle_timeout` の引数が増え、保存する列に `idle_timeout`、誤りに `IdleTimeoutTooLong`・`IdleTimeoutTooShort` が増えた。`SessionStore` の実装には、行にこの長さ（ミリ秒）を保存し、`authenticate_session` で「現在 < 最終操作の時刻 + 行の長さ」も求める義務が増える（`TASK-224`・`SESS-19`・`SESS-24`・`D-2026-12-25-3`・`D-2026-12-22-10`）。照会以外の操作（`touch_session` など）の条件はまだ変えていない。設定を短くしても既存のセッションには当たらないので、急ぐ場合は失効を使う。
  移行: 呼び出し側は `AuthConfig::session_idle_timeout()` の値を渡す。実装側は列を追加して作成時の値を書き、照会の条件を足す。値の無い行を無期限として扱わない。呼び出し側が認証の後に `touch_session` を呼ばないと、操作中のセッションも作成から無操作の期限（最長 1 時間）で切れる。復旧セッションの行の長さは `RecoveryStart` が持たない。参照実装は「絶対期限 − 作成時刻」（最小 1）と上限（1 時間）の小さい方を書く。実装側も上限を超える長さを書かない。
- **破壊的変更**: `fandhe-auth-db-tests` に表 `contract::session::session_idle_cases`（5 件）を追加し、`suite::session` の表にも入れた。ほかの表の準備は行に無操作の期限を持たせる（`TASK-224`・`LIB-12`）。
  移行: 実装に上の列と照会の条件を足す。この表は、入れ替え（`rotate_session_with_notice`）で作る行が渡した長さを持つことと、値の入れ替え（`renew_session_value`）の後も長さと最後の操作の時刻が変わらないことも確かめるので、表を流すには 2 つの入れ替えとスコープの保存（`assign_session_scope`）の実装が要る。
- **破壊的変更**: `fandhe-auth-core` の `AttemptGate` の実装側の義務に、本人が `None` のときも、提示されたハンドルなどの単位で、本人があるときと同じ上限を掛けることを足した（`TASK-256` 3/6・`HOST-26`・`THRT-25`）。シグネチャの変更は無いが、義務が増えるため印を付ける側に倒した。`AttemptKind::RecoveryCode` を使う復旧コードの検証は crate 内にあり、公開の口はまだ無い。
  移行: 本人だけで数えている実装は、要求ごとに作る実装にハンドルなどを持たせ、本人が引けない要求も数える。本人だけで数えると、登録済みのハンドルだけが上限で拒否され、ハンドルの有無が分かる。
- **破壊的変更**: `fandhe-auth-db-tests` の `suite::identity_link` に、試験専用の trait `IdentityLinkPasskeyRevocationSeed`（仮称）の境界と、失効した passkey を残る認証手段に数えない表 `contract::identity_link::unlink::unlink_revoked_passkey_cases`（1 件）を足した。`unlink_cases` には別の本人の認証手段を数えないケース `AUDB-74/unlink-other-principal-methods-not-counted` を足した（13 件。`TASK-753`・`IDLK-8`・`LIB-12`）。
  移行: `suite::identity_link` を流す型は `IdentityLinkPasskeyRevocationSeed` を実装する。解除の実装は、失効した passkey と別の本人の認証手段を残る手段に数えない。
- **破壊的変更**: `fandhe-auth-minimal-host` の `TestOutboundClient` は `OutboundHttp` を実装せず、固有メソッド `send` を持つ形になった。固定の接続先がループバックでなければ `Denied` を返す（`TASK-401`・`HOST-7`・`HOST-8`。印の要否は人の確認待ち）。
  移行: 契約テストの入口に渡すときは、`OutboundHttp` を実装した自分の型で包む。Plugin に渡すときは `TestPluginOutboundClient` を使う。
- **破壊的変更**: `fandhe-auth-core` の個別失効の識別子 `db_contract::SessionHandle` を秘密値の型から専用の型にし、`db_contract::PrincipalSessionSummary` に任意の欄 `handle`（`with_handle`・`handle`）を追加した（`TASK-231`・`SESS-29`・`SESS-37`・`D-2026-12-26-1` の (3)(n)・`LIB-9`）。名前は仮称で人の確認待ち。
  `SessionHandle::new` は `impl Into<String>` を受け、本体が生成する形（16 バイトの正準な base64url、22 文字）以外を `None` で拒否する。`secret()` は削除し、`as_str()` を置いた。`Clone`・`PartialEq`・`Eq` を実装する。`PrincipalSessionSummary` は `Copy` でなくなる。
  保存の形は、ハッシュにせずそのまま保存する形に決まった（緩める向き。2026-12-26 の利用者の答え。`D-2026-12-26-4` の (3)(d)）。同梱の実装の変更は上の項目。識別子は URL に載せず、POST の本文で送る。
  移行: `SessionHandle::new(SecretString::new(v))` は `SessionHandle::new(v)` に、`handle.secret().expose()` は `handle.as_str()` に置き換える。本体の生成が作った値は以前から同じ 22 文字で、影響を受けない。22 文字の形でない値を保存している行は個別失効の対象にできない。識別子を平文で持つ保存先は、上げる前に該当する行の識別子を値なし（NULL）にする（残すと、契約の案ではその本人の一覧の全体が `StoreError::Unknown` になる）。ハッシュだけを持つ保存先では該当する行を見つけられず、その行は他の全セッションの失効か期限切れで切れる。`PrincipalSessionSummary` を暗黙に複製していた箇所は `clone()` にする。行に保存した値をそのまま読み出せる保存先だけが、その値を `with_handle` で付ける。ハッシュだけを持つ保存先の扱いは、上の項目の移行に従う。
  契約テスト: `fandhe-auth-db-tests` の `session::session_list_cases` に `SESS-37/listed-handle-is-the-stored-one` を足した（4 件から 5 件）。一覧が識別子を返す実装は、行に保存した値と違う値を返すと不合格になり、その識別子の個別失効（`revoke_own_session_with_notice`）にも対応していないと不合格になる。識別子を付けて保存した行に `None` を返す場合の扱いは、上の項目で不合格に変えた。
- **破壊的変更**: `fandhe-auth-minimal-host` の応答しない受け口の契約テスト（`run_stalled_peer_contract`・`assert_stalled_peer_contract`）に、生存確認の到着の間隔と、打ち切り後の再送の遅れの確かめを足した（`TASK-401` 6/8・`HOST-7`・`LIB-12`）。`StalledPeerViolation` に `HeartbeatFailed`・`HeartbeatIntervalExceeded`・`ResendDelayed`、`StalledPeerReport` に `heartbeats`・`longest_heartbeat_interval`・`resent_attempts`・`longest_resend_delay` を追加した。値は試験の値（提案）。契約テストが厳しくなるので印を付ける側に倒した（印の要否と名前は人の確認待ち）。
  移行: この入口を流す実装は、応答しない宛先への送出が残っていても、ほかの宛先への送出と再送を待たせない。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に、招待の登録の再送の照合の表 `contract::invitation::replay::replay_cases`（4 件。名前は仮称で人の確認待ち）を追加し、`suite::invitation`（`_report` を含む）にも入れた（`TASK-718`・`LIFE-11`・`THRT-25`・`LIB-12`）。4 値が全て一致したときだけ記録済みの本人を返すこと、一部の一致と記録なしが同じ `None` であること、記録を `state` ごとに 1 度だけ書くことを確かめる。招待の期限を過ぎた再送でも本人を返すことを求める（契約に期限の条件が無いことからの Claude の読みで、記録の保存期間は未決。人の確認待ち）。
  移行: `suite::invitation` を流す実装は、`InvitationStore::record_registration_attempt`・`match_registration_attempt` を契約の doc のとおりに実装する（拒否や固定の誤りを返すだけの実装は不合格になる）。
- **破壊的変更**: `fandhe-auth-db-tests` に、外部ログイン Plugin の契約テストを追加した（`TASK-718` 3/10・`PLG-36`・`PLG-44`・`LIB-12`）。試験側の口 `contract::plugin::PluginUnderTest`、値の型（`PluginFlow`・`PluginOutcome`・`IdpAnswer`・`IdpSignature`・`IdpBody`）、共通の組 `common_cases`・OIDC の組 `oidc_cases`・OAuth の組 `oauth_cases`・0 件の SAML の組 `saml_cases`、入口 `suite::plugin`・`suite::plugin_report` と報告 `suite::PluginReport`。`suite::TABLES`・`suite::EMPTY_TABLES` に `plugin` の行が増える。名前は仮称で人の確認待ち。本番の Plugin の trait ではない。不正な応答には、未知の `kid`・鍵の種別の取り違え（`IdpSignature`。提供元が鍵を入れ替えた後の旧い鍵の署名 `RotatedOutKey` を含み、鍵の保持が取得から 10 分を超えないことを見る）・`iss` と `aud` の欠落・未来の `nbf`・ちょうどの `exp`・claim の型違いと重複・不正な文字・上限超えの本文（`IdpBody`・`IdpClaim`）を含み、`encode` はこれらを互いに違う wire 形式に出す。実装する側は `max_response_bytes`・`destinations`・`token_destination`・`issued_to_destination`（この 3 つは流れ `&PluginFlow` を受け、接続ごとの宛先を返す）・`identifier`（値と型は `IdpIdentifier`）を持ち、接続の認可の口と `redirect_uri`（`PluginFlow`）を使う。通信の失敗は要求の回ごとに流す。拒否の入力と正常系は、再認証の要求の有無と接続の状態（初めて・成功の直後・逆の種類の成功の後・失敗の後・失敗だけ・拒否の後。直前の失敗は要求の回と失敗の形（不達・状態コード・崩れた本文）の組で、全部を当てるのは ID トークンの署名の検証（`PLG-8/signature`）だけ、ほかは不達の最初と最後の要求。直前の失敗と拒否は有無の逆の流れも含む。直前の失敗の流れを受理すると不合格）の全部の場面で流す。実装する側は、OAuth の再認証を求める引数を型 `ReauthenticationParameter`（名前・値・いつも付けるか）で返す `reauthentication_parameter` も持つ（OIDC・SAML は `None`）。認可要求の必須の引数などの名前は宣言できず、宣言する値は空白を含まない 1 語にする。OIDC の認可要求は `scope` に `openid` が要る。署名の鍵と `kid` は `IdpAnswer::signing_key_set`、鍵の一覧は `IdpAnswer::key_set` の組のもの（組は接続の issuer。別の接続の鍵は、先に流れが通った接続のもの）で、組が違えば違う値にする。トークンの応答には `IdpAnswer::access_token` を載せる（SAML を除く）。`state`・認可コードの試験の値は、符号化が要る文字を含む。開始の無い完了、開始と完了の順の入れ違い、secret の入れ替え、issuer を共有する接続、紛らわしい識別子も流す。流れの `code_challenge` は、流す側が `CodeChallengeSource`（`code_verifier` の S256 をパディングなしの base64url で返す口。既定の実装は無く、この crate は暗号の依存を通常の依存に持たない。SAML ではこの口を呼ばない）で計算し、RFC 7636 の付録 B の組と違えばケースを不合格にする。移行: `PluginUnderTest` を実装する型は `CodeChallengeSource` も実装する（検証済みの暗号の crate で計算する）。報告 `PluginReport` は `descriptor_stable`・`empty_tables` で記述子の変化と 0 件の表を読める。`issued_to_destination` は OAuth だけが `Some` にできる。
  移行: Plugin の契約テストを流さなければ変更は不要。流すには、自分の Plugin を包む型に `PluginUnderTest` を実装し、`suite::plugin` を `dev-dependencies` の試験から呼ぶ。SAML の Plugin は方式の組が 0 件のため入口に合格しない。`TABLES`・`EMPTY_TABLES` の全件を数える利用側は `plugin` の行を足す。
- **破壊的変更**: `fandhe-auth-db-tests` に、完了に使う復旧セッションの条件の表 `contract::recovery_flow::session_condition_cases`（2 件）と、`contract::invitation::cases` の重複の巻き戻しのケース `AUDB-15/redeem-duplicate-rolls-back` を追加した。`suite::recovery_flow` は新しい表を流し、`recovery_flow::SUITE` は 12 件になった（`TASK-718`・`LIB-12`・`AUDB-15`・`AUDB-54`）。
  移行: `RecoveryFlowSeed` は `other_session` を有効な通常のスコープのセッションとして置く。復旧の完了は本人と復旧のスコープを条件にする。招待の受諾は本人 ID・credential ID・連絡先・`state` の重複を `AlreadyRegistered` で拒み、全体を巻き戻す。
- **破壊的変更**: `fandhe-auth-db-tests` に表 `contract::session::session_write_record_cases`（3 件）と trait `SessionRecordFailure`（仮称）を追加し、`suite::session` の表と境界（`SessionRecordFailure`）に入れた（`TASK-718`・`LIB-12`・`HOST-11`・`HOST-12`）。
  移行: 契約テストを流す型に、記録の保存だけが失敗する `insert_session`・`assign_session_scope` の試験専用の口 `SessionRecordFailure` を実装する（表を単独で流す場合は `SessionIssuanceReadBack` も要る）。`insert_session`・`assign_session_scope` は渡された記録を状態と同じ単位で書く。
- **破壊的変更**: `fandhe-auth-db-tests` に、拒否の表 `contract::recovery_code::rejection_cases`（2 件）・`contract::auth_code::rejection_cases`（7 件）・`contract::webauthn_state::rejection_cases`（3 件）・`contract::recovery_flow::rejection_cases`（3 件）を追加し、`suite::recovery_code`・`suite::auth_code`・`suite::webauthn_state`・`suite::recovery_flow`（`_report` を含む）でも流すようにした（`TASK-718`・`LIB-12`・`AUDB-6`）。`auth_code::rejection_cases` を単独で流すには `AuthCodeRecordReadBack` も要る（`suite` の入口の trait の境界は変えない）。`recovery_flow::SUITE` は 12 件のまま。版は上げていない。
  移行: この 4 つの入口を流す実装は次を満たす。復旧コードの別の本人・秘密部の不一致は `Rejected(AlreadyConsumed)` で拒んで行を変えない（`LIFE-24`・`THRT-25`）。秘密部か識別部が一致しない `find_recovery_code_owner` は `Ok(None)` を返す。認可コードの `redirect_uri`・PKCE の不一致と省略はコードを消費して拒む（`OPRV-32`・`OPRV-34`）。未消費で期限切れの認可コードと state は `Rejected(Expired)` で拒んで行を変えない。同じ値の認可コードと同じ ID の state の再保存は、消費済みを含めて `Rejected(AlreadyRegistered)` で拒み、上書きしない（`AUDB-9`・`AUDB-30`）。同時の保存でも成功は 1 件で、残りは `Rejected(AlreadyRegistered)`（`Retryable` は 20 回まで）。認可コードの `redirect_uri` は正規化せず完全一致で比べる。不一致と期限切れの拒否は発行・失効の記録を書かない（`AUDB-48`）。消費済みの認可コードの再提示は、提示が不一致でも（クライアントの不一致を含む）発行物を失効させ、失効の記録を同じ単位で書く（`AUDB-10`・`AUDB-52`・`HOST-11`）。`start_recovery` は別の本人・秘密部の不一致・存在しないコードを同じ値で拒み、何も変えない。
- **破壊的変更**: `fandhe-auth-core` の `db_contract::RecoveryCodeReissue::new` が、本人と時刻の代わりに `ActingSessionCondition` と復旧コードを受ける形になった。`RecoveryCodeStore::reissue_recovery_codes` の実装には、操作中のセッションの条件を発行と同じ原子的な操作の中で確かめる義務が増える（`TASK-236`・`SESS-38`・`AUDB-49`・`D-2026-12-26-1` の (3)(l)）。
  移行: 呼び出し側は `ActingSessionCondition` を渡す。実装側は、同じトランザクションの中で条件を確かめ（値の入れ替え・失効と直列化する）、満たさなければ識別部の衝突より先に `StoreError::Rejected(Rejection::AlreadyConsumed)` を返して何も変えない。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::recovery_code::reissue_cases` と `suite` の復旧コードの入口に、`SessionStore` などの境界が増えた。表 `reissue_condition_cases`（3 件）と trait `RecoveryCodeRecordReadBack` を追加した（`TASK-236`・`LIB-12`）。
  移行: 契約テストを流す型に `SessionStore`・`SessionValueHashSource` を実装し、条件の表と `suite` を使う場合は `RecoveryCodeRecordReadBack` も実装する。
- **破壊的変更**: `fandhe-auth-core` の `TokenStore::rotate_refresh` の実装に、持ち主が認証セッションの系列は保存済みのスコープが `SessionScope::Standard` のときだけ回転を成立させる義務を足した（`TASK-232`・`LIFE-29`。仮置き・人の確認待ち）。署名は変えない。復旧スコープとスコープ未保存の持ち主は、未知の値と同じ拒否にして行を変えない。
  移行: 回転の消費の条件に通常のスコープを足す（消費と同じ原子的な操作の中で判定する）。スコープを保存していない既存のセッションは回転できなくなるので、ログインの完了の時に `SessionStore::assign_session_scope` で保存する。
- **破壊的変更**: `fandhe-auth-db-tests` に、持ち主のスコープと回転の表 `contract::token::session_scope::session_scope_cases`（2 件）を追加し、`suite::token` の表にも入れた（`TASK-232`・`LIB-12`）。`suite::token` の `SessionExpirySeed` は、通常のスコープの行を置くことを前提にする。
  移行: 回転の実装に上の条件を足し、試験の準備の口（`SessionExpirySeed`・`RefreshSeed`）で置くセッションに通常のスコープを付ける。
- **破壊的変更**: `fandhe-auth-db-tests` に、招待の発行の表 `contract::invitation::issue::issue_cases`（10 件）と読み返しの `InvitationIssueReadBack`・失敗の注入の `InvitationInterruptedIssue`・失効の割り込みの `InvitationInterleavedRevocation`（結果は `InterleavedWrite`）を追加し、入口 `suite::invitation`（`_report` を含む）に結線した。`fandhe-auth-core` には型 `db_contract::InvitationIssuance` と操作 `InvitationStore::issue_invitation` を追加した（`TASK-245` 1/8・`LIFE-7`・`SESS-38`・`LIB-12`）。操作は既定の実装が未対応の誤りを返し、上書きしない保存先では発行が成立しない。名前は仮称で人の確認待ち。
  移行: `suite::invitation` を流す実装は、`InvitationIssueReadBack`・`InvitationInterruptedIssue`・`InvitationInterleavedRevocation`・`SessionStore`・`SessionValueHashSource` も満たす必要がある。発行を使う実装は `issue_invitation` を上書きし、操作中のセッションの条件の確認・招待の挿入・記録を 1 つの原子的な操作にして、招待の値は鍵なしのハッシュだけを保存する。記録に `ChangeKind::Issuance` が無い依頼は、何も書かず `StoreError::Unknown` を返す。
- **破壊的変更**: `fandhe-auth-minimal-host` の契約テストに、応答しない受け口への送出を流す入口 `run_stalled_peer_contract`・`assert_stalled_peer_contract` と型 `StalledPeerReport`・`StalledPeerViolation` を追加した（`TASK-401` 5/8・`HOST-7`・`LIB-12`）。20 回 × 失効 50 件で、打ち切りと正常な宛先の遅れ、要求の件数と本文を確かめる。打ち切りの許容と遅れの上限は試験の値（提案）。既存の入口は変えないが、契約テストの追加のため印を付ける側に倒した（印の要否と名前は人の確認待ち）。
  移行: この入口を流す組込み先は、渡された設定（CA・接続先・打ち切り時間）に従うクライアントを作る。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に、墓標の台帳の表 `contract::tombstone_ledger::cases`（4 件）・`contract::ledger_application::cases`（3 件）と入口 `suite::tombstone_ledger`・`suite::ledger_application`（`_report` を含む）を追加した（`TASK-616` 7/8・`AUDB-68`・`ORST-3`・`ORST-4`・`ORST-13`・`LIB-12`）。追記と採番、人の actor の拒否、受けた ID の再適用、接続の 2 つの一覧を確かめる。2 プロセス・途中停止・台帳先行・同時の再適用・記録が付いた通常の操作は見ない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この 2 つの入口を流す実装は `TombstoneLedger`・`LedgerApplicationStore` を満たす必要がある。流さなければ変更は不要。
- `fandhe-auth-core` に、操作中のセッションの条件の型 `db_contract::ActingSessionCondition` を追加した（`TASK-236`・`SESS-38`・`AUDB-2`・`D-2026-12-26-1` の (3)(l)）。有効の条件の定義はこの型の doc に置き、`OwnSessionRevocation` の公開の署名は変えない。型だけでは、実装が書き込みの中で条件を確かめることまでは強制しない。名前は仮称で人の確認待ち。
- **破壊的変更**: `fandhe-auth-core` に型 `db_contract::CredentialAddition` と必須の操作 `CredentialStore::register_additional_credential` を追加した（`TASK-236`・`SESS-38`・`AUDB-2`・`LIB-9`）。passkey の追加の入口は、操作中のセッションの有効性と本人が登録済みであることを条件にするこの操作だけで書く（未登録の本人は拒否し、登録状態は変えない。`IDLK-17`。登録済みの条件は、厳しくする向きの利用者の決定。#7990）。`register_credential` の署名と意味は変えない。名前は仮称で人の確認待ち。
  移行: `CredentialStore` の実装は、有効なセッション（`ActingSessionCondition` の有効の条件）と登録済みの本人の確認、credential の保存を 1 つの原子的な操作で行い、登録状態は変えない。先に読んでから書く 2 往復にしない。不成立なら何も書かず、理由を区別せず `Rejected(AlreadyConsumed)` を返す（拒否の種別は仮置き）。
- **破壊的変更**: `fandhe-auth-db-tests` に表 `contract::credential::additional::additional_cases`（5 件。成功側は登録済みの本人で行い、未登録の本人の拒否と、値を入れ替えた旧いセッション ID の拒否を含む。実装は `rotate_session_with_notice` も要る）を追加し、入口 `suite::credential`・`suite::credential_report` に結線した（`TASK-236`・`SESS-38`・`LIB-12`）。入口の境界に `SessionStore`・`SessionValueHashSource`・`EnrollmentStore`・`EnrollmentSeed` が増える。並行の失効は戻り値では見分けられないので、実装の試験が持つ。`grant_suite` には結線しない。
  移行: 入口に渡す型へ上の 4 つを実装し、条件の確認と書き込みを 1 つの原子的な操作にして、不成立なら何も書かず一様に拒否する。
- **破壊的変更**: `fandhe-auth-core` の `OutboundHttp` のうち、失効の通知の送出に使う口の実装に、内容の符号化（圧縮）をかけず、渡された本文のバイト列をそのまま送る義務を足した（`TASK-401` 4/8・`RVPG-16`・`D-2026-10-23-6`）。シグネチャの変更は無いが、義務が増えるため印を付ける側に倒した（印の要否は人の確認待ち）。Plugin に渡す口は対象外。
  移行: 通知を送る HTTP クライアントで、要求の本文の自動の圧縮を切り、`Content-Encoding` を付けない。
- **破壊的変更**: `fandhe-auth-core` の `CredentialRevocation` に `with_ledger_entry`・`ledger_entry`、`RecoveryCompletion` に `with_ledger_records`・`ledger_records` を追加し、`RevocationStore::revoke_credential_with_notice`・`RecoveryFlowStore::complete_recovery` の実装に、台帳の記録が付いた呼び出しの義務を足した（`TASK-616` 6/8・`AUDB-68`・`ORST-9`・`ORST-16`）。シグネチャの変更は無いが、義務が増えるため印を付ける側に倒した（印の要否と名前は人の確認待ち）。
  移行: 実装は、記録があるときに状態の更新・番号の記録・適用済みの番号の前進を 1 つのトランザクションにする。番号を持てない実装は、何も変えず `StoreError::Unknown` を返す（黙って無視しない）。詳しくは各操作の doc。記録を付けない呼び出しの挙動は変えない。
- **破壊的変更**: `fandhe-auth-db-tests` に、契約ごとに全部の表を流す入口の module `suite`（`suite::<契約>`・`suite::<契約>_report`・`suite::Report`・`suite::TABLES`・`suite::EMPTY_TABLES`）を追加した。あわせて `runner::Report` を `runner::TableRun` に改名し、`TableRun`・`CaseOutcome` の欄を非公開にした（`TASK-718` 2/10・`LIB-8`・`LIB-11`・`LIB-12`・`AUDB-6`）。名前は仮称で人の確認待ち。
  入口は、不合格・表が 0・実行 0 件の表のどれかで試験を失敗させ、合格を表す値は返さない。ケースが 0 件の表（`EMPTY_TABLES`）と、表でない枠は流さない。
  移行: `runner::Report` を `runner::TableRun` に置き換える。欄の `implementation`・`outcomes`・`id`・`failure` は同じ名前の読み出し（`outcomes()`・`id()`・`failure() -> Option<&str>`）に置き換える。`TableRun`・`CaseOutcome` は外で組み立てられないので、要る場合は自前の表を `run_cases` に流して作る。契約を全部流すなら `suite` の入口を使う（表ごとの `run_cases` も残る）。
- `fandhe-auth-core` の `external_login` に client secret の送り方の型 `ClientSecretMethod` を追加した（`TASK-743` 1/10・`PLG-42`）。定義は本体に 1 つだけ置き、`fandhe-auth-plugin-oidc` の `token_exchange::ClientSecretMethod` は再公開として今のパスのまま使える（再公開で残すのは Claude の案）。値・`from_name`・実装する trait は変えない。名前は仮称で人の確認待ち。
- `fandhe-auth-client` に `refresh_coalesce::session_refresh`（`SessionRefresher`・`SessionTokenStore`・`RefreshRequestPort`・`RenewedTokens`・`StoredRefresh`・`SendMark`・`StoreRenewed`・`SessionRefreshError`・`RefreshRequestFailed`）を追加した（`TASK-325` 1/8・`OCL-56`・`AUDB-19`・`AUDB-20`）。セッションの key で呼ぶ更新の入口で、排他の中で送信前の印を置いて保存中の refresh を読み、Provider へ 1 回出し、保存してから排他を解放する。読み取りと保存は、記録が有効で世代が判断の時点と同じときだけ成り立つ条件つきの操作（結果は `StoredRefresh`・`StoreRenewed`）。排他の取得か読み取りの時点で世代が違えば Provider へ出さず `SharedRefresh::RenewedElsewhere` を返し（他の更新のほか失効・書き換えを含むので、読み直すときは失効の有無も確かめる）、更新の間に記録が失効・消去されたか書き換えられたときはアクセストークンを返さず `SessionRefreshError::Superseded` を返す。保存の口が失敗を返したら、排他の中で同じ条件の保存を 1 回だけやり直し、確かめられなければ `SessionRefreshError::StoreFailed`（保存できたかは不明）を返す。印が解けるのは、保存の成立、消費されていないと分かる失敗（`RefreshRequestFailed::NotConsumed`。Provider が refresh の消費より前に返し、経路が自動で送り直さないと確かめた失敗だけ。確かめていなければ `Unavailable`）の後の解放、失効・再ログインだけ。印がある間は Provider へ出さず `SessionRefreshError::Unresolved` を返すので、結果が分からない失敗（`Unavailable`）が実は回転していなくても再ログインになる。`Rejected` は提示した refresh が無効な場合（`invalid_grant`）だけ。失敗の後の記録の失効（`run` に渡した世代と一致するときだけ）と打ち切りは呼び出し側の義務。同じインスタンスで束ねた後続のうち、先頭と違う世代を渡したものには、先頭の結果の種類によらず `SharedRefresh::RenewedElsewhere` を返し、先頭のアクセストークンは渡さない。世代は `SessionRefresher::generation` で読む。口の実装は組込み先が持つ。名前は仮称で人の確認待ち。互換を保つ追加。
- **破壊的変更**: `fandhe-auth-core` に、本人が自分の認証セッション 1 件を失効させる契約の形を追加した（`TASK-231` 5/8・`SESS-29`・`LIB-9`）。型 `db_contract::SessionHandle`・`db_contract::OwnSessionRevocation`・`db_contract::OwnSessionRevoked`、`SessionRecord::with_handle`・`handle`、`RevocationStore::revoke_own_session_with_notice`。名前は仮称で人の確認待ち。
  trait の新しい操作は既定の実装が未対応の誤りを返す。上書きしない保存先では個別失効が成立しない。
  破壊的とする理由は、既存の `insert_session`・`rotate_session_with_notice` の実装はコンパイルが通っても契約を満たさなくなり、行の定義に列 `handle` が増えるため。
  移行: 行に `handle` の列を足して `SessionRecord::handle` の値を保存し、一意にする。重複は `AlreadyRegistered` で拒否し、値の入れ替えでは変えない。個別失効を使うなら `revoke_own_session_with_notice` を上書きする。
  上書きする実装は、`current` が同じ本人の未失効・期限内・通常のスコープの行であることを失効と同じ原子的な操作の中で確かめ、満たさなければ何も書かず一様に拒否する。保存の形は、識別子を秘密値に含めるかが未決のため定めていない。
  PostgreSQL の参照実装（`fandhe-auth-adapter-pg`。試験専用）は、`auth_sessions` に列 `handle_sha256`（識別子の SHA-256。NULL 可・一意）を足し、個別失効を実装した。表の定義は初期化の SQL だけで、列の無い既存の表には足さない。
- **破壊的変更**: `fandhe-auth-db-tests` の `own_session_revocation_cases` にケース `SESS-29/mutual-revocation-ends-only-one` を追加した（`TASK-231` 6/8・`SESS-29`・`AUDB-2`・`LIB-12`）。同じ本人の 2 件が互いを指す失効を同時に出し、ちょうど 1 件だけが成立することを確かめる。表の件数は 6 件から 7 件になる。型・trait・署名は変えない。名前は仮称で人の確認待ち。
  移行: この表を流す実装は、操作中のセッションの条件の確認と失効を 1 つの原子的な操作にする。負けた側は拒否（`Rejected`）か、何も反映しない `Retryable` を返す（`Unknown` と両方 `Retryable` は不合格。`Retryable` を許す扱いは暫定）。表を流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に表 `contract::session::own_session_revocation_cases`（6 件）を追加した（`TASK-231` 5/8・`SESS-29`・`LIB-12`）。識別子で指した失効、識別子の重複の拒否（値の回転で作る行を含む）、他の本人・未知・失効済みの一様の拒否、操作中のセッションの条件、値の入れ替えの前の操作中の扱いを確かめる。通知と記録の件数は見ない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。
  移行: この表を流す実装は、識別子を保存し、`revoke_own_session_with_notice`・`rotate_session_with_notice`・`renew_session_value`・`revoke_session`・`assign_session_scope` を実装する必要がある（未対応の操作があるケースは不合格になる）。表を流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::credential::deleted_login::deleted_login_cases` を追加した（`TASK-234` 5/6・`SESS-34`・`PKEY-26`・`LIB-12`）。認証手段を失効させた後、その credential が `list_credentials` で引けず、残した credential と他の本人の credential は引けることを確かめる。応答の検証・finish の判定は見ない。
  既存の型と関数の署名は変えない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この表を流さなければ変更は不要。流す実装は、失効の直後から一覧に返さないことが要る（契約の doc に既にある義務）。
- **破壊的変更**: `fandhe-auth-db-tests` の `credential_delete_cases` にケース `AUDB-47/credential-delete-revoked-keep` を追加し、`AUDB-47/credential-delete-keep-session` に残したセッションの作成時刻・絶対期限が変わらないことの確かめを足した（`TASK-234` 4/6・`SESS-34`・`LIB-12`）。表の関数の境界に `CredentialDeleteSessionTimesReadBack`（型 `CredentialDeleteSessionTimes` を返す）が増え、表の件数は 4 件から 5 件になる。名前は仮称で人の確認待ち。
  移行: この表を流している実装は、`CredentialDeleteSessionTimesReadBack` を実装する。あわせて、残したセッションの作成時刻と絶対期限を変えないこと、失効済みの `keep_session` は残さずその系列も失効させることが要る。
- **破壊的変更**: `fandhe-auth-core` の `RevocationStore::revoke_credential_with_notice` の実装の義務に、「`keep_session` で残したセッションの作成時刻と絶対期限を変えない」を足した（`TASK-234` 4/6・`SESS-34`）。シグネチャは変えない。
  移行: 実装が残したセッションの行の時刻を書き換えている場合は、書き換えをやめる。
- **破壊的変更**: `fandhe-auth-db-tests` の `credential_delete_cases` にケース `AUDB-47/credential-delete-keep-session` を追加した（`TASK-234` 3/6・`SESS-33`・`SESS-34`・`LIB-12`）。認証手段の失効で操作中のセッションを `keep_session` に渡し、そのセッションと系列は失効も通知も無く、他のセッションと系列は失効して通知が積まれることを確かめる。契約の操作までで、削除の入口は見ない。
  表の件数は 3 件から 4 件になる。型・trait・署名は変えない。名前は仮称で人の確認待ち。
  移行: この表を流している実装は、`keep_session` のセッションと系列を失効させずその通知を 0 件にし、他のセッションと系列の通知を積む必要がある（契約の doc に既にある義務）。
- **破壊的変更**: `fandhe-auth-db-tests` の `session_revoked_token_cases` にケース `SESS-30/refresh-rejected-each` を追加した（`TASK-232` 3/4・`SESS-30`・`LIB-12`）。1 つのセッションに属する未消費の refresh 20 件の回転が、失効後は 20 件とも未知の値と同じ拒否になって行を変えず、別のセッションの 20 件は回転できることを確かめる。ストレージ契約の回転までで、HTTP の refresh grant の応答は見ない。
  表の件数は 2 件から 3 件になる。表の関数の境界に `RefreshReuseReadBack` が増える。名前は仮称で人の確認待ち。
  移行: この表を流している実装は、`RefreshReuseReadBack` を実装し、追加のケースも通す必要がある。
- **破壊的変更**: `fandhe-auth-db-tests` の `session_revoked_token_cases` にケース `SESS-30/access-session-checked-each` を追加した（`TASK-232` 2/4・`SESS-30`・`LIB-12`）。1 つのセッションから発行したアクセストークン 20 件のそれぞれで発行元のセッションを読み直し、失効後は 20 件とも無効、別のセッションは 20 件とも有効であることを確かめる。ストレージ契約の読みまでで、introspection の応答は見ない。
  表の件数は 1 件から 2 件になる。既存の型と関数の署名は変えない。
  移行: この表を流している実装は、追加のケースも通す必要がある（失効後の `session_authentication` が呼び出しごとに無効を返す）。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::token::session_revoked_tokens::session_revoked_token_cases` を追加した（`TASK-232` 1/4・`SESS-30`・`LIB-12`）。1 つのセッションからアクセストークンと refresh を各 20 件用意し、失効の前後の状態を比べる。introspection の応答と、失効後の拒否が 20/20 であることは見ない。
  新しい trait は無く、既存の型と関数の署名と判定は変えない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この表を流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-core` の `AuthConfig` に 9 欄（`session_country_retention`・`auth_code_ttl`・`client_assertion_max_lifetime`・`rp_jwks_max_stale`・`delivered_code_ttl`・`device_code_expires_in`・`device_poll_interval`・`api_key_default_lifetime`・`api_key_max_lifetime`）と検査を追加した（`TASK-726` 6/10・`HOST-17`・`HOST-18`）。
  `client_assertion_max_lifetime` は既定値が無く、未設定は `validate` が拒否する。名前は仮称で人の確認待ち。
  移行: `with_client_assertion_max_lifetime` を設定する。他の 8 欄は既定値のままでよい。上限を超える値と 0 は拒否される（`client_assertion_max_lifetime` の上限は `Changed` の項）。`device_poll_interval` は 5 秒未満を拒否する。`device_code_expires_in` と `device_poll_interval` は秒未満の端数も拒否する。`api_key_default_lifetime` が `api_key_max_lifetime` を超える構成も拒否する。
- `fandhe-auth-core` の `LedgerReapplyReport` に、接続の 2 つの一覧を持たせる `with_connection_changes` と、読み取りの `connections_to_disable`・`connections_to_reenable` を追加した（`TASK-616` 5/8・`ORST-4`・`AUDB-68`）。名前は仮称で人の確認待ち。`new` の一覧は空で、API の追加そのものは互換を保つ。
- **破壊的変更**: `fandhe-auth-core` の `LedgerApplicationStore` の実装と呼び出し元に、接続の一覧の義務を足した（`TASK-616` 5/8・`ORST-4`・`D-2026-12-12-17`）。シグネチャの変更は無いが、義務が増えるため印を付ける側に倒した（印の要否は人の確認待ち）。
  移行: 実装は、並びにある接続を適用済みのものも含めて 2 つの一覧のどちらかに入れる。あわせて、この版で trait の doc に足した次の義務を満たす。(a) 適用した番号を 1 件ずつ記録し、番号の更新と同じトランザクションで書く（書き手の ID があれば添える）。(b) 適用しなかった（飛ばした）番号を越えて適用済みの番号を進めない。(c) 適用先の無い種類の記録と、同じトランザクションで状態を更新できない接続の記録は、済みにしない。(d) 台帳が受ける ID は、長さ・NUL を理由に並びを止めず適用できるようにする。`after` が適用済みの番号より大きい場合の誤りの値は、今は `StoreError::Unknown`（専用の種類を足すかは未決）。
  呼び出し元は、適用した状態を認証・発行・鍵の登録と切替が拒否の条件として読むようにし、読む経路が無い種類があるうちは、`Ok` を理由に発行を再開しない。停止・削除・passkey の削除（復旧での全削除を含む）の適用で、既存のセッション・refresh・エージェントの登録を失効させることを定めていない（#7896 で未決）。それらが使えるまま残るうちは、`Ok` を理由に発行を再開しない。接続を有効に戻す処理は最後の並びまで一覧を積み上げた後に行う。また、並びを分けるなら一覧を積み上げ、処理が済む前に中断したら接続の記録より前の `after` から読み直す。
- `fandhe-auth-core` の `LedgerReapplyReport` に、適用済みの番号が適用しなかった記録の手前で止まっていることを返す `halted_at_skipped` を追加した（`TASK-616` 5/8・`AUDB-68`・`ORST-13`）。名前は仮称で人の確認待ち。欄と構築子は変えず、API の追加そのものは互換を保つ。型に `#[must_use]` を付けたので、結果を捨てる呼び出しには警告が出る。
- **破壊的変更**: `fandhe-auth-core` の `LedgerApplicationStore` の呼び出し元に、番号が止まった場合の義務を足した（`TASK-616` 5/8・`AUDB-68`）。シグネチャの変更は無いが、義務が増えるため印を付ける側に倒した（印の要否と置き方は人の確認待ち）。
  移行: `halted_at_skipped` が `Some` の間は再適用が終わったと扱わず、発行を再開しない。残りは適用済みの番号を `after` にして、残り全部を 1 回の並びで渡す。止まった状態の解き方は未決（#2132）。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::race_tabs_send_invalid_to_sign_in` を追加した（`TASK-221` 4/4・`SESS-16`・`LIB-12`）。`race_tabs_keep_confirmed_auth_time` の判定を通したうえで、両タブがもう一度要求し、拒否されたタブの旧い値は全画面でログインの誘導へ、成功したタブの新しい値は描画へ進むことを判定する。画面の応答の実行は見ない。
  既存の型と関数の署名と判定は変えない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この判定を流すなら `SessionStateReadBack` も実装し、同じ保存先では `race_tabs_keep_one_value`・`race_tabs_keep_confirmed_auth_time` と併せて流さない。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::race_tabs_keep_confirmed_auth_time` を追加した（`TASK-221` 3/4・`SESS-16`・`LIB-12`）。`race_tabs_keep_one_value` の判定を通したうえで、全ての回で `auth_time` が入れ替えに成功した側の再認証の時刻であることを判定する。「後に確定した再認証」を成功した側と読むことは、利用者の判断待ち。
  既存の型と関数の署名と判定は変えない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この判定を流すなら `SessionStateReadBack` も実装し、同じ保存先では `race_tabs_keep_one_value` と併せて流さない。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::race_tabs_keep_one_value` を追加した（`TASK-221` 2/4・`SESS-16`・`LIB-12`）。2 つのタブの競合を既定の 20 回以上流し、全ての回で有効なセッション値が 1 つ、認証セッションの行が 1 件のままであることを判定する。`auth_time` と遷移先は見ず、競合の途中の状態は測らない。
  既存の型と関数の署名は変えない。`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この判定を流すなら `SessionStateReadBack` も実装する。流さなければ変更は不要。
- `fandhe-auth-core` に、組込み先の前段の試行の制限を問う口 `attempt_gate`（`AttemptGate`・`AttemptKind`・`AttemptDecision`）を追加した（`TASK-815` 1/8・`HOST-26`）。`AttemptGate` 以外の名前は仮称で人の確認待ち。互換を保つ追加で、破壊的変更ではない。
  検証の関数への結線は招待の値の検査だけ（`Changed` の 2/8）。この口があることは、前段の制限があることを示さない。計数・上限・待ち時間は組込み先が持つ。
- `fandhe-auth-core` の `Rejection` に、状態を変える台帳の記録を actor なし・自動の actor で追記しようとした拒否 `ActorNotAccepted` を追加した（`TASK-616` 3/8・`AUDB-68`・`AUDB-30`）。名前は仮称で人の確認待ち。`non_exhaustive` の列挙への追加で、互換を保つ（破壊的変更ではない）。
- `fandhe-auth-core` の `AuthEvent` に管理操作の拒否の種別 `AdminActionRejected` と、その欄の型 `AdminActionEventDetail`（操作の語・理由の語・時刻）を追加した（`TASK-725`・`HOST-13`・`HOST-15`）。種別の名前と語は仮称で人の確認待ち。`AuthEvent` は `non_exhaustive` で、互換を保つ追加（破壊的変更ではない）。本番の呼び出し箇所はまだ無い。
- `fandhe-auth-core` の墓標の台帳の型に、actor・対象・変更・書き手の ID の型（`LedgerActor`・`LedgerTarget`・`LedgerChange`・`LedgerWriterId`・`LedgerOperatorId`・`LedgerEntryError`）、`NewLedgerEntry::new`・`LedgerRecord::new`、actor の規則 `LedgerEntryKind::accepts_actor` を追加した（`TASK-616` 2/8・`AUDB-68`・`ORST-4`）。名前は仮称で人の確認待ち。状態を変える記録は、人の actor が無ければ組み立てられない。実装と呼び出し元はまだ無い。構築子の無かった型への追加で、互換を保つ（破壊的変更ではない）。
- **破壊的変更**: `fandhe-auth-db-tests` に 2 つのタブが同時に再認証を完了する場合を流す枠 `contract::session::race_tabs_once`・`race_tabs_all` と、その型（`ReauthTab`・`TabJitter`・`TabDelay`・`TabRaceConfig`・`TabOutcome`・`TabAttempt`・`TabRace`・`DEFAULT_TAB_TRIALS`・`MAX_TAB_JITTER_MS`）を追加した（`TASK-221` 1/4・`SESS-16`・`LIB-12`）。タブごとに 0〜5 ms 遅らせた `renew_session_value` を並行に出して戻り値を記録するだけで、合否は付けない。
  `grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この枠を流すなら `SessionStore::renew_session_value`・`SessionValueHashSource`・`TabDelay` を実装する。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::session::session_list_cases` に 1 件追加し 4 件にした（`TASK-231` 3/8・`SESS-37`・`LIB-12`）。一覧の各項目の作成時刻・最後の操作の時刻・操作中の印と、`touch_session` が対象の行の最後の操作の時刻を変え、他の行と作成時刻を変えないことを見る（絶対期限と `auth_time` は `session_times_cases` が見る）。
  型と trait は変えない。ケース id は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この表を流す実装は、`touch_session` が対象の行の最後の操作の時刻を更新し（他の行と作成時刻は変えない）、一覧がその値を返すことを満たす。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_list_cases`（3 件）を追加した（`TASK-231` 1/8・`SESS-37`・`SESS-36`・`LIB-12`）。本人の未失効かつ期限内の行だけが一覧に出ること、操作中の印の範囲、他のセッションの失効の後に 1 件残ることを見る。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 新しい表を流すなら `SessionStore`・`RevocationStore`・`SessionValueHashSource` を実装する（新しい trait は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` の `contract::token::concurrent` に、64 並列の試験の実行時間の比の上限 R の判定（`RunTimeRatioLimit`・`RunTimeSample`・`RunTimeRatioVerdict`・`judge_run_time_ratio`）を追加した（`TASK-596` 1/2・`AUDB-33`・`AUDB-19`・`LIB-12`）。実行どうしの合計時間の最大 ÷ 最小が R 以内で、デッドロックが全ての回で 0 件のときだけ合格にする。R は引数で渡し、既定値は無い。
  既存の型と関数は変えない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: この判定を流さなければ変更は不要。
- `fandhe-auth-core` に墓標の台帳の契約 trait `TombstoneLedger`・`LedgerApplicationStore` と、その型（`LedgerSeq`・`LedgerEntryKind`・`NewLedgerEntry`・`LedgerRecord`・`LedgerReapplyBatch`・`LedgerReapplyReport`）を追加した（`TASK-616` 1/8・`AUDB-68`）。名前は仮称で人の確認待ち。操作の形だけで、実装と呼び出し元はまだ無い。互換を保つ追加で、破壊的変更ではない。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_renewal_count_cases`（2 件）を追加した（`TASK-219` 7/8・`SESS-12`・`OPRV-25`・`OPRV-26`・`LIB-12`）。値の入れ替えの前後の行・`auth_time`・通知・再認証と失効と発行の記録の件数を同じ保存先で比べる。`max_age` の判定と認可コードの発行は見ない。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 新しい表を流すなら、既存の読み返しの trait（`SessionStateReadBack`・`SessionReauthRecordReadBack`・`SessionRevocationReadBack`・`SessionIssuanceReadBack`）と準備の trait（`SessionValueHashSource`・`SessionLineageSeed`・`SessionNoticeTargetSeed`）、`RevocationStore` を実装する（新しい trait は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-core` の `AuthConfig` に件数の欄 3 つ（`pending_authz_capacity`・`authz_requests_per_source`・`delivered_code_max_failures`）と `with_*`・読み出しを足し、`validate` が 0 と上限超過を拒否するようにした（`TASK-726` 5/10・`HOST-17`・`HOST-18`・`OPRV-24`・`THRT-30`・`AMTH-9`・`LIFE-63`）。`ConfigErrorKind` に `TooSmall`・`TooLarge` を追加した。名前は仮称で人の確認待ち。
  既定値は上限でもある。欄を読む側はまだ無く、`THRT-26` の回数・窓は検査しない。
  移行: 既定値のままなら不要。上限を超える値と 0 は拒否される。
- **破壊的変更**: `fandhe-auth-plugin-oidc` に認可コードの交換の module `token_exchange`（`exchange_code`・`ClientSecretMethod`・`ConnectionTokenClient`・`TokenEndpoint`・`RedirectUri`・`TokenExchangeLimits`・`ExchangedIdToken`）と、`google::AUTHORIZATION_ENDPOINT`・`google::TOKEN_ENDPOINT` を追加した（`TASK-739`・`PLG-6`・`PLG-38`・`PLG-42`）。client secret の送り方は `client_secret_basic` か `client_secret_post` を必ず指定し、既定は無い。`google::OUTBOUND_DESTINATIONS` は変えていないので、コード交換を使う組込み先は `TOKEN_ENDPOINT` を自分で許可リストに足す。名前・置き場は仮称で人の確認待ち。型の追加だが、接続の設定の型を足すので印を付ける側に倒した。
  移行: 既存の利用側に要る作業は無い。コード交換を使う組込み先は `TOKEN_ENDPOINT` を許可リストに足す。
- **破壊的変更**: `fandhe-auth-core` の `AuthConfig` に時間の欄 7 つ（`session_idle_timeout`・`session_touch_interval`・`reauth_window`・`passkey_state_ttl`・`pending_authz_ttl`・`clock_skew`・`rp_iat_future_tolerance`）と `with_*`・読み出しを足し、`validate` が時間の範囲と関係式（`R ≥ F ≥ B` ほか）を検査するようにした（`TASK-726` 4/10・`HOST-17`・`HOST-18`・`RVPG-30`・`IDLK-22`）。名前は仮称で人の確認待ち。
  `rp_iat_future_tolerance` は既定値の無い必須の項目で、ほかの 6 欄は初期値を持ち、締める側だけを受ける。登録ごとの寿命の上限（`OCL-7`）はまだ `validate` から呼ばない。
  移行: `with_rp_iat_future_tolerance` で RP の受理側の許容を設定する。初期値より長い値、ミリ秒で 0 になる値、関係式を破る値は拒否される。`first_passkey_grant_ttl` は 5 分〜1 時間（両端を含む）の外も新たに拒否される（`IDLK-22`）。
- **破壊的変更**: `fandhe-auth-core` に外向き通信のポート（`OutboundHttp`・`ConnectionOutbound`）の契約テストと変異を追加した（`TASK-723` 9/10・`HOST-7`・`HOST-8`・`HOST-24`・`LIB-13`。試験の中だけ）。
  公開 API と本番の振る舞いは変えない。組込み先が流す公開の契約の部品は作っていない。契約テストの追加は印を付ける側に倒した。
  移行: 不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_renewal_record_cases`（2 件）と、試験専用の読み返し `SessionReauthRecordReadBack` を追加した（`TASK-219` 5/8・`SESS-12`・`AAUD-36`・`LIB-12`）。あわせて、値の入れ替えの既存の 3 表が `renew_session_value` に渡す記録の種別を `Issuance` から `Reauthentication` に変えた（合否の期待は同じ）。
  `grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 認証セッションの保存を実装する側は、`ChangeKind::Reauthentication` を保存できるようにする。新しい表を流すなら `SessionReauthRecordReadBack`（と既存の `SessionValueHashSource`・`SessionRevocationReadBack`・`SessionIssuanceReadBack`）を実装する。
- `fandhe-auth-core` の `ChangeKind` に再認証の完了の種別 `Reauthentication` を追加し、引き継ぐ再認証の入口が渡す種別を `Issuance` から替えた（`TASK-219` 5/8・`SESS-12`）。名前は仮称で人の確認待ち。`non_exhaustive` の列挙への追加で、互換を保つ（破壊的変更ではない）。
- **破壊的変更**: `fandhe-auth-core` の設定の型に検査関数 `AuthConfig::validate` と、戻り値の型 `ValidConfig`、誤りの型 `ConfigError`・`ConfigErrorKind` を追加した（`TASK-726` 3/10・`HOST-17`）。名前は仮称で人の確認待ち。
  未設定の項目と、既存の各領域の検査が拒否する値を、項目名つきで拒否する。R・F・B の関係式などはまだ検査しない（#5295〜#5297）。欄と既定値は変えず、既存の利用側のコードは変えずに済むが、設定の型に関わる変更は印を付ける側に倒した。
  移行: 不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_renewal_notice_cases`（2 件）を追加した（`TASK-219` 4/8・`SESS-12`・`LIB-12`）。値の入れ替えが、送出に回る通知・失効の記録・系列の失効を増やさないことを見る。変更のフィードと `logout_token` の実際の送出は見ない。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 新しい表を流すなら `renew_session_value` を上書きし、`RevocationStore`・`SessionValueHashSource`・`SessionLineageSeed`・`SessionNoticeTargetSeed`・`SessionRevocationReadBack` を実装する（新しい trait は無い）。流さなければ変更は不要。
- `fandhe-auth-plugin-oidc` に、Google の接続を共通部品の設定として表す定数の module `google`（`ISSUER`・`JWKS_URI`・`SIGNING_ALG`・`REQUIRED_SCOPE`・`OUTBOUND_DESTINATIONS`）を追加した（`TASK-739` 7/10・`PLG-27`）。名前・置き場は仮称で人の確認待ち。互換を保つ追加で、破壊的変更ではない。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::token::session_renewal::session_renewal_token_cases`（3 件）を追加した（`TASK-219` 3/8・`SESS-12`・`LIB-12`）。値の入れ替えの後も refresh の系列と発行済みトークンが失効せず、系列がセッションの失効と絶対期限に従うことを見る。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 新しい表を流すなら `renew_session_value` を上書きし、`SessionValueHashSource`・`SessionOwnedRefreshSeed`・`RefreshReuseReadBack`・`AuthCodeIssuedReadBack` を実装する（新しい trait は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-core` の設定の型 `AuthConfig` に `session_absolute_lifetime`（認証セッションの絶対期限の長さ。既定 24 時間）を足し、`with_session_absolute_lifetime` と同名の読み出しを公開した（`TASK-223` 1/8・`SESS-18`）。名前は仮称で人の確認待ち。
  欄は非公開で既定値があり、既存の利用側のコードは変えずに済む。設定の型の変更は互換を保つ追加の対象外に含めないため、印を付ける側に倒した。
  移行: 不要。
- `fandhe-auth-core` の `outbound_http` に、名前解決の結果が内部向けなら拒否する判定 `check_plugin_resolution` を追加した（`TASK-723` 5/10・`HOST-8`）。解決した IP の全件を渡し、空か 1 件でも拒否する範囲に当たれば `Denied` を返す。名前解決の結果への適用と、拒否する範囲は〔提案〕で人の確認待ち。呼び出すのは組込み先の実装。名前・置き場は仮称で人の確認待ち。互換を保つ追加で、破壊的変更ではない。〔→ 2026-12-24（`TASK-723` 10/10）: 名前解決の結果への適用と拒否する範囲は `D-2026-12-24-5` で決まった。名前・置き場は人の確認待ちのまま。〕
- **破壊的変更**: `fandhe-auth-core` に `SecretProvider` の契約テストと変異を追加した（`TASK-722` 7/8・`HOST-3`・`HOST-5`・`HOST-6`・`HOST-24`・`HOST-25`・`LIB-13`。試験の中だけ）。
  公開 API と本番の振る舞いは変えない。組込み先が流す公開の契約の部品は作っていない。契約テストの追加は印を付ける側に倒した。
  移行: 不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_renewal_cases`（4 件）と、試験専用の読み返し `SessionStateReadBack`・`SessionStateSnapshot` を追加した（`TASK-219` 2/8・`SESS-12`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 認証セッションの保存を実装する側は、新しい表を流すなら `renew_session_value` を上書きし、`SessionStateReadBack` と既存の `SessionValueHashSource` を実装する。流さなければ変更は不要。
- `fandhe-auth-core` の `SessionStore` に引き継ぐ再認証の値の入れ替え `renew_session_value` と、その引数の型 `SessionRenewal` を追加した（`TASK-219` 1/8・`SESS-12`）。名前は仮称で人の確認待ち。既定の実装は何も書かず未対応の誤りを返し（`HOST-23`）、互換を保つ追加で、破壊的変更ではない。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_rotation_cases`（6 件）と、試験専用の `SessionNoticeTargetSeed`・`SessionIssuanceReadBack`・`SessionInterruptedRotate`・`SessionRotateInjection`・`SessionRotationFixture` を追加した（`TASK-218`・`SESS-10`・`AUDB-2`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 認証セッションの保存を実装する側は、新しい表を流すなら `SessionNoticeTargetSeed`・`SessionIssuanceReadBack`・`SessionInterruptedRotate`（加えて既存の `SessionValueHashSource`・`SessionLineageSeed`・`SessionRevocationReadBack`）を実装する（既定の実装は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-core` の設定の型 `AuthConfig` に `logout_token_lifetime`（`exp − iat`。既定 120 秒）と `logout_receiver_clock_skew`（受け手の時計のずれの許容幅。既定は T_skew の初期値）を足し、`with_logout_token_lifetime`・`with_logout_receiver_clock_skew` と同名の読み出しを公開した（`TASK-379` 6/8・`RVPG-9`・`CLM-20`）。名前は仮称で人の確認待ち。
  欄は非公開で既定値があり、既存の利用側のコードは変えずに済む。設定の型の変更は互換を保つ追加の対象外に含めないため、印を付ける側に倒した。
  移行: 不要。
- `fandhe-auth-core` の `outbound_http` に、接続に絞った外向き通信の口 `ConnectionOutbound` を追加した（`TASK-723` 3/10・`HOST-8`・`HOST-9`・`PLG-22`）。`send` の前に接続の許可リストを通し、外れた要求は内側の口を呼ばずに `Denied` を返す。名前・置き場は仮称で人の確認待ち。互換を保つ追加で、破壊的変更ではない。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::pairwise_id`（`cases`〔3 件〕・`use_order::use_order_cases`・`tamper::tamper_cases`・複数プロセスの枠 `race` と、試験専用の `PairwiseIdReadBack`・`PairwiseTamperProbe`）を追加した（`TASK-707` 5/8・`AUDB-72`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: `sub`・`sid` の保存を実装する側は、新しい表を流すなら `PairwiseIdReadBack` を実装し、更新・削除の拒否の表（`tamper_cases`）も流すなら `PairwiseTamperProbe` も実装する（既定の実装は無い）。流さなければ変更は不要。
- `fandhe-auth-core` の `SecretError` に `Unavailable`（接続障害）・`Timeout`（時間切れ。応答なしを含む）・`PermissionDenied`（権限なし）を追加した（`TASK-722` 2/8・`HOST-5`）。名前は仮称で人の確認待ち。`non_exhaustive` の列挙への追加で、互換を保つ（破壊的変更ではない）。
- **破壊的変更**: `fandhe-auth-core` に、戻り先・保留した認可要求の表示・passkey の操作の開始・本人のセッションの一覧の 4 つの判定の契約テストを追加した（`TASK-774` 7/8・`LIB-12`。試験の中だけ）。
  公開 API と既存の判定は変えない。組込み先が流す公開の契約の部品は作っていない。契約テストの追加は印を付ける側に倒した。
  移行: 不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::connection_revocation_record_cases`（2 件）と、試験専用の読み返し `SessionRevocationReadBack`・`SessionRevocationEffects` を追加した（`TASK-754` 5/6・`AUDB-78`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 認証セッションの保存を実装する側は、新しい表を流すなら `SessionRevocationReadBack` を実装する（既定の実装は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::audit::copy`（`copy_cases`〔3 件〕と、試験の確認専用の `AuditCopyTamperProbe`・`AuditCopyRewriteScope`）を追加した（`TASK-499` 5/6・`AAUD-29`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 監査の写しの照合を実装する側は、新しい表を流すなら `AuditCopyTamperProbe` を実装する（既定の実装は無い）。factory はケースごとに、監査の行も写しも空の保存先を返す。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::session::session_times_cases`（2 件）と試験の準備専用の `SessionValueHashSource` を追加した（`TASK-213` 6/8・`SESS-13`・`LIB-12`）。
  既存の表と trait は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 認証セッションの保存を実装する側は、新しい表を流すなら `SessionValueHashSource` を実装する（既定の実装は無い）。流さなければ変更は不要。
- `fandhe-auth-core` に `csrf_gate`（`decide`・`CsrfGatePolicy`・`CsrfGatePolicyError`・`CsrfGateRequest`・`CsrfGateDecision`）を公開した（`TASK-524` 3/8・`CSRF-1`。#627 のコメントの決定で、spec に記録なし）。名前は仮称で人の確認待ち。互換を保つ追加で、破壊的変更ではない。`CsrfGateDecision`・`CsrfGatePolicyError` は `non_exhaustive`。
- **破壊的変更**: `fandhe-auth-core` の `DeviceRequestStore` に `insert_unique_user_code`（必須のメソッド。既定の実装は置かない）、運び手の型 `UserCodeHmac`、拒否の種類 `Rejection::Collision` を追加した（`TASK-504` 4/8・`DGRT-23`・`SECR-34`・`AUDB-44`。名前は仮称で人の確認待ち）。
  `DeviceRequestStore` を実装する側は `insert_unique_user_code` の実装が要る（権限を緩める既定の実装を置かない。`HOST-23`）。有効な要求の間の HMAC の一意性を DB の制約で守り、違反を `Collision` に分類して返す。
  `fandhe-auth-db-tests` に `contract::device_request::user_code_cases`（4 件）を追加した。既存の表は変えず、`suite` に結線しない。契約テストの追加は印を付ける側に倒した（`LIB-12`）。`Rejection` は `non_exhaustive` で、外の crate の `match` は変更不要。
  移行: `DeviceRequestStore` の実装は `insert_unique_user_code` を足す。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::identity_link::unlink`（`unlink_cases`・`IdentityLinkConditionSeed`）と、`boundary` の `unlink_boundary_cases`・`UNLINK_POINTS` を追加した（`TASK-794` 5/6・`AUDB-74`・`IDLK-8`・`IDLK-20`・`LIB-12`）。
  既存の表は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 保存を実装する側は、解除の表（`unlink_cases`）を流すなら試験専用の `IdentityLinkConditionSeed`・`IdentityLinkReadBack` の 2 つを実装し、境界の表（`unlink_boundary_cases`）も流すなら `IdentityLinkInterrupted` を加えた 3 つを実装する（既定の実装は無い）。流さなければ変更は不要。
- **破壊的変更**: `fandhe-auth-db-tests` に `contract::enrollment::grant`（`grant_cases`・`GrantEffects`・`GrantStore`・`FirstPasskeyGrantReadBack`・`FirstPasskeyGrantConditionSeed`・`FirstPasskeyGrantRestoreRevocation`）と
  `grant::injection`（`grant_injection_cases`・`FirstPasskeyGrantInterrupted`・`GrantIssueInjection`・`GrantConsumeInjection`）を追加した（`TASK-796` 5/6・`AUDB-79`・`ORST-23`・`D-2026-12-12-15`・`LIB-12`）。
  既存の `enrollment::cases` は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。契約テストの追加は印を付ける側に倒した。
  移行: 許可の保存を実装する側は、新しい表を流すなら試験専用の 4 つの口を実装する（既定の実装は無い）。流さなければ変更は不要。
- `fandhe-auth-db-tests` に `contract::identity_link::boundary`（`boundary_cases`・`IdentityLinkInjection`・`IdentityLinkInterrupted`・`IdentityLinkReadBack`・`IdentityLinkRecordCounts`）を追加した（`TASK-794` 3/6・`AUDB-74`・`IDLK-7`）。
  既存の `cases` は変えず、`grant_suite` に結線しない。名前は仮称で人の確認待ち。
- `fandhe-auth-client` の更新の入口に、型 `session_refresh::ReloginNeed`（`#[non_exhaustive]`）とメソッド `SessionRefreshError::relogin_need` を追加した（`TASK-325`・`OCL-56`・`AUDB-20`。名前と対応は人の確認待ち）。更新の誤りから、再ログインが要るかを種類で返す。利用者向けの文言・画面は持たない。

### Changed

- `fandhe-auth-core` の登録の読み込み（この変更の時点では crate 内。公開の入口は Added の `load_registrations` で、同じ検査が掛かる）で、「自社 RP 向け」の印も「ステートレス検証のみ」の印も無い登録にも寿命の上限 L を掛けるようにした（`TASK-726`・`OCL-10`）。L を超える登録が 1 件でもあると、これまで受理していた設定でも読み込み全体が拒否に変わる。L ちょうどは受理する。
  移行: 該当する登録の寿命を L 以内にする。例外の対象の登録は「ステートレス検証のみ」の印を付け、例外の上限以内にする（印は検査を避ける目的で付けるものではない）。
- **破壊的変更**: `fandhe-auth-core` の `SessionRecord::at_login`・`at_login_without_active_auth` が、末尾に現在の時刻 `now_ms` を受け取り、`Result<SessionRecord, SessionRecordError>` を返すようになった（`TASK-223`・`SESS-18`・`HOST-17`）。作成時刻が現在より後の行、絶対期限が作成時刻以前の行、作成時刻から 24 時間を超える行は作れない（ちょうど 24 時間は通す）。型 `db_contract::SessionRecordError` を追加した。名前は仮称で人の確認待ち。
  移行: 呼び出しの末尾に、行を作る直前に時計の口から取った現在の時刻を足し、`Result` を処理する。24 時間を超える期限、作成時刻以前の期限、未来の作成時刻を渡している箇所は直す。
- `fandhe-auth-client` の薄い検証部は、許容幅を越えて未来の `iat` を持つ ID トークンを拒否する（`TASK-320`・`CLM-20`）。内部の ID トークンの検証部の組み立てに、許容幅（5〜300 秒。既定値なし）が必須の引数として加わった。変更は crate の外へ出さない型だけで、今の公開 API は変わらず、利用側の移行は要らない。
- **破壊的変更**: `fandhe-auth-core` の `invitation::check_invite_value` が、前段の試行の制限の口 `AttemptGate` を先頭の引数に取る `async fn` になった（`TASK-815` 2/8・`HOST-26`）。口は値の有無・書式を見る前に 1 回だけ呼び、拒否なら検査しない。`decide_invite_start` は変えない。
  移行: `AttemptGate` の実装を先頭で渡し、`.await` する。前段の拒否も `InviteInvalid` で返る。上限を超えたことによる拒否には、組込み先は登録済みと未登録で同じ HTTP 429 `rate_limited` を返す（`THRT-25`）。見分けるには、要求ごとに作る実装に前段の答えを持たせる。持たせるのはこのためだけで、持った答えで次の `admit` を許可しない（案）。
  `AttemptGate` の実装側の義務に、複数のインスタンス・プロセスからの並列でも上限を超えて許可しないこと（判定と計数を不可分にする。`THRT-2`・`AUDB-27`）と、許可を他の要求・経路の検証に使わせないこと（`HOST-26`）を足した。`Allow` の前に数え終える・future が捨てられても戻さない・全ての種類に当てる・`admit` 1 回を 1 試行として数え、許可を 2 回目以降の `admit` に使わない（再試行も新しい 1 回）・答えを持つのは 429 の見分けのためだけ、の各点は案で人の確認待ち。
  この口があることは、前段の制限があることを示さない。計数・上限・待ち時間は組込み先が持つ。
  `InviteValueChecked` の印は値・要求に結び付かないので、`decide_invite_start` には同じ要求の同じ値の照会結果だけを渡す。照会を公開するときに 2 段を 1 つの関数にまとめる（#7982）。
- **破壊的変更**: `fandhe-auth-core` のセッションの認証時刻を「あるか、無いか」で持つ形にした（`TASK-236` 2/8・`SESS-38`・`IDLK-24`・`D-2026-12-25-3`）。passkey の UV を伴う認証が一度も無いセッションは値なしで、作成時刻などで埋めない。
  - `SessionAuthentication::new` の第 1 引数と `auth_time_ms()`、`SessionRecord::auth_time_ms()`、`PrincipalSessionSummary::new` の第 2 引数と `auth_time_ms()` が `Option<i64>` になった。
  - 値なしの行の構築子 `SessionRecord::at_login_without_active_auth`（仮称で人の確認待ち）を追加した。`at_login` は今までどおり作成時刻を持つ。
  - `fandhe-auth-db-tests` の `SessionStateSnapshot::new` の `auth_time_ms` が `Option<i64>` になった。`insertion_cases` は 6 件、`session_times_cases` は 3 件、`session_renewal_cases` は 5 件、`session_rotation_cases` は 7 件になった（ケース id は仮称）。
  - 移行: (1) 保存の `auth_time` の列を値なしを許す形にする。(2) 既存の行のうち、外部ログインだけで作った行に時刻を残さない。見分けられない行は値なしにすると再認証を求める安全側になる。(3) 構築子と取り出しの型を合わせ、値なしを 0 や作成時刻に置き換えない。(4) 再認証の記録と値の入れ替えで、値なしの行に渡した時刻が入ることを確かめる（SQL では `NULL` を含む最大値の扱いが DB ごとに違う）。(5) `session_rotation_cases` を流す実装は、`rotate_session_with_notice` が値なしの新しい行を旧い行の時刻や作成時刻で埋めず、`session_authentication` が保存した値を返すことを満たす。(6) 新しく作る行では、`at_login` は passkey の UV を伴う認証の直後だけに使い、無い確立（外部ログインだけなど）は `at_login_without_active_auth` を使う。
- **破壊的変更**: `fandhe-auth-core` の `AuthConfig::validate` が受ける値を 3 欄で狭めた（`TASK-726`・`HOST-17`・`OCL-25`・`PLG-4`・`CLM-20`・`PLG-10`）。`client_assertion_max_lifetime` は 1 時間以上（ちょうどを含む）を、`external_login_flow_ttl` は 15 分を超える値を、`rp_iat_future_tolerance` は 300 秒を超える値を拒否する。どれも `TooLong`。公開の型と関数の署名は変えない。
  移行: `with_client_assertion_max_lifetime` は 1 時間未満に、`with_external_login_flow_ttl` は 15 分以下に、`with_rp_iat_future_tolerance` は T_skew 以上 300 秒以下にする。これより長い値を通す設定の口は無い。表せない値は今までどおり `NotRepresentable`。
- **破壊的変更**: `fandhe-auth-core` の接続に絞った口 `ConnectionOutbound::send` が、内側の応答の状態が 300〜399 なら応答を捨てて新しい種別 `OutboundError::Redirected` を返すようにした（`TASK-723` 4/10・`HOST-7`・`HOST-8`・`DPOL-46`）。`OutboundHttp` の契約に、3xx を追わず状態のまま `Ok` で返すことを書いた。`Err` で返す形と名前は提案で人の確認待ち。種別の追加は互換だが、`send` の意味が変わる。
  移行: 絞った口の 3xx を `Ok` の状態で見分けていた箇所は `OutboundError::Redirected` を見る。口を実装する側は 3xx をそのまま返す。
- **破壊的変更**: `fandhe-auth-plugin-oidc` の通信の入口は `ConnectionOutbound` だけを受ける（`TASK-723` 3/10・`HOST-8`・`HOST-9`・`PLG-22`）。`verify_connection_discovery` と `OutboundJwksFetch::new` の引数の型が変わり、`JwksFetch::fetch` の引数は `&JwksUri` から `&ConnectionKeySource` になった。別の接続の口と許可リスト外の取得先は、送らずに `IdpUnavailable` になる。
  移行: 接続ごとに `OutboundAllowlist`（issuer は discovery の取得 URL、ほかに `jwks_uri`）を作り、`ConnectionOutbound::new(&allowlist, &http)` を渡す。`JwksFetch` を実装する側は `source.jwks_uri()` を取得先にし、`source.connection_id()` の許可リストだけに接続する。
- **破壊的変更**: `fandhe-auth-core` の `AdminAction` に `DelegateApiKeyScope` を足し、`HostAuthorizer` を実装する側の義務に「知らない操作には `Ok(Decision::Allow)` を返さない」を足した（`TASK-767` 2/8・`AMTH-19`・`HOST-14`・`HOST-15`）。
  この操作に限り、`ResourceId` は内部 ID ではなく API Key の scope の要素の文字列を持つ（`ResourceId` の「内部 ID に限る」の例外）。
  `AdminAction` は `non_exhaustive` で、外の crate の `match` はそのままコンパイルできるが、義務が増えるため印を付ける側に倒した（印の要否と名前は人の確認待ち）。API Key の発行と照合の流れはまだ公開していない。
  移行: `HostAuthorizer` の実装は、catch-all の腕が `Allow` を返していないかを確かめ、返していれば拒否に変える。`resource` を内部 ID として扱う処理（引き当て・記録など）があれば、`DelegateApiKeyScope` を分ける。scope を許可するときは、`actor` がその権限を今持つ場合だけ `Allow` を返す。
- `fandhe-auth-core` の `DeviceRequestStore::start_device_request` の doc に、ユーザーコードの保存には `insert_unique_user_code` を使うことと、この口が HMAC の一意性を検査しないことを明記した（`TASK-504`・`DGRT-23`。シグネチャ・契約の変更なし）。
- **破壊的変更**: workspace の版（`[workspace.package] version`。全 crate が従う）を `0.0.0` から `0.0.1` に上げた（`TASK-504` 4/8・`LIB-8`・`D-2026-12-17-3`。利用者の決定）。
  理由は、`DeviceRequestStore` に必須のメソッド `insert_unique_user_code` を足した破壊的変更を、`make api-diff` が版を上げた変更として通すため（`0.0.x` の上げは cargo の読みで major）。
  公開した版はまだ無い（`publish = false`）。移行は上の `TASK-504` 4/8 の項のとおり。
  `D-2026-12-17-4` の (3)(b)（版を上げる変更は人のリリース PR に限り、公開前は `0.0.0` を維持）の、この PR に限った例外として利用者が決めた。(3)(b) は改めていない。
  （→ 2026-12-21: 版を上げた決定は `D-2026-12-21-1` の (3)(a)(b)（`D-2026-12-17-4` の (3)(b) の、#7295 に限った例外）。`D-2026-12-17-3` は `make api-diff` の判定の根拠として引く。上の文は記録した時点のもので、書き換えない。#7318） （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。手順は `docs/records/task-717-versioning.md`）
- **破壊的変更**: `fandhe-auth-core` の `IdentityLinkStore` の契約の doc に、トランザクション境界の節を足した（`TASK-794` 3/6・`AUDB-74`・`IDLK-7`・`IDLK-20`）。
  無効な本人への連結は `Err(Rejected(AlreadyLinked))` で拒否し、判定材料（本人の状態・接続の有効・passkey の失効の状態）は実装が同じ単位の中で読む義務を足した。
  署名は同じだが契約が厳しくなる（承認なしの先取りで人の確認待ち）。移行: 連結の実装は本人の行を固定して有効かを判定し、解除の実装は残る認証手段を同じ単位の中で数える。
  この 3/6 の境界の表は途中失敗の注入と記録の件数の一致だけを確かめる。無効な本人の拒否・同時の操作の直列との一致・接続の無効化の試験は未作成で、受け先は `TASK-794` の後続（5/6 など）。
- `fandhe-auth-core` の契約の doc で、登録状態の保存の義務を 5 操作で同じ文言に揃えた（`TASK-796` 3/6・`IDLK-21`・`AUDB-79`。シグネチャの変更なし）。
  取り除く 2 操作（`revoke_credential_with_notice`・`complete_recovery`）に、登録状態を変えない義務を明記した（`IDLK-25`。契約ケース `IDLK-25/zero-credentials-stays-enrolled` が既に試している）。
  `redeem_reinvitation` の条件付きの文を無条件に揃えた。義務は `db_contract_enrollment_no_revert` の C5・C6 で固定する。
- `fandhe-auth-core` の `IdentityLinkStore` に、既定の実装つきのメソッド `unlink_external_identity` を追加した（`TASK-794` 2/6・`IDLK-8`・`AUDB-74`。承認なしの先取りで人の確認待ち。互換を保つ追加）。
  既定の実装は解除せず `IdentityUnlinkOutcome::Unsupported` を返す（安全側。`HOST-23`）。`Rejection` に `LastLoginMethod` を足した（`non_exhaustive`）。
  `Unsupported` は「解除していない」ことを表し、doc に明記した。既定の実装そのものが `Unsupported` を返し何も変えないことの試験を足した（2026-12-20 の利用者の答えを反映。決定 ID は未記録）（→ 2026-12-20: spec の `D-2026-12-20-1` の (3)(a)(b) に記録された）。
  上の「承認なしの先取り」は、2026-12-20 の利用者の答えで承認の形になった（必須にするかは確認待ち）。
  必須にするか・追加先と段階は人の確認待ち。解除を行う実装する側は上書きして、判定（解除の後に認証手段が残るか）・行の削除・記録（`ChangeKind::Unlink`）を 1 つの原子的な操作で実装する。
  `Rejection` の網羅の `match` は crate 内のみで更新済み（外の crate では `non_exhaustive` のため網羅の `match` は書けず、利用側の変更は不要）。
- `fandhe-auth-core` に `SubjectSource`（`OidcSub`・`OauthStableId`。`non_exhaustive`）・`PluginDescriptor::new_with_subject_source`・`PluginDescriptor::subject_source`・
  `PluginRegisterError::SubjectSourceNotAllowed` を足した（`TASK-732` 3/8・`PLG-15`・`D-2026-12-19-4` の (3)(c)。互換を保つ追加）。
  `PluginDescriptor::new` の引数は変えず、出所は方式から決める（OIDC 型は `OidcSub`、OAuth 型は `OauthStableId`）。出所を明示するときは `new_with_subject_source` を使う。
  登録は方式と出所の組を検査する（この組の規則は提案で、spec に無い）。契約の版は上げていない。
- **破壊的変更**: `fandhe-auth-core` の監査の追記 `NewAuditEntry` に、人による確認の 3 項目（確認の明示・方法・ID）を持つ省略可能な欄を追加した（`TASK-456` 3/8・`AAUD-19`・`HAPR-10`）。
  公開の型 `AuditConfirmation`・`AuditConfirmationId`・`AuditConfirmationMethod` と、`NewAuditEntry::with_confirmation`・`confirmation()` を足した。型と口の追加は互換を保つが、
  契約テスト `AUDB-50/fields`・`AUDB-50/missing` の期待が確認の欄まで厳しくなる（`LIB-12`）。
  移行: 監査の保存の実装は確認の 3 項目を保存して読み返せるようにする（3 項目はそろうか全て無し）。`fandhe-auth-db-tests` の `ReadBackAuditEntry` にも `with_confirmation`・`confirmation()` を足した。
- **破壊的変更**: `fandhe-auth-core` の `db_contract::Contact` が受ける値と、連絡先の一意の判定を変えた（`TASK-253` 1/4・`LIFE-18`）。`Contact::new` は ASCII の 1 つの宛先の 2 つの形だけを受け、ほかは `None`（非 ASCII・カンマや山括弧を含む値など）。2 つの形は、メールアドレス（WHATWG HTML の valid email address で、全体 254 文字まで）と、電話番号（E.164 の国際形式。`+` の後に数字だけで、先頭は 1〜9、15 桁まで。桁数の下限は決めていない）。`PartialEq`・`Eq` の実装を外した。`as_str()` は渡した値のままで、一意の比較用キー `comparison_key()`（大文字を小文字にそろえた値）を足した。受ける形と比べ方は利用者の答え（#1733・2026-12-27。spec の `D-2026-12-27-1` の (3)(e)で、行を確定にしない）。`fandhe-auth-db-tests` は `PrincipalContactProbe` に `stored_contact` を足し、`InvitationReadBack` に `read_redeemed_contact` を足した。`contract::principal::cases` にケース `AUDB-49/contact-unique-case-variant` を、`contract::invitation::cases` にケース `AUDB-15/redeem-contact-case-variant` を足し、`AUDB-49/contact-unique-concurrent` は大文字小文字の変種を混ぜて保存した値を読み返す形にした（`LIB-12`）。`profile_cases` の `AUDB-49/contact-not-overwritten` は、別の本人が大文字小文字だけ違う値を出したときの拒否も見る。電話番号を登録できることは SMS のコードを有効にすることではなく（`AMTH-28`〜`32` は変わらない）、SMS を有効にしない構成で電話番号だけを登録した本人は確認コードを受け取れない。
  移行: 連絡先の一意は `comparison_key()` で判定し、保存・配送には `as_str()` を使う。`==` は `as_str()` か `comparison_key()` の比較に書き換える。契約テストを流す実装は `stored_contact` と `read_redeemed_contact`（どちらも保存した値をそのまま返す）を足す。保存済みの連絡先のうち比較用キーが重なる行と新しい形に合わない行は、自動で統合や削除をせず、組込み先の人が扱う（`LIFE-19`）。新しい形に合わない連絡先を持つ未消費の招待は完了できない（`Unknown`）ので、合う連絡先で発行し直す。試験専用の PostgreSQL 参照実装は比較用キーの列と、連絡先の 2 つの表の形の CHECK を足したが、既存の表には足さない。`Contact::new` は国ごとの番号計画を見ない（国内の先頭の 0 を残した `+81090…` と `+8190…` は別の値になる）。正規の E.164 にしてから渡すのは呼び出し側の義務。
- **破壊的変更**: `fandhe-auth-core` の `InvitationStore::redeem_invitation` は、連絡先の無い招待を消費せず `Rejection::AlreadyConsumed` で拒否する（`IDLK-26`・`TASK-253`）。
  シグネチャは同じだが契約が厳しくなり、契約テストにケース `IDLK-26/registration-without-contact` を足した。
  移行: 連絡先の無い未消費の招待は完了できなくなるので、連絡先つきで発行し直す。試験の準備は連絡先つきの口（`InvitationContactSeed`）へ移す。
  招待の発行の側の拒否は発行の操作を作る `TASK-245` で確かめる。

### Added

- `fandhe-auth-core` に、解除の入力型 `ExternalIdentityUnlink`・結果型 `IdentityUnlinkOutcome` と、拒否の種類 `Rejection::LastLoginMethod` を追加した（`TASK-794` 2/6）。
- `fandhe-auth-core` の `EnrollmentStore` に、最初の passkey の登録の許可の `issue_first_passkey_grant`・`consume_first_passkey_grant`・`find_pending_first_passkey_grant` を追加した（`TASK-796` 2/6・`AUDB-79`・`IDLK-22`）。
  どれも既定の実装つき（`Err(Unknown)`。未対応を成功と読ませない。`HOST-23`）で、既存の実装はそのままコンパイルできる。必須にするかは人の確認待ち。
  型 `FirstPasskeyGrantId`・`FirstPasskeyGrantRoute`・`NewFirstPasskeyGrant`・`FirstPasskeyGrantRedemption`・`PendingFirstPasskeyGrant` も足した。
- `fandhe-auth-db-tests` に、連結済みの外部 Identity の一覧（要約）の契約テストの表 `contract::identity_link::summary::summary_cases` を追加した（`TASK-757` 5/6・`IDLK-18`）。
  既存の `identity_link::cases` は変えず、`grant_suite` にも結線しない。他の本人の行を混ぜる実装を落とす。
- `fandhe-auth-core` に、連結の行が保存してよい項目を限る型 `StoredIdentityLink` を追加した（`TASK-757` 3/6・`IDLK-19`）。
  `LinkedIdentitySummary` に `from_stored` と、連結日時・最後のログインの時刻の getter を追加した（`new` の引数は変えず、時刻は `None`）。
  既存の実装はそのままコンパイルできる。
- `fandhe-auth-core` の `IdentityLinkStore` に `list_linked_identity_summaries` を追加した（`TASK-757` 1/6・`IDLK-18`）。
  既定の実装は `list_external_identities` の 1 件ごとに接続 ID だけの要約を作る（安全側。`HOST-23`）で、既存の実装はそのままコンパイルできる。
