# 管理者の再招待の発行（TASK-263）

後続の段はこのファイルに追記する。

## 1/10: 発行の経路の骨組み（#1860）

crate 内の入口 `reinvite_issue::issue_reinvite_with_session` を置いた。骨組みで、どの行も満たした・確定にするものではない（`ACPT-7`）。
名前・置き場は仮称で人の確認待ち（`LIB-15`）。本番の呼び出し箇所は無い。

順序は招待の発行と同じ（セッション → 窓の設定の検査 → 組込み先の認可 → 鮮度・人の確認 → 発行する側の口）。

以下の形は Claude の案。

- 確認は `TASK-456` の入口が作る `ReinviteConfirmation` でだけ受ける。本文の検査（`accept_admin_body`）は呼び出し側に置く。
  - 2/10 の追記（上の文は記録した時点のもの）: 本文の検査は入口の中へ移した。
- 認可に問う対象と発行の対象は、同じ `PrincipalId` から作る。
- 確認と注記は発行側の口 `ReinviteIssueEffect` に渡し、判定へは `bool` と方法だけを渡す（`HAPR-9`）。
- 認可の拒否の監査は `run_admin_operation_recorded` が書く。拒否の型は招待の発行の `InvitationIssueError` を使う。
- 発行した人の停止・降格で使えなくなることを試験で確かめるまで、公開や本番の経路につながない（招待の入口の条件〔`D-2026-12-31-3` の (3)(k)〕に揃える。再招待についての決定ではない）。

### 行と試験の対応（〔モック〕）

| 見た振る舞い | 参照 | 試験（`reinvite_issue/tests.rs`） |
| --- | --- | --- |
| 窓の内で発行側の口を 1 回呼び、操作者・対象・確認が要求のとおり | `LIFE-40`・`SESS-38` | `a_recent_authentication_issues_once_for_the_authorized_target` |
| 関門の拒否では呼ばない | `SESS-45` | `a_gate_refusal_issues_nothing` |
| 認可の拒否・失敗では呼ばず、再認証を促さない | `HOST-15` | `a_denied_operator_is_refused_without_a_reauth_prompt` |
| 監査の記録に失敗しても拒否のまま | `HOST-12` | `a_failed_audit_record_keeps_the_refusal` |

走査は `important_operation_gate_scan`・`external_strength_scan`・`free_text_judgement_scan` の表に足し、
`approval_screen_scan` には入口の型を使ってよい行（ファイル・行の形・件数）を足した。

## 2/10: 確認の明示と注記の検査（#1861）

`ReinviteIssueRequest` が受ける値を検査済みの `ReinviteConfirmation` から本文（`AdminReinviteBody`）に替え、
`issue_reinvite_with_session` の最初の文で `accept_admin_body` を呼ぶ。検査は `TASK-456` のもので、作り直していない。
どの行も満たした・確定にするものではない（`ACPT-7`）。以下の形は Claude の案。

- 順序は「本文の検査 → セッション → 窓の設定の検査 → 組込み先の認可 → 鮮度・人の確認 → 発行する側の口」。
  本文の検査を最初に置くので、結果は送った本人の入力だけで決まる（`HAPR-9`）。セッション・認可・監査の口は呼ばない。
- 本文の拒否は `ReinviteIssueError::Entry`（値を持たない 1 種類）で、組込み先が `400` に写す。関門・認可の拒否は `Refused`。
- 認可を問う前の拒否なので、拒否の監査は書かない。
  - 本文の不備が、古い再認証や認可の拒否と重なったときは、本文の拒否だけを返す（`SESS-45` の専用のエラーは返さない）。
  - 監査の理由の語 `not_confirmed`・`method_missing` は、この入口からは出ない。管理操作の拒否を監査に残す決定
    （`D-2026-12-22-7` の (3)(n)）に本文の拒否を含めるかは未決で、決める人は利用者。

### 行と試験の対応（〔モック〕）

| 見た振る舞い | 参照 | 試験（`reinvite_issue/tests.rs`） |
| --- | --- | --- |
| フラグなし・注記なし・フラグが偽・ID が空・方法だけなし・ID だけなし・ID の文字の集合の外・制御文字・65 文字の各 100 件で、発行側の口・認可・監査・セッションの照会が 0 回 | `LIFE-40`・`HAPR-8`・`HAPR-10` | `a_missing_confirmation_or_note_issues_nothing` |
| 欠陥の無い本文を欠陥の表と同じ件数だけ流すと、1 件につき 1 回発行する（対照） | `LIFE-40` | `the_repaired_requests_each_issue_once` |
| セッション・認可の状態が違っても同じ拒否 | `HAPR-9` | `an_entry_rejection_does_not_depend_on_the_session_or_the_authorization` |
| 拒否の `Debug` に注記の ID が出ない | `SECR-23` | `an_entry_rejection_does_not_print_the_note_id` |

受け入れ条件の 200 件は、フラグなし 100 件と注記なし（方法と ID の両方が無い）100 件と読んだ（Claude の読み）。
残りの 700 件（フラグが偽・ID が空・方法だけなし・ID だけなし・構造に合わない ID の 3 種）は足す向き。

### 走査の許可表

`approval_screen_scan` の `ENTRY_TYPE_USES` は、`reinvite_issue.rs` の旧い `use` の行と確認の欄の行を消し、
1 行の `use` の行と本文の欄の行に替えた。`tests.rs` は、本文を組み立てる補助関数と欠陥の表の行に替えた。
許可はファイルと行の形と件数のままで、広げていない。許可表を変える PR は人が行を確かめる。

### 残り

- `400` への写しの実行は組込み先で、本体では未検証（#1861 で入口の検査と件数試験は入った）
- member・自己再招待の拒否（#1862）
- 再認証が古い場合の件数試験（#1863）
- `reinvite_issued` の保存（#1864）、通知の記録（#1865）、2 名の承認（#1867・#1868）
- 再招待の値の生成・発行の保存の契約（発行した管理者の保存を含む）・参照のメモリ実装・契約テストは #8333、`adapter-pg` の実装は #8334
- 発行した管理者が権限を失った後は受諾が成功しないこと（`D-2026-12-31-3` の (3)(l)）の試験は #8333
- `redeem_invitation` の契約の説明（`db_contract/invitation.rs`）は、発行者の確認を再招待に当てないとしている。上の (3)(l) と食い違うので、#8333 で、この文と、発行者に触れていない `redeem_reinvitation` の契約の両方を直す
- 旧い再招待の失効は `TASK-264` の内容にあり、試験は #2312。発行と同じ操作で失効させる義務を契約に書くのは #8333（Claude の案）
- 対象が管理者か・全ての手段を失ったか・本人がいるかは、この入口では確かめない。本人がいない・再招待できない状態の失敗は #8333 の保存の操作で扱う。`LIFE-40` の前提（管理者か・全ての手段を失ったか）をどの段で確かめるか、本体と組込み先のどちらが持つかは未定（決める人は利用者）
- 公開の認可の口の監査の送り先は #7881

## 3/10: 操作者の資格の検査（#1862）

member の再招待と管理者の自己再招待を、件数の試験で確かめた（`LIFE-40` の操作 (1)）。
どの行も満たした・確定にするものではない（`ACPT-7`）。検査の置き場・順序・名前は Claude の案で、人の確認待ち。
上の 2/10 の「残り」にある #1862 の項は、この節で入った。

- 自己再招待の拒否は関門（`admin_operation` の `after_authorization`）に置いた。順序は
  「組込み先の認可 → 印の照合 → 自己対象の拒否 → 人の承認の条件 → 状態を変える側」。
  - 認可が先なので、権限の無い本人の自己再招待の理由は `host_denied` のまま。
  - 人の承認の判定より前なので、再認証が古くても再認証を促さない（`SESS-45`）。
  - 外向きは区別しない 1 種類（`HOST-15`）。監査の理由の語は `self_target`、列挙子は `SelfTarget`。
- 比較は `actor` と `resource` の文字列の一致。再招待の入口が両方を `principal_ref` で作ることが前提で、
  別の形の `resource` を渡すと一致しない。
- 対象は `Reinvite` だけ。停止・削除の自己対象の拒否（`LIFE-39`・`LIFE-49`。`D-2026-10-17-14` の (2)）は #1874・#1882 で入れる。この段では動きを変えていない。
- member の拒否は組込み先の認可に任せる。core は役割を照会しない。試験は認可の模擬が拒否すれば発行しないことまでで、
  組込み先の判定は確かめていない。

### 行と試験の対応（〔モック〕・各 100 件）

| 見た振る舞い | 参照 | 試験（`reinvite_issue/tests/refusal_count_tests.rs`） |
| --- | --- | --- |
| member は鮮度の 3 通り（窓の内・外・起点なし）で成功 0 | `LIFE-40`・`HOST-15` | `life_40_a_member_never_reinvites` |
| 認可が許可しても管理者の自己再招待は同じ 3 通りで成功 0、再認証を促さない | `LIFE-40`・`SESS-45` | `life_40_an_administrator_never_reinvites_themselves` |
| member の自己再招待の理由は `host_denied` | `HOST-15` | `life_40_a_member_self_reinvite_stays_a_host_denial` |
| 同じ模擬で別の本人への再招待は 1 件につき 1 回発行（対照） | `LIFE-40` | `life_40_an_administrator_reinvites_another_principal` |

関門の単体の試験は `admin_operation.rs` の `life_40_self_reinvite_is_refused_before_the_approval_judgement`・
`self_reinvite_without_authorization_stays_a_host_refusal`・`operations_without_a_principal_target_ignore_equal_identifiers`。

### 変異の確認（コミットしない）

検査の文を外す・人の承認の判定の後へ移す、の 2 つは、自己再招待の件数の試験と関門の単体の試験が落ちた。
`forbids_self_target` を全操作で真にすると `operations_without_a_principal_target_ignore_equal_identifiers` が落ちた。
走査の許可表は変えていない。

### 残り

- 発行した管理者が権限を失った後の無効化は #8333。再認証が古い管理者の件数試験は #1863、発行の監査は #1864、通知は #1865、2 名の承認は #1867・#1868
- 公開の認可の口は #7881。公開の `authorize_admin_action` は自己再招待を拒否しない（拒否は crate 内の関門だけ）。口を作り直すときに `LIFE-40` の拒否も通す
- 運用コマンドの再招待は `TASK-265`
- 対象が管理者か・全ての手段を失ったか・本人がいるかの確認は、持つ側が未定（決める人は利用者。2/10 の「残り」と同じ）
- 停止・削除の自己対象の拒否は #1874・#1882（決まっているが未実装）
- 検査の順序、列挙子 `SelfTarget`・語 `self_target` は仮称で人の確認待ち

## 4/10: 再認証の鮮度の検査（#1863）

鮮度の検査は 1/10 の入口に入っていて、この段は件数の試験と、畳んだエラーの種類の確認を足した。本番の判定は変えていない。
どの行も満たした・確定にするものではない（`ACPT-7`）。

- 順序は変えていない。member と自己再招待は、鮮度が古くても再認証を促さない（3/10 のまま）。
- 拒否の理由は `SESS-45` の専用のエラーへ畳める（`fold` を呼ぶのは試験だけで、畳んで返す本番の口はまだ無い）。管理者の操作でも使うのは `D-2026-12-25-5` の (3)(a)（`IRUI-21`）。
  復旧とスコープ未保存は「セッションが無効」のまま（`D-2026-12-25-3` の (3)(c)）。`403`・`reauth_required` は仮の値（`TASK-34`）。
- 受け入れ条件の 200 件は、経過がちょうど窓の 100 件と、窓を 1 ms 過ぎた 100 件と読んだ（Claude の読み）。
  起点の無いセッションの 100 件は足す向き。
- 上の 2 つの決定 ID は、`TASK-236` の記録と計画の記載によるもので、実装の段では原文を読んでいない（worktree に spec が無い）。
- 上の 2/10 と 3/10 の「残り」にある #1863 の項は、この節で入った。

### 行と試験の対応（〔モック〕）

| 見た振る舞い | 参照 | 試験（`reinvite_issue/tests/refusal_count_tests.rs`） |
| --- | --- | --- |
| 再認証が古い管理者は 200 件とも発行せず、専用のエラーへ畳める理由で、監査の理由は `reauth_required` | `LIFE-40`・`SESS-38`・`SESS-45` | `life_40_an_administrator_with_a_stale_authentication_never_reinvites` |
| 鮮度の起点が無い管理者も 100 件とも同じ | `LIFE-40`・`SESS-45` | `life_40_an_administrator_without_an_origin_never_reinvites` |

専用のエラーへ畳めるのが鮮度の拒否だけであることは、`reinvite_issue/tests.rs` の `a_gate_refusal_issues_nothing` でも見る。
窓の内の対照は `life_40_an_administrator_reinvites_another_principal`。

### 変異の確認（コミットしない）

次を 1 つずつ壊すと、下の試験が落ちた（`a_gate_refusal_issues_nothing`・`a_failed_audit_record_keeps_the_refusal` は 3 つとも落ちた）。

| 変異 | 落ちた件数の試験 |
| --- | --- |
| `reinvite_issue.rs` の鮮度の拒否を「再認証済み」にする | 古い管理者・起点なしの 2 件 |
| `InvitationIssueError::from_outcome` の鮮度の写しを `None` にする | 同じ 2 件 |
| `check_recent_auth` の窓の比較を `>=` から `>` にする | 古い管理者の 1 件 |

走査の許可表は変えていない。

### 残り

- 発行の監査は #1864、通知は #1865、2 名の承認は #1867・#1868
- 公開の認可の口は #7881。発行の保存と、権限を失った後の無効化は #8333・#8334
- 専用のエラーへ畳んで外へ返す口はまだ無い。足すときに、`reauth` を捨てずに返すことを試験する。`403` への写しの実行は組込み先で、本体では未検証

## 追記（2026-12-31。#7881。上の文は記録した時点のもので、書き換えない）

上の「公開の認可の口は #7881」の残りは、監査の送り先を受け取る `authorize_admin_action_recorded` で扱った。この口も自己再招待を拒否する（`LIFE-40`。文字列の一致）。本番の結線の残りは `TASK-263`。詳細は `task-725-host-authorizer.md` の同じ日の追記。

## 追記（2027-01-01。#8333: 発行の保存の契約・値の生成・契約テスト。上の文は記録した時点のもので、書き換えない）

どの行も満たした・確定にするものではない（`ACPT-7`）。名前・置き場・順序は、決定 ID を添えたもの以外は Claude の案で、人の確認待ち。
試験は全て〔仮想〕〔モック〕で、PG の実装では流していない。

### 入れたもの

- 契約: `ReinvitationIssuance`（期限は作った時刻から 24 時間の固定。`LIFE-17`。設定で
  変えられる値に含めないことは `D-2026-12-28-1` の (3)(l)。初期値で、本番の開始から 3 か月の後に見直す）と `InvitationStore::issue_reinvitation`
  （既定は未対応の誤り。`HOST-23`）。記録の種別は `ChangeKind::AdministratorReinvitationIssuance`
  （型の名前と同じ語にすると `HOST-26` の走査が当たるので、別の名前にした）。
- 消費の義務: 管理者の再招待にも招待と同じ発行者の規則を当てる（`D-2026-12-31-3` の (3)(l)。利用者の決定）。
  発行者の無い行は拒否する（案）。運用コマンドの再招待（`TASK-265`）の扱いは未決で、契約には、
  発行者の無い行や仮の発行者の行を通さず、着手の前に伺うと書いた。
- 台帳の再適用で、停止・削除した本人が発行した未消費の再招待も使えなくする義務を足した（契約の文だけ。表は無い）。
- crate の中の入口 `issue_and_store_reinvitation`。公開・本番の経路にはつないでいない。監査に注記を載せるまで（#1864）つながない。
- 参照のメモリ実装と、`suite::invitation` に結線した `reinvite_cases`。
- `PresentedReinvitation::new` は、招待と同じ 43 文字の base64url でない値を、理由を区別せず `None` にする
  （厳しくする向き。#8333 のコメント「番号 368」の推奨で進めた扱いで、人の確認待ち）。
- 本人の停止の操作（`PrincipalStateStore::suspend_principal`）の契約の義務に、停止した本人が発行した未消費の再招待を
  使えなくすること（再開しても戻さない）を足した（`D-2026-12-31-3` の (3)(l)。契約の文だけ）。

### 行と試験の対応

| 見た振る舞い | 参照 | 試験 |
| --- | --- | --- |
| 発行して受諾でき、1 回だけで、期限ちょうどは拒否 | `LIFE-40`・`LIFE-17`・`AUDB-16` | `reinvite_cases` の `reinvite-issue-then-redeem` |
| 操作中のセッションの条件・無操作の期限 | `SESS-38`・`SESS-19` | `reinvite-issue-condition`・`reinvite-issue-acting-idle` |
| 対象なし・停止・削除は同じ拒否 | `THRT-25` | `reinvite-issue-target` |
| 失格の操作者は発行できない | `LIFE-40` | `reinvite-issue-operator-disqualified` |
| 値を上書きしない・種別の不備・記録の失敗で何も残らない | `AUDB-15`・`HOST-12`・`AUDB-2` | `reinvite-issue-no-overwrite`・`reinvite-issue-bad-kinds`・`reinvite-issue-injection` |
| 値の重複の拒否は、別の対象の旧い再招待を失効させない | `AUDB-15` | `reinvite-issue-no-overwrite` |
| 発行者の失格の後は受諾できず、戻しても同じ。発行者の無い行は拒否 | `LIFE-40` | `reinvite-redeem-issuer-disqualified`・`reinvite-redeem-without-issuer` |
| 途中の失効・発行者の変化が先に確定したら成功を残さない | `SESS-38`・`LIFE-40` | `reinvite-issue-interleaved`・`reinvite-redeem-interleaved` |
| 発行が先に並んだら、書いた再招待は失格の間も元へ戻した後も使えない（削除は戻さない） | `LIFE-40` | `reinvite-issue-interleaved` |
| 保存の値と返す平文の一致・43 文字の正準形・乱数と保存の失敗 | `SECR-34`・`HOST-2`・`AUDB-28` | `reinvite_issue/tests/store_tests.rs` |
| 形が違う値は保存先に渡す型を作れない | — | `wrong_shape_is_refused_by_the_type`（`db_contract_reinvitation.rs`） |
| 新しい発行が同じ対象の旧い再招待を失効させる（メモリ実装だけ） | `LIFE-40` | `life_40_new_reinvitation_revokes_the_previous_one` |

### 変異の確認

- `crates/db-tests/tests/reinvite_issue_fake.rs`: 壊した模擬が、名指しのケースで落ちる。無操作の期限の壊し方のうち
  期限の和の飽和は、入力の型で作れない行にしか差が出ないので入れていない。
- 参照のメモリ実装を 1 つずつ壊した（コミットしない）。発行者の確認を外すと `reinvite-redeem-without-issuer`、
  セッションの条件を外すと `reinvite-issue-condition`・`reinvite-issue-acting-idle`・`reinvite-issue-interleaved`、
  失格の時点の失効を外すと `reinvite-redeem-issuer-disqualified` が落ちた。
- 同じ模擬に足した形（独立の監査の指摘の後）。発行が先に並ぶ正しい実装は全ケースに合格する。後の失格が並行して
  書かれた行を取りこぼす実装と、削除の後に書いて「発行が先」と偽る実装は `reinvite-issue-interleaved` で、
  値の重複の拒否で別の対象の旧い再招待を失効させる実装は `reinvite-issue-no-overwrite` で落ちる。
- 発行が先の形の順は、割り込ませる操作の中で変化の確定の直後に行数を読んで確かめる（Claude の案）。
  削除は戻せず、失格の間の拒否は消費の時点の確認でも出るので、削除で行を取りこぼす実装はこの形では落ちない。
- 見ていないもの: 同じ対象への同時の発行で使える再招待が 1 件以下（契約の文だけ）。操作中のセッションの失効と
  対象の停止・削除は、発行が先に並ぶ保存先を不合格にする（緩めていない）。
  停止中の対象への発行の拒否が、その対象の旧い再招待を変えないことも見ていない。同時の発行は #8334 の並行の試験で
  見る案（人の確認待ち）。

### 走査の表の変更（人が行を確かめる）

`approval_screen_scan` の `confirmation: ReinviteConfirmation,` の件数を 2 から 3 にした。ほかに
`attempt_gate_scan`・`important_operation_gate_scan`・`free_text_judgement_scan`（試験の準備の口 2 件を「運ばない」に分類）・
`recovery_means_scan`・`registration_finish_no_external_notice` などの固定の表に行を足した。見張る語を足した表のほかに、許す件数・場所・分類を増やした表がある（`approval_screen_scan`・`attempt_gate_scan`・`free_text_judgement_scan`・`registration_finish_no_external_notice`・`db_contract_classify`）。

次の 21 か所を足すことは、利用者が認めた（番号 377。2027-01-01。所在は #8333 のコメント `issuecomment-8278536102`。緩める向き）。走査の判定の規則は変えていない。

| 走査 | 増えるもの | 数 |
| --- | --- | --- |
| `attempt_gate_scan` | 発行の操作（判定待ち）1・入力の組み立て 1・読み出し 4・契約テストの部品 5 | 11 |
| `important_operation_gate_scan` | `issue_reinvitation` の宣言と呼び出しの場所 | 2 |
| `approval_screen_scan` | `confirmation: ReinviteConfirmation,` の件数（2 → 3） | 1 |
| `db_contract_classify` | `invitation.rs` の `StoreError::unsupported()` の件数（3 → 4） | 1 |
| `free_text_judgement_scan` | 試験の準備の口 `SessionValueHashSource`・`InvitationIssuerSeed` を「運ばない」 | 2 |
| `registration_finish_no_external_notice` | 操作名 `issue_reinvitation` と、試験の模擬の定義 | 2 |
| `db_contract_invitation` | `issue_reinvitation` と、その入力の読み出し | 2 |

- 理由: どの走査も、新しい操作と型を表に全部載せないと落ちる。再招待の発行を足す以上、載せずに済む形が無い。
- 代償: 分類は名前で決まる。載せた操作の中身が後で変わっても、この走査は気づかない。判定待ちは 41 件から 42 件に増え、`HOST-26` の「0 件」に当たるかは人が判定していない。
- 範囲: 上の 21 か所だけ。ほかの行を足すときは、改めて利用者に伺う。
- `recovery_means_scan` に足した 2 語は、見張る対象を増やす向きで、この数に入れていない。

### 公開 API の検査

`ChangeKind::AdministratorReinvitationIssuance` は列挙の末尾に足した（途中に足すと既存の列挙子の番号が変わり、差分検査に落ちる）。
版は上げていない。差分検査の結果は PR の本文に書く。`suite::invitation` の境界が増えたのは破壊的変更だが、
この道具は見つけないので、`!` と `CHANGELOG.md` で示す。

### 残り

- `adapter-pg` は発行が未対応で、消費も発行者を見ない（契約との差）。#8334 の前に再招待の入口を公開しない
- 台帳の再適用と再招待の表（#8334 の側）。旧い再招待の失効の契約テストは #2312
- 停止の操作は契約に入ったが、停止の操作を通した後に再招待が受諾できないことの契約テストは無い。停止の操作と
  発行者を持つ再招待の表の両方を備えた実装が無いため（メモリ実装は停止の操作を持たず、`adapter-pg` の再招待の表には
  発行者の列が無く、`db-tests` の停止の模擬〔`ledger_fake`〕は再招待の表を持たない）。試験の口で起こした発行者の状態の
  変化だけを見た
- `adapter-pg` の停止の操作は再招待を扱わず、上の義務との差がある（#8334 の側）
- 削除・降格の操作は契約に無い（降格は #8213）
- 監査 `reinvite_issued` と注記は #1864、通知は #1865、2 名の承認は #1867・#1868、運用コマンドは `TASK-265`
- 未決（決める人は利用者）: 43 文字目の余りの 2 ビットを受け取りの側でも拒むか（今は見ない。招待も同じ）、
  形の検査を保存の操作の入力にも掛けるか（足していない。今の再招待の操作の入力は `PresentedReinvitation` を受けるので、
  型の検査は通る）
- 対象が管理者か・全ての手段を失ったかは、この操作では見ない（持つ側は未定で、決める人は利用者）

## 追記（2027-01-01。#8334: PG の参照実装。上の文は記録した時点のもので、書き換えない）

どの行も満たした・確定にするものではない（`ACPT-7`）。以下の形は Claude の案で、人の確認待ち。

入れたもの（`crates/adapter-pg`）: `issue_reinvitation`（`reinvitation.rs`）、`reinvitations` の発行者の列、消費の時点の発行者の確認、
停止・削除・降格・役割の削除の trigger による再招待の失効、記録の種別。発行は READ COMMITTED で、操作者と対象の状態の行を ID の順に
`FOR UPDATE` で押さえてから後の文で書く。同じ対象への同時の発行は直列になり、後の側が残る。発行者の無い行は拒否する。
旧い行の失効と新しい行の挿入は、操作中のセッション・発行者・対象の条件を全部持つ 1 文の条件付きの書き込みで、記録は
その後の別の文で書く（どちらも同じトランザクション。契約の「読んでから書く 2 往復にしない」との対応は Claude の読み）。
失格の trigger は、READ COMMITTED 以外の書き込みを誤りにする。これから作る降格の操作（#8213）は、READ COMMITTED を明示して書く必要がある。

秘密値の取り出しの一覧は変わらない。一覧の関数の新しい呼び出しは 2 つ（`invitation.rs` の `sha256` に再招待の値、
`session.rs` の `session_id_sha256` に操作中のセッション）で、どちらもハッシュにする直前だけで使う。

試験は `tests/invitation_reinvite/`（明記の無いもの）。

| 見た振る舞い | 参照 | 試験 |
| --- | --- | --- |
| 契約の表 12 件 | `LIFE-40`・`SESS-38` | `reinvite_cases_pass_on_reference_impl` |
| 発行が先に並んだ後の失格で行に印が付き、戻しても受諾できない | `LIFE-40` | `a_disqualification_after_a_pending_issue_revokes_its_row`（陰性対照 `without_the_stop_trigger_...`） |
| 発行・消費の確認のロックは確定まで続く | `AUDB-2`・`SESS-38` | `session_revocation_and_target_stop_wait_...`・`issuer_changes_wait_...` |
| 同じ対象への同時の発行で受諾できるのは 1 件以下。互いを対象にしても `Retryable` なし | `LIFE-40` | `overlapping_issues_...`・`concurrent_issues_...` |
| 拒否した発行は旧い行も状態の行も変えない | `THRT-25`・`HOST-11` | `refused_issues_change_nothing` |
| 保存は値の SHA-256 だけ | `SECR-1`・`SECR-34` | `only_the_hash_of_the_value_is_stored` |
| 消費の時点の確認は印と別に効く | `LIFE-40` | `redemption_checks_the_issuer_even_without_the_revocation_mark` |
| 失格の書き込みは READ COMMITTED 以外では確定しない | `LIFE-40` | `a_disqualification_outside_read_committed_is_refused` |
| 停止の操作・台帳の再適用の後は受諾できない | `LIFE-40`・`ORST-5` | `principal_state_pg`・`ledger_reapply` |

変異（コミットしない。1 つずつ壊すと落ちた試験）: 状態の行のロックを `FOR SHARE` に → `concurrent_issues_...`。状態の失効の関数から
再招待の UPDATE を外す → `a_disqualification_...`。状態の行の挿入の前の関数から外す → 古い停止の再適用。降格の関数から外す →
`a_disqualification_...` と契約の表。旧い行の失効を外す → 同時の発行の 2 件。消費の発行者の確認を外す → 足す前はどの試験も落ちず、
`redemption_checks_the_issuer_...` を足して落ちた。
対象の確認（手前の読みの分岐）を外しても `invitation_contract_pg` の 26 件は合格する（書き込みの文の条件が拒否する）。

`profile_ops_pg` は、再招待の消費の書いてよい表に `principal_ledger_states` を足し（消費が発行者の状態の行を置くため）、
役割の行の数から準備の発行者を除いた。走査の許可表と秘密値の取り出しの一覧は変えていない。

### 残り

- 停止中の本人の受諾の拒否は #2327（`TASK-267`）、旧い再招待の失効の契約テストは #2312、降格の操作は #8213
- 台帳の再適用・停止の操作と再招待の `db-tests` の契約の表は無い。契約の表は #8424、実際の停止・削除の操作との並行は #8417
- 監査は #1864、通知は #1865、2 名の承認は #1867・#1868。入口は公開していない

`adapter-pg` の `#[ignore]` の試験（レビューの指摘を直した後の版。2027-01-01）: 全対象（`tests/` の 131 対象と lib の 1 件）を
対象ごとに流し、410 件成功・失敗 0。`principal_scope_pg` は 1 回目に 8 件が DB の起動の失敗（`StartFailed`）で落ち、
並列を下げた流し直しで合格した。`ops_registry_pg` は dev ビルドでは 1 回の実行の上限（600 秒）内に終わらず、
`--release` で流した。最後に足した陽性対照は、上の変異（対象の確認を外した版）で流した `invitation_contract_pg` で通した。

## 追記: TASK-266 の 4/8

停止・削除の自己対象の拒否は `docs/records/task-266-self-transition.md`（#1874）。
