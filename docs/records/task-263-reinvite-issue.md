# 管理者の再招待の発行（TASK-263）

後続の段はこのファイルに追記する。

## 1/10: 発行の経路の骨組み（#1860）

crate 内の入口 `reinvite_issue::issue_reinvite_with_session` を置いた。骨組みで、どの行も満たした・確定にするものではない（`ACPT-7`）。
名前・置き場は仮称で人の確認待ち（`LIB-15`）。本番の呼び出し箇所は無い。

順序は招待の発行と同じ（セッション → 窓の設定の検査 → 組込み先の認可 → 鮮度・人の確認 → 発行する側の口）。

以下の形は Claude の案。

- 確認は `TASK-456` の入口が作る `ReinviteConfirmation` でだけ受ける。本文の検査（`accept_admin_body`）は呼び出し側に置く。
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

### 残り

- 確認なし・注記なし・空の ID の件数試験と本文からの結線（#1861）
- member・自己再招待の拒否（#1862）
- 再認証が古い場合の件数試験（#1863）
- `reinvite_issued` の保存（#1864）、通知の記録（#1865）、2 名の承認（#1867・#1868）
- 再招待の値の生成・発行の保存の契約（発行した管理者の保存を含む）・参照のメモリ実装・契約テストは #8333、`adapter-pg` の実装は #8334
- 発行した管理者が権限を失った後は受諾が成功しないこと（`D-2026-12-31-3` の (3)(l)）の試験は #8333
- `redeem_invitation` の契約の説明（`db_contract/invitation.rs`）は、発行者の確認を再招待に当てないとしている。上の (3)(l) と食い違うので、#8333 で、この文と、発行者に触れていない `redeem_reinvitation` の契約の両方を直す
- 旧い再招待の失効は `TASK-264` の内容にあり、試験は #2312。発行と同じ操作で失効させる義務を契約に書くのは #8333（Claude の案）
- 対象が管理者か・全ての手段を失ったか・本人がいるかは、この入口では確かめない。本人がいない・再招待できない状態の失敗は #8333 の保存の操作で扱う。`LIFE-40` の前提（管理者か・全ての手段を失ったか）をどの段で確かめるか、本体と組込み先のどちらが持つかは未定（決める人は利用者）
- 公開の認可の口の監査の送り先は #7881
