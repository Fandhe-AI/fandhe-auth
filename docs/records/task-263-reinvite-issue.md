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

### 行と試験の対応（〔モック〕）

| 見た振る舞い | 参照 | 試験（`reinvite_issue/tests.rs`） |
| --- | --- | --- |
| 窓の内で発行側の口を 1 回呼び、操作者・対象・確認が要求のとおり | `LIFE-40`・`SESS-38` | `a_recent_authentication_issues_once_for_the_authorized_target` |
| 関門の拒否では呼ばない | `SESS-45` | `a_gate_refusal_issues_nothing` |
| 認可の拒否・失敗では呼ばず、再認証を促さない | `HOST-15` | `a_denied_operator_is_refused_without_a_reauth_prompt` |
| 監査の記録に失敗しても拒否のまま | `HOST-12` | `a_failed_audit_record_keeps_the_refusal` |

走査は `important_operation_gate_scan`・`external_strength_scan`・`free_text_judgement_scan` の表に足し、
`approval_screen_scan` には入口の型を使ってよいファイルと型の組を足した。

### 残り

- 確認なし・注記なし・空の ID の件数試験と本文からの結線（#1861）
- member・自己再招待の拒否、発行者が権限を失ったら無効にする規則（#1862）
- 再認証が古い場合の件数試験（#1863）
- `reinvite_issued` の保存（#1864）、通知の記録（#1865）、2 名の承認（#1867・#1868）
- 再招待の値の生成・ハッシュの保存・発行者の保存・旧い再招待の失効と、その保存の契約・参照実装・契約テストは、担当の段が決まっていない
- `redeem_reinvitation` の契約の文は発行者の確認を再招待に当てないとしている。#1859 の追記との食い違いは #1862 で確かめる
- 公開の認可の口の監査の送り先は #7881
