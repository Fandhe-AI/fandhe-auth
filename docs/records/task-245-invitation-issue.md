# TASK-245: 招待の発行（記録）

対象は `LIFE-6`・`LIFE-7`・`LIFE-18` の操作 (1)・`IDLK-26`・`SESS-38`・`SECR-1`・`SECR-34`。決定は `D-2026-12-27-1` の (3)(e)・`D-2026-12-27-2` の (3)(e)。
spec は固定先の submodule に上の 2 決定が無いため、spec repo の `origin/main`（`c61be04`）の計画の読みに従った。行のステータスは変えない（`ACPT-7`）。

## 2/8（#1725）: 発行の操作

- 入口 `issue_and_store_invitation`（crate 内）: 関門・認可・人の確認を通った後に、連絡先の有無、電話番号の可否、期限の順に確かめ、値を作って `InvitationStore::issue_invitation` を 1 回呼ぶ。平文は保存が成功したときだけ 1 回返す。
- 重複の拒否は保存の契約の義務にした。比べる相手は登録済みの本人の連絡先。未消費の招待どうしの重複をどう扱うかは、この契約では決めない（未決。決める人は利用者）。
  1/8 の `LIFE-7/issue-no-overwrite` は同じ連絡先の 2 件目の受理を求めていたので、消費の後に作った本人の連絡先の保存した値が元のままであることと、同じ連絡先への発行が拒否されることで見る形に替えた。このケースは、別の連絡先の 2 件目の招待が残って消費できることと、消費済みの招待と同じ値の再発行が招待を未消費に戻さないことも見る（消費で行を消す保存先だけは、新しい招待としての成功も許す）。`IRUI-22`（検討中）の「連絡先が既に使われている場合」に未消費の招待を含むかは、行の文だけでは決まらない。
- 設定 `AuthConfig::phone_only_invitation`（既定は拒否）。型でも `InvitationIssuance::new` は電話番号を受けない。

## 決まったこと

- 電話番号だけの招待を許す設定の名前・置き場・型: `AuthConfig::phone_only_invitation`（設定する関数は `with_phone_only_invitation`）・列挙 `PhoneOnlyInvitation`・既定は拒否。発行の側は `InvitationIssuance::with_phone_policy`。2026-12-27 17:20 UTC の利用者の一括の答え「推奨で」（個々の問いへの答えではなく、範囲は示した推奨の文まで。spec への記録は未了）。（→ 2026-12-28: `D-2026-12-28-1` の (3)(c) に記録された。上の文は記録した時点のもの）

## 仮の値・未決（決める人は利用者）

- 招待の値の乱数部 32 バイトと、受け取り側の `InviteValueFormat` の長さ。
- 登録済みの連絡先の拒否に `AlreadyRegistered` を使い、値の重複と区別しないこと。
- 関門の後の拒否（連絡先なし・電話番号・期限・重複）を監査に残すか。今の仕組みでは残らない。
- 期限の設定と上限（`LIFE-17`）は #1726。（→ 下の 3/8 で足した。上の文は 2/8 の時点のもの）

## 残る限界

- 組込み先が `with_phone_policy` に `Allow` を直接渡すことは止められない（明示の指定で、省略では起きない）。
- 発行と同時に登録が確定した場合は招待が残りうる。消費の一意の検査が拒否する。
- 発行の入口は crate 内のままで、本番の呼び出し元は無い。模擬・参照実装の合格は組込み先の合格にも行の確定にも数えない（`ACPT-7`）。

## 前段の口の走査（`attempt_gate_scan`）への追記

`attempt-gate-scan-task-815.md`（`TASK-815`）は 30 KB を超えているので、この追記はここに置く。そちらの件数は記録した時点のもので、書き換えない。

- 値を型に入れるだけの行に `InvitationIssuance::with_phone_policy` を足し、表は 191 行になった（`main` の `e8b6da8a` を取り込んだ版）。期限と発行の時刻の順と電話番号の可否を見るだけで、提示された値を照合しない（Claude の読み）。
- G7 は関連型の `type Output = ..` を別名として全体に当てるため、crate 内の型の `Output` に秘密値の型を書くと、秘密値を持たない公開の型（`db-tests` の `Case`）が落ちる。今回は平文を `Output` で返さない形にした。走査の扱いは変えていない。

## 3/8（#1726）: role の指定と有効期間の設定

次の 2 点は、今の契約（作る本人は一般に固定）と記録の案より緩める向きで、根拠は `D-2026-12-28-1` の (3)(k)(l)（`LIFE-6`・`LIFE-10`・`LIFE-17` の追記）。固定先の submodule にこの決定が無いため、spec repo の `origin/main`（`f795b6e`）の `04-behavior/` の追記を確かめた。この repo の PR では `LIFE-10`・`LIFE-17` の行もステータスも変えていない。既定（一般・24 時間）は変えていない。

### 決めた形

- 発行の要求 `InvitationIssueRequest::role` の 1 つの値から、認可に問う操作（`Invite` か `InviteAdministrator`）・保存する role・記録の種別（`Issuance` か `AdministratorInvitationIssuance`）を決める。完了の入力に role の口は無い。
- 保存の契約: 発行は role に対応する種別を必ず含み、もう一方を含まない（違えば何も書かず `Unknown`）。完了は招待の行の role を使う。
- 拒否の監査の操作の語は `invite_administrator`。
- 期限は `AuthConfig::invitation_ttl`（既定 24 時間・上限 7 日・0 は拒否）から入口が「発行の時刻 + 長さ」で作る。公開の `InvitationIssuance` も発行の時刻から 7 日を超える期限を作らない。再招待と bootstrap には使わない。

### 対応と確かめ（模擬・参照実装。`ACPT-7`）

| 期待 | 確かめ |
| --- | --- |
| `LIFE-10`（役割） | `contract::invitation::issue::issue_role_cases` の 4 ケース（ID は仮称）と、違反する偽の実装 5 形の対照 |
| `HOST-14`（認可） | `invitation_issue/store_tests.rs`（操作ごとに答える認可の模擬） |
| `LIFE-6`・`LIFE-7` | 2/8 までのケースを保つ |
| `LIFE-8`（期限）・`LIFE-17` | 設定の境界の試験と `store_tests.rs` の期限の試験。期限の境界の開始・完了の件数の試験は後続（#1729。`TASK-245` 6/8） |

### 仮称・残る限界・未決（決める人は利用者）

- 名前はすべて仮称: `AdminAction::InviteAdministrator`・`ChangeKind::AdministratorInvitationIssuance`・`invitation_ttl`・`with_role`・ケースの ID。
- 管理者の招待のリンクが漏れると、先に完了した人が管理者になる。有効期間を延ばすほど広がる。管理者だけ短くするかは決まっていない。
- 完了までに発行者が権限を失っても、発行済みの管理者の招待は使える。取り消しの操作はこの段の範囲外。
- 組込み先が公開の型で直接発行の入力を作ると、設定値との違いと、認可を問うたことは型では確かめられない。

### 走査

- `attempt_gate_scan` の表に `InvitationIssuance::with_role`・`role` の 2 行を足した（194 行から 196 行）。
