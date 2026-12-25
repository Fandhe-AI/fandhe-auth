# TASK-247 招待からの登録の完了の記録（1/8）

## 範囲

- 対象は 1/8（#1620）。招待の消費・本人の作成・最初の credential・記録を 1 操作で確定する crate 内の段（`crates/core/src/invitation/finish.rs`）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。名前・形は仮称。

## 確かめたこと（〔モック〕の単体試験）

- 別の開始の state と結び付け、state の期限以後、時刻の巻き戻りは、store を呼ばずに拒否する（`LIFE-9`・`LIFE-8`）。
- 時刻の巻き戻りの拒否は spec の要求ではなく選択である。外への応答は期限切れと同じになる。
- 2026-12-25: `cargo test --locked -p fandhe-auth-core` は終了コード 0（成功 3563・失敗 0）。照合・期限・巻き戻りの判定を 1 つずつ外すと、対応する試験が落ちた。

## 限界

- `invitation` がその開始に使った招待かは縛れない。追跡は 2/8（#1621）。
- state の照合は、照会の実装が保存した state の ID を返すことに依存する。要求の ID をそのまま返す実装では効かない。
- 再送に同じ本人を返す部分（`LIFE-11`）は未実装で、今の再送は拒否か `Duplicate` になる（#1622）。
- `account_created` の通知の記録は無い（`TASK-254`・#2498）。渡すのは `ChangeKind::PrincipalCreation` の 1 件だけである。
- 本番の照会（`RegistrationStateLookup`）の実装と、登録の応答の検証の配線は無い。

## 失敗の外への写し方

- `register/finish` の検証の失敗を外へ `register_failed` の 1 種類で返すことは、#1619 の 2026-12-22 の利用者の決定による。同じ決定は、入力の形の不正と重複の扱いを変えていない。
- 招待の使用済み・期限切れと時刻の巻き戻りも同じ 1 種類で返すと読んだ（Claude の読み。決定の文には無い）。
- `Duplicate`・`Internal`・`LookupFailed`・`Store` の外への写し方は、この段では決めない（重複は `PKEY-34` が検討中）。追跡は #1621。
- `Duplicate` は連絡先の重なりの手掛かりになりうる（`THRT-25`）。配線の前に利用者へ伺う。

## 人の確認待ち

- `HAPR-9` の走査の表に足した `InvitationStore`・`WebauthnStateId` の分類（Claude の案）。
- `PrincipalCreation` の 1 件を `LIFE-10` の記録と読むこと（Claude の読み。通知の記録を満たしたとは読まない）。
- 契約が返さないはずの拒否を `Internal` にすること、`BoundRegistration` を秘密値の型の一覧に含めること（いずれも Claude の案）。
