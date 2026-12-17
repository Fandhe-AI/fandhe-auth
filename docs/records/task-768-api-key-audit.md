# TASK-768 1/6: API Key の発行・照合・失効の監査の項目

対象は `AMTH-22`。名前・理由コードの値は仮称で、人の確認待ち（`ACPT-7`）。〔モック〕の合格で `AMTH-22` を満たしたとは書かない。

## 項目の対応

| 操作 | 成功の記録 | 失敗の記録 |
| --- | --- | --- |
| 発行 | 契約の中の記録（`HOST-11`。`ChangeKind::Issuance`） | `AuthEvent::ApiKeyRejected`（操作 `issue`） |
| 照合 | `AuthEvent::ApiKeyAccepted`（参照。操作 `verify`・キー ID・時刻） | `AuthEvent::ApiKeyRejected`（操作 `verify`・理由コード・時刻。キー ID なし） |
| 失効 | 契約の中の記録（`ChangeKind::Revocation`） | `AuthEvent::ApiKeyRejected`（操作 `revoke`・要求されたキー ID） |

欄は `ApiKeyEventDetail`（操作・理由コード・キーの内部 ID・時刻）。値・ハッシュ・接頭辞・提示された文字列は載せない（`HOST-13`・`SECR-23`）。
外向きの拒否は 1 種類のまま（`THRT-25`）。送出の失敗は外向きの結果を変えず、呼び出し元へ返す（`HOST-12`）。

## 理由コード（仮称）

`malformed`・`checksum_mismatch`・`not_accepted`・`store_failure`・`rng_failure`・`duplicate`・`not_applicable`。
失効の未知・他の本人・失効済みは `not_applicable` の 1 つ（`SESS-29`）。

## 残り（決めるのは人）

- 本人の内部 ID を `AuthEvent` の欄に置く形（`AMTH-22` と `AAUD-42`・`make audit-ids` の R1b の食い違い）。
- 照合の成功を sink の参照に置くか、最後の使用の記録（`AMTH-20`）を `Recorded` にするか。
- キーの内部 ID を組込み先へ渡す範囲（今は不透明なバイト列を公開の読み取りで返す）。
- TOTP・コードの欄（`TODO(TASK-768)`）は `TASK-762`〜`764`（`hold:boundary`）の実装を待つ。
- 発行・失効の失敗を束ねる流れは 4/6・5/6 で作る。置き場は `LIB-15` の判定まで core のまま。
