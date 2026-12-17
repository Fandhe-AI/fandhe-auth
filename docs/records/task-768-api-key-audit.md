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

# TASK-768 2/6: 監査の走査

`AMTH-22` の「各操作を成功と失敗で流し、監査・イベントを秘密の値の各形で走査して 0 件」を試験で確かめる（`audit_secrecy_tests`。〔モック〕）。

- 面: 照合の `AuthEvent`（`Debug`・`{:#?}`・`ApiKeyEventDetail` の `Debug`・全欄のバイト列〔試験専用の `field_bytes`。全欄を分解し、欄を足すと落ちる〕）、外向きの拒否の `Debug`・`Display`、発行・失効の失敗の事象、契約の中の記録（`ChangeRecord`）、`SinkError`。
- 流し方: 受理・未知・期限切れ・失効済み・チェックサム不一致・形の崩れ・ストア失敗・送出の失敗。キー ID の有無の両方。
- 針: 平文の 7 形（`plaintext_scan`）、ハッシュの 4 形（生・16 進・base64・base64url）、乱数部の生バイト、ハッシュの先頭 16 バイト。形の崩れた提示値は提示した文字列そのものを針にし、外さない。8 バイト未満の針は失敗にする。
- 陽性対照: 面が空でなく欄のバイト列が走査に入ること、針を 1 件ずつ混ぜると種別が検知されること（13 件）、別のキーの針は検知しないこと（`AUDB-6`）。
- 数の一致: 照合の呼び出し・sink の受け取り・成功した発行と失効の記録の件数。

限界: 大文字の 16 進・10 進・圧縮・16 バイトに満たない値の一部・メモリは走査しない。組込み先の sink の保存先・ログは対象外。
残り（決めるのは人）: TOTP・コードの走査は `TASK-762`〜`764` 待ち。`AUDB-26`（巻き戻しの後の失敗の監査）はこの段で主張しない。合格は `AMTH-22` を確定にしない（`ACPT-7`・`CG-2`）。

# TASK-768 3/6: 認証結果の型の分離

`AMTH-23` のうち型の分離だけを扱う（〔モック〕。`AMTH-23` を満たしたことにも確定にもしない。`ACPT-7`・`CG-2`）。

- 型の対応: 照合の受理の結果は `ApiKeyPrincipal`（仮称。`crates/core/src/api_key/principal.rs`、crate の中だけ）。人の本人の結果（`AuthenticatedSession`）とは独立した型で、共通の列挙子にしない。
- 作り方: 受理した `ApiKeyRecord` から `from_accepted` だけ。呼び出しは `verify_api_key_recorded` の受理の分岐の 1 か所。`verify_api_key`（低い層）は `ApiKeyRecord` を返すまま。
- 読み取り: `key_id`・`scope`・`is_owned_by`。持ち主の `PrincipalId` を返す `owner` は置かない。`&PrincipalId` を受ける人の操作へ渡せてしまうため。
- `Debug` は固定の文字列（`AAUD-42`・`SECR-23`）。監査の欄と回数は変えない（`AMTH-22`）。
- 縛った変換（`assert_not_impl!`。`principal_tests`）: `ApiKeyPrincipal` から `AuthenticatedSession`・`PrincipalId`・`SessionId`・`ActorId` への `Into`、`AsRef<PrincipalId>`、`Borrow`、`Deref`。逆向きの `AuthenticatedSession`・`PrincipalId`・`ApiKeyRecord` からの `Into`。`Clone`・`Default`・`PartialEq`・`Display`。
- 陽性対照: `assert_not_impl!(ApiKeyPrincipal: fmt::Debug)` を一時的に足すとコンパイルが落ちることを確かめ、消した。

限界: `assert_not_impl!` は列挙した trait だけを縛る。新しい読み取りを足す変更はレビューで見る。公開 API は変えない。
残り（決めるのは人）: 名前・置き場（仮称 `Principal::ApiKey` とのずれ。`LIB-15`）。持ち主の識別子の組込み先への渡し方（`Q-2026-10-30-17`）。scope の検査（`TASK-767`）。発行・失効の条件（4/6・5/6）。契約テスト（6/6）。
