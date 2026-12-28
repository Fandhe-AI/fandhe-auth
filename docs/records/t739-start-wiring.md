# 開始の処理への Plugin の URL の結線（#7788・TASK-739）

crate 内の開始の順序に、Plugin が認可要求の URL を作る段と、本体がそれを照合する段を足した記録。公開の口と版は変えていない。
名前と口の形は仮称で、人の確認待ちである。`PLG-5`〜`PLG-7`・`PLG-20`・`HOST-5` を満たした・確定したとは扱わない（`ACPT-7`）。
根拠は利用者の答え（2026-12-28。#7788 と spec の `D-2026-12-27-1`・`D-2026-12-28-3` に記録）。決定に無い細部は Claude の案である。

## 開始の順と失敗

外向きはどの段の失敗も `BeginError` の 1 種類（`THRT-25`）。どの失敗でも状態を保存しない。下の分類は crate 内だけである。

| 段 | 中身 | 失敗の内部の分類 |
| --- | --- | --- |
| 1 | 接続の固定（`begin_external_login`。今までどおり） | 今までの分類 |
| 2 | 固定した接続の登録値を引く（Plugin の識別子・方式の一致） | `RegistrationMismatch` |
| 3 | 接続が有効かを読む（完了と同じ判定） | `ConnectionDisabled`・`ConnectionUnknown`・`ConnectionStatusUnavailable` |
| 4 | 接続の秘密の確かめ | `SecretUnavailable` |
| 5 | Plugin が URL を作る（`PluginBeginPort`） | `PluginRejected` |
| 6 | `check_authorization_url` | `AuthorizationUrlRejected` |
| 7 | 状態の保存 | `StateStoreUnavailable` |

段 1〜3 は呼んだ時点で、段 4 以降は poll で進む。

## 形

- `PluginBeginPort::authorization_url(&BeginInput) -> Result<SecretString, PluginError>`。同期の口で、通信の口・時刻・乱数・接続の秘密・`code_verifier`・`FlowState` を渡さない。
- `BeginInput` は固定した接続の登録値と、今回の `state`・`nonce`（OIDC だけ）・`code_challenge`。欄は非公開で、作るのは `start` だけ。
- 照合の期待値は、登録済みの接続の `authorization_endpoint`・`client_id`・`redirect_uri` と今回の開始の結果だけから作る。本番で作る場所は 1 つ（試験で固定）。
- 結果は `StartedExternalLogin`（開始の値と `VerifiedAuthorizationUrl`）。
- `start_external_login` の接続の引数は、総称の `ConnectionLookup` から完了の入口と同じ `ConnectionRegistry` に変えた。固定と登録値の参照を同じ登録簿にするためである。`Sync` でない登録簿を使う試験の部分は、これで書けなくなったので外した（`Sync` でない SHA-256 の口の部分は残る）。
- 呼び出し側が `state`・`nonce` を文字列で渡す引数は無い。型は crate 内だけなので、crate 外からの `compile_fail` は足していない。

## 走査

- `free_text_judgement_scan` の表に `PluginBeginPort` を 1 行足した（port の trait で値を欄に持たない。分類は Claude の案で、人の確認待ち）。
- `make audit-ids` は型を名前で辿るため、試験の型の名前が別の型と重なると違反に数える。`start_url_tests` の型は重ならない名前にした（走査は変えていない）。
- `scripts/secret-expose-list.txt` は変えていない（本番の取り出しは増えていない）。
- `make plugin-args` は終了コード 2（`ExternalLoginPlugin` の trait がまだ無く、検査できない）。合格として扱わない。

## 試験と変異

`external_login/start_url_tests.rs`。段 2・段 3 を外す、秘密の確かめより前に Plugin を呼ぶ、照合より前に保存する、期待値を取り違える、の 5 つの変異で試験が落ちることを一度確かめた。〔モック〕の範囲で、実物の提供元では確かめていない。

## 人の確認待ち・残り

- 口の名前と形（同期か非同期か。通信が要る開始の方式を後で足すと形が変わる）。
- 渡された口が固定した `plugin_id` の Plugin であることは本体は確かめない（完了の側と同じ）。公開の trait で記述子と照らすかを決める。
- 口が返らない・遅いときの打ち切りは持たない。
- `scope` を接続の設定と照らすこと、再認証の要求の検査（#7171）は無い。
- 公開鍵の一覧の保持、時刻の渡し方、通信の口を分けるかは扱っていない。
- 開始の処理は crate 内で、本番の呼び出し元はまだ無い（公開は #7917）。
