# TASK-305 6/6（#3568）総当たり対策とエラーの形の接続点の記録

認証の関数（`client_registry/client_secret_auth`。crate 内、本番の呼び出し元は無い）が、前段の試行の制限と誤りの応答の実装につながる形かを確かめた記録。
形と案は Claude の案で、決定ではない。どの行も満たした・確定にする記録ではない（`ACPT-7`）。
`client-secret-auth` の記録に足すと 1 ファイル 30 KB を超える見込みのため、分けた。

## 接続点

| ID | 今の接続点 | 試験（〔モック〕） | 残る差 | 受け手 |
|---|---|---|---|---|
| `HOST-26`・`THRT-20`（`THRT-20` は移管済み。実行は組込み先） | `authenticate_presented` が、登録の検索と照合の前に `admit(ClientAuthentication, None)` を 1 回問う。拒否なら進まない | `host_26_*`、`thrt21_denied_requests_map_to_one_response_before_verification` | 口があることは、前段の制限があることを示さない | 組込み先 |
| `THRT-20` の単位（`client_id`・送信元） | 口の引数には無く、要求ごとに作る口の実装が持つ（`AttemptKind::ClientAuthentication` の doc） | `db-tests` の `contract/attempt_limit.rs` は単位ごとの計数を確かめない（`NOT_CHECKED`） | 本体では数えない（#3562 の番号 230・280） | 組込み先 |
| `THRT-20` の数える量 | 行は認証の失敗を数える。`admit` は検証の前に試行を 1 回問うだけで、認証の結果を口へ返す道は無い | なし | 成功した試行も数に入りうる（未決） | #3554 |
| `THRT-21` | 前段の拒否も認証の誤りも `ClientAuthRejected` の 1 種類。見分けは下の案 A | `thrt21_*` | 実際の応答・`Retry-After`・説明の字句は無い | #3557・#3609 |
| `OPRV-41` | 認証が通らなければ交換の口を呼ばない | `ocl4_client_authentication_errors_issue_nothing_100` ほか | 認証なし・assertion の誤り・形式の誤りは未試験。refresh の更新の側は接続・試験とも無い | #3608（assertion の認証を作る段も要る）。refresh の更新の側は未定 |
| `OPRV-42` の 401・`invalid_client` | 失敗は理由も値も持たないので、誤りの種類で応答を分けられない | `oprv42_client_auth_errors_map_to_one_response` | HTTP の応答は無い | #3606 |
| `OPRV-42` の `WWW-Authenticate` | 失敗は提示の方式を持たない。どちらの認証の関数を呼んだかで呼び出し側が知る | なし | `Authorization` の試みかは呼び出し側が持つ | #3607 |
| `OPRV-42` の 400 が 0 件 | 取り出しの失敗（base64・文字の境界・資格情報なし・方式の併用）は認証の関数に届かない | なし（模型に 400 の経路が無いので、根拠にしない） | 取り出しの失敗も同じ 401 にそろえる。このとき前段へ問うかは未決 | #3606・#3610 |

受け手の番号は issue の題を確かめて引いた。各 issue の本文への追記はしていない。

## 前段の拒否と認証の誤りの見分け（Claude の案）

- 案 A（この段で試験した形）: 失敗の型は 1 種類のまま変えず、要求ごとに作る口の実装が持つ答えで見分ける（`attempt_gate` の使い方の例と同じ）。本番の判定は変わらず、認証の側から理由が漏れる道も増えない。
- 案 B: crate 内だけで失敗を 2 種類に分ける（`recovery_code_redeem` の `NotAdmitted` のような形）。本体で応答まで組み立てる場合はこちらが要りうる。crate 内の変更なので、#3609 で必要なら切り替えられる。
- 案 A の限界: 口の実装が答えを残さなければ、拒否は 401 に写る（検証には進まない）。接続不可など上限超過でない拒否の応答の形は、`task-815-attempt-gate.md` の伺い 3 の答えを待つ。

## 人の判断事項

1. 見分け方は案 A か B か。
2. 行が数える「失敗」と、口が問う「試行」の差の扱い（#3554）。
3. 上限超過でない拒否の応答の形（`TASK-815` の伺い）。

## 検証（〔モック〕）

- `cargo test -p fandhe-auth-core --locked --lib client_secret_auth`: 追加前 35 件、追加後 37 件が合格。
- 検出力: 本番の関数を一時的に壊すと終了コード 101（戻し済み）。前段の `Deny` を無視すると `thrt21_*` が、`Mismatch` も通すと `oprv42_*` が失敗する。
- `cargo test -p fandhe-auth-core --locked --test attempt_gate_scan --test free_text_judgement_scan --test key_port_scan --test no_config_reload_scan`: 終了コード 0（走査の表は変えていない）。
- `cargo test -p fandhe-auth-core --locked --no-fail-fast`: 4790 件合格・失敗 0・除外 1（clippy の指摘で試験に型の別名を足す前。足した後は上の焦点の試験・`make lint`・`make test-ci-*` を流した）。
- `make lint`: 終了コード 0。
- `make check`: 1 回では 595 秒の打ち切りに掛かった（終了コード 124）。`test-paths` より前の検査はその実行で通過し、`test-paths` 以降は `scripts/check-*.sh` を 1 本ずつ流してすべて終了コード 0。
- `make test-ci-1`: 489 対象、8360 件合格・失敗 0・除外 469（1 回目は打ち切りに掛かり、流し直した）。`make test-ci-2`: 10 対象、371 件合格・失敗 0・除外 1。
- `make api-diff` は `cargo-public-api` が無いため未検証。足したのは試験と doc の 1 行だけ。
- `security-auditor`・`test-writer`・`docs-writer` は起動できず、実装者の自己確認だけ。

## 未実施・引き継ぎ

- HTTP の要求としての認証の誤り 100 件で発行 0 件（`OCL-4`。#3568 のコメントの追加案）: トークンエンドポイントが無く、この段では流せない。引き継ぎ先は #3579・#3606。
- 走査の表の 2 行（番号 358）: この段は本番へつないでいないので、今のまま残す。本番の交換の入口につなぐ段（#3579・#3606）で見直す。
- 本物の argon2 での確かめと、照合の口の契約テスト: 未実施。口を公開するか本番へつなぐ段で行う（#3568 のコメントの案）。
- 応答時間の差は測っていない。
