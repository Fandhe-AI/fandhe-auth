# 招待からの登録の試験（TASK-247 7/8・#1626）

`docs/harness/e2e.md` から引く。招待の開始の後の登録と完了の送信を、Chrome・Firefox の仮想 authenticator で通す試験。
根拠は spec の `LIFE-10`・`LIFE-11`・`PKEY-9`〜`PKEY-13`・`THRT-25`（本文は写さない）。名前・形式は仮置きで、人が確定する。

## 実物と模擬

| 部分 | 扱い |
| --- | --- |
| ブラウザ・WebDriver の仮想 authenticator・loopback の HTTP | 実物（結果は〔仮想〕） |
| 受付（`tests/support/invite_host.rs`）・完了の台帳（`tests/support/invite_finish.rs`） | 模擬 |
| 登録の応答の署名・attestation の検証 | なし（`TASK-191`） |
| core の完了の経路（本人・credential の保存、招待の消費） | 呼ばない（入口の公開は未決。`TASK-584`） |

- 台帳は、届いた応答がこの受付の出した要求と対応するか（state・`clientDataJSON` の type・origin・challenge、credential の ID と attestation の長さがあること）だけを見る。`LIFE-10` の完了の判定ではない。
- 開始の応答は固定の 200 で、options は別の経路（`POST /invite/register/options`）で受ける。本来の開始の応答の形とは違う、試験用の単純化である。
- 拒否に数えるのは 401 で本文が `register_failed` の観測だけ（状態コードは仮の値）。通信の失敗・時間切れは拒否にも成立にも数えない。

## 1 回の定義

1 回ごとに、新しい受付・ドライバのセッション・仮想 authenticator・招待を使う。次がすべて成り立てば成立と数える。3 回とも流してから判定し、再試行しない。

1. `POST /invite/start` が受理される。
2. `register_invited_once` で登録が成功し、credential がちょうど 1 件で RP ID が `localhost`、完了が 200。
3. 作った passkey で `authenticate_once` が 1 回成功する（ログインの経路の試験ではない）。
4. 受付の件数が、開始の受理 1・options 1・完了の到達 1・完了の受理 1。

陰性対照（`AUDB-6`）は、別の challenge を期待する受付で 1 回流す。ブラウザの登録は成功し、完了は拒否、成立は 0。

## 実行と記録

- `make e2e-chrome`・`make e2e-firefox` の target は `chrome_invite_register`・`firefox_invite_register`。
- ブラウザ不要の受付の試験は `tests/invite_finish_host.rs`（`make test` で流れる）。
- 標準出力の要約は `fandhe-auth-e2e-invite-finish-record/1`。`completion: simulated`・`webauthn_verification: none` を必ず出し、URL・招待・state・challenge・credential の ID を出さない。
