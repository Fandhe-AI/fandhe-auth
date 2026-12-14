# TASK-770 画面の到達と登録の導線: 使い方と確認結果の記録

## 位置づけ

- 対象: `TASK-770` の 8/8（#5793）。行は `UISF-1`・`UISF-3`・`UISF-27`・`UISF-28`。
- base: `52d77f0`。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- 判定の意味は core、描画・応答・文言は組込み先。受け先の記録までは今の行が有効（規則 1）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・module の名前は仮称。

## 使い方: 画面の到達（組込み先向け）

1. 具体の画面を `Screen`（`crates/core/src/screen_access.rs`）に対応させる。一覧は 3 画面で、正は型と module doc の表（ここに写さない）。
2. 要求ごとにサーバー側でセッションの状態を判別し、`SessionState` に写す。同名の Cookie が 2 つなら `NoCookie`（`SESS-4`）。判別の部品はまだ無い（`TASK-217`）。
3. DB に届かない間は 5 状態に丸めず、`decide` を呼ばない（`AVLB-22`・`TASK-551`）。
4. `screen.access_rule().decide(state)` を呼び、`Render` のときだけ描画に進む。応答・`Location`・ヘッダ（`CSRF-24`）の実行は組込み先。

## 使い方: 登録の導線

1. 出所を `Option<RegistrationEntry>` に写す。導線を示せない出所は `None`。写す表は module doc の「導線の列挙」を正とする。
2. `RegistrationEntryRule::decide` の結果で分ける。
3. `CreateIdentity` は招待の値の検査（`LIFE-4`・`UISF-31`）の後だけ進む。
4. `BindToExistingIdentity` は復旧セッション（`LIFE-29`）か再招待の値（`LIFE-42`）の検査の後だけ進む。passkey の追加で済ませず、置き換える（`LIFE-31`・`LIFE-41`・`LIFE-32`）。
5. `Refuse` では入力欄を出さない。
6. bootstrap と JIT は導線の一覧の外（`D-2026-12-11-1` の (3)(問4)）。bootstrap を画面から呼べる形にしない。

例は `screen_access.rs` の module doc の doctest。

## 知らない値の倒す側（〔提案〕）

| 型 | 倒す側 |
|---|---|
| `AccessDecision` | 描画しない（細かい扱いは未定） |
| `RegistrationEntryDecision`・`ExistingIdentityEntry` | `Refuse` と同じ |

## 読み違えの注意

- `Render` はセッションの条件だけの結果で、招待の値・復旧コード・管理者の認可（`HAPR-20`）を含まない。
- `ScreenAccessRule` は自分で選ばず `Screen::access_rule` から取る。`SessionNotRequired` を一覧の外の画面の近道に使わない。一覧の外の画面の区分は人が決める。
- `decide(None)` は出所を確かめない。型で防げない点は module doc の「登録の導線」を参照する。
- 画面の出し分けを守りにしない。拒否はサーバー側で行う。
- 列挙子に招待の値・復旧コード・セッション値を持たせず、ログにも出さない（`SECR-23`）。

## 行と試験の対応

| 行 | 本体で確かめたこと | 組込み先で確かめること | 残り |
|---|---|---|---|
| `UISF-1`・`SESS-44` | 単体: `uisf_1_*`・`sess_44_*`、`tests/screen_access_negative.rs`: `uisf_1_no_cookie_is_redirected_on_every_screen` ほか、契約: `uisf_1_contract_detects_loosened_screen_access`・`sess_44_contract_detects_loosened_rule` | 3 画面 x 5 状態の応答 | 確定の範囲を広げない |
| `UISF-3`・`UISF-27`・`UISF-28` | `uisf_3_27_28_origin_without_entry_is_refused`・`life_5_recovery_and_reinvite_never_create_identity`、`tests/registration_entry_paths.rs`: `task_770_*`、契約: `uisf_28_contract_detects_loosened_registration_entry` | 全画面の導線の走査 | 検討中。`UISF-27` の承認画面の走査は `TASK-174` に残る |

## 限界

- 結果は〔仮想〕で、`UISF-1` の確定の範囲を広げない。`UISF-3`・`UISF-27`・`UISF-28` は検討中のままで、満たしたとは書かない。
- 走査は発見的で、マクロ生成は見えない。契約の代替実装は試験の中の参照実装。人のレビュー（`TASK-83`）の代わりにならない。

## 人が決めること

- 型・module の名前と、その伺いの時期（`D-2026-12-09-4` の (3)(d)・(4)(f)）。伺いは未実施。
- 一覧の外の画面の区分。
- `UISF-28` の読みと型の分け方の照合（#6234）。
- 組込み先が流せる契約部品を公開するか（`LIB-12`）。

## 検証の記録

base `52d77f0`、rustc 1.100.0、cargo 1.100.0。`<repo>` は worktree のルート。

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked --lib screen_access` | 20 passed, 0 failed |
| `cargo test -p fandhe-auth-core --locked --test registration_entry_paths --test screen_access_negative --test screen_access_contract` | 6・7・6 passed, 0 failed |
| `cargo test -p fandhe-auth-core --locked --doc` | 124 passed, 0 failed（`screen_access (line 169)` を含む） |
| `make test` | 終了コード 0、失敗 0 |
| `make lint` | 終了コード 0 |
| `make check` | 終了コード 0（この記録を書いた後に実行） |
| `make secret-scan` | 0 件（終了コード 0） |

## 判定

（人が記入する。）
