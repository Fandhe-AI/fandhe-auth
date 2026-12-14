# TASK-775 復旧・招待の画面の安全条件: 使い方と確認結果の記録

## 位置づけ

- 対象: `TASK-775` の 8/8（#5838）。行は `UISF-11`・`UISF-15`・`UISF-16`・`UISF-17`・`UISF-25`。
- base: `7300f51`。spec の pin: `9d9f12c54e97c822b7a148be48b96ebbd5cec084`。
- どの注記を出すかの判定は core、表示と文言は組込み先（`D-2026-12-05-4`。置き場の予定）。受け先の記録までは今の行が有効（規則 1）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・module の名前は仮称。

## 使い方（組込み先向け）

本体は種類と判定だけを持つ。描画・文言・経路の文字列・配送・応答の出力は組込み先が持つ。

1. 具体の画面を `RecoveryScreen`（`crates/core/src/recovery_screen.rs`）に対応させる。
2. `required_notices()` の注記を全て出す。
3. 欄ごとに `check_field` を通し、`Err` なら置かない。
4. 復旧の導線は `RecoveryPath` の 3 つに限る。
5. 画面が列挙に無いとき（ログイン・ホームなど）は `InputScreenClass` と `RecoveryInputField::check_placement` を使う。

例は `recovery_screen.rs` の冒頭の doctest。画面・欄・導線の規則表は写さず、`recovery_screen.rs`・`recovery_input.rs` の冒頭の表を正とする。

`#[non_exhaustive]` のため、組込み先の `match` は wildcard の腕が要る。倒す側は次のとおり。

| 型 | 倒す側 |
|---|---|
| `RecoveryNotice` | 注記を出す |
| `RecoveryScreen` | 注記を出す・欄を拒否する |
| `RecoveryInputField`・`InputScreenClass` | 置かない（判定は関数に任せる） |
| `RecoveryPath` | 導線を出さない |

読み違えの注意:

- `Ok` は描画の許可ではない。拒否はサーバー側で行い、画面の出し分けを守りにしない。
- `required_notices` が空なのは「求めていない」で、「禁止」ではない。
- 同じ復旧の区分の別の画面に復旧コードの欄を置いたときも、理由は `RecoveryCodeOutsideRecoveryScreen` になる。
- `RecoverySecretKind` の 4 種の値を、通知・違反の理由・ログ・ブラウザ側のストレージに入れない（`UISF-11`・`SECR-23`）。
- 描画とエスケープは組込み先の担当。

## 行と試験の対応

| 行 | 本体で確かめたこと | 組込み先で確かめること | 残り |
|---|---|---|---|
| `UISF-11` | `tests/recovery_notice_contract.rs`: `uisf_11_secrecy_contract_holds_for_production_and_references`・`uisf_11_secret_leak_mutations_are_detected`・`uisf_11_real_types_have_no_text_conversions`・`uisf_11_shape_mutations_are_detected` | 実際の描画・ログ・ストレージに値が出ないこと | 実際のコードは未確認 |
| `UISF-15` | `tests/recovery_screen.rs`: `uisf_15_recovery_stages_and_reinvite_require_notice`、`tests/recovery_screen_scan.rs`: `uisf_25_every_recovery_class_screen_requires_vault_notice`、契約: `uisf_15_required_notices_hold_for_production_and_references`・`uisf_15_missing_notice_mutations_are_detected` | 注記を実際に出すこと。wildcard の腕が出す側に倒れること | 期待の残り 2 点は、受け先の記録まで本体と組込み先の両方で 0 件を満たす扱い（`D-2026-12-05-4`、`D-2026-12-09-2` の (3)(P-10)）。本体側の走査は列挙の外に画面の識別子・判定が無いことまでで、足りない分は残り |
| `UISF-16` | `tests/recovery_input.rs`: `uisf_16_neg_*`、`tests/recovery_screen.rs`: `positive_control_recovery_code_entry_accepts_recovery_code`、契約: `uisf_16_17_field_contract_holds_for_production_and_references`・`uisf_16_17_field_mutations_are_detected`、単体: `uisf_16_*` | 実際の画面に復旧コードの欄が `RecoveryCodeEntry` 以外に無いこと | 導線の表示は組込み先 |
| `UISF-17` | `tests/recovery_input.rs`: `uisf_17_neg_*`、`tests/recovery_screen.rs`: `uisf_17_no_contact_field_on_any_listed_screen`、単体: `uisf_17_*`・`uisf_16_17_recovery_paths_are_fixed_three` | 連絡先を入口にする導線が実際に無いこと | 同上 |
| `UISF-25` | `tests/recovery_screen_scan.rs`: `uisf_25_*`（識別子・判定の入口・列挙子と `ALL` の一致・抜け道の定数） | 固定の文言の表示 | 本体は文言を持たない。持つかは下の「人が決めること」 |

## 限界

- 結果は〔仮想〕で、確定の範囲を広げない。`UISF-15`〜`UISF-17` は検討中のまま。`UISF-25` の確定の範囲も広げない。
- 走査は発見的で、マクロ生成は見えない。将来足される列挙子は古い版の模型で代えている。実際の組込み先のコードは確かめていない。
- 人のレビュー（`TASK-83`）の代わりにならない。この段で試験は足していない。

## 人が決めること

- 型・module の名前。
- 本体が `UISF-25` の文言を定数で持つか（現状は持たない。決定済みとは書かない）。
- 復旧の完了の通知を `RecoveryNotice` に足すか（#4541）。
- 組込み先が流せる契約部品を公開するか（`LIB-12`）。

## 検証の記録

base `7300f51`、rustc 1.100.0、cargo 1.100.0。全て終了コード 0 で、`<repo>` は worktree のルート。

| コマンド | 結果 |
|---|---|
| `cargo test -p fandhe-auth-core --locked --lib recovery_` | 24 passed, 0 failed |
| `cargo test -p fandhe-auth-core --locked --test recovery_input --test recovery_screen --test recovery_screen_scan --test recovery_notice_contract` | 7・3・6・10 passed, 0 failed |
| `cargo test -p fandhe-auth-core --locked --doc recovery_` | 18 passed, 0 failed（追加した例を含む） |
| `make test` | 終了コード 0、失敗 0 |
| `make lint` | 終了コード 0（fmt・clippy・依存の検査） |
| `make check` | 終了コード 0（この記録を書いた後に実行） |
| `make secret-scan` | 0 件（終了コード 0） |

`make html-scan` は合否に使っていない（既存の違反は本 issue の対象外）。

## 判定

（人が記入する。）
