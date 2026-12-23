# TASK-774 戻り先・認可の途中・一覧の安全条件: 使い方と確認結果の記録

## 位置づけ

- 対象: `TASK-774` の 8/8（#5829）。行は下の「行と試験の対応」の表。
- base: `7b716b9e`。spec の pin: `e28b49f5e2c91de86b8f8f6541a26b7ee8ae07a7`。この作業ツリーには spec の中身が無く、行の原文は引き直していない。ステータスは module の説明にある分だけ書く。
- 判定と型は core、画面の描画・HTTP・`Location` の出力・経路ごとの既定の遷移先は組込み先（`D-2026-12-03-20`。置き場の予定）。受け先の記録までは今の行が有効（規則 1）。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。型・module の名前と置き場は仮称。

## 段ごとの対応

| 段 | issue | PR | 内容 |
|---|---|---|---|
| 1/8 | #5822 | #6194 | `validate_return_to` |
| 2/8 | #5823 | #7526 | 戻り先の負の試験 |
| 3/8 | #5824 | #7560 | 保留した認可要求の表示の判定 |
| 4/8 | #5825 | #7578 | passkey の操作の開始の判定 |
| 5/8 | #5826 | #7590 | 本人のセッションの一覧の判定 |
| 6/8 | #5827 | #7596 | 一覧と認可の残りの条件の検査 |
| 7/8 | #5828 | #7605 | 契約テスト |

## 使い方（組込み先向け）

### 今できること・まだできないこと

- 呼べる: 戻り先（`return_to`）と、保留した認可要求の表示（`pending_authz_display`）。
- 呼べない: passkey の操作の開始（`passkey_start`）と本人のセッションの一覧（`session_list_display`）。crate 内で、本番の呼び出し元も無い。公開と置き場は人が決める。

### 戻り先（`crates/core/src/return_to.rs`）

例は `validate_return_to` の doctest にある。

1. 経路ごとの既定を `ReturnTo::default_destination` で作る。`None` は設定の誤りとして止める。
2. 受け取った候補を `validate_return_to` に通す。
3. `target().as_str()` を、再解析・再デコード・正規化をせずに `Location` に使う（`CSRF-35`）。

- 認可の途中の再開への遷移は、この関数の対象外で組込み先が行う。
- 長さの上限は置いていない。
- 値の規則は module の説明と `is_same_origin_path` を正とし、ここに写さない。

### 保留した認可要求の表示（`crates/core/src/pending_authz_display.rs`）

1. `PendingAuthzStore::find_pending_authz` の結果と現在時刻（UTC の Unix ミリ秒）を `pending_authz_display` に渡し、結果だけから描画する。
2. `Shown`: `redirect_uri_html()` は文字の表示だけに使う（`href`・`src`・`Location` に使わない）。`client()` の内部 ID は画面に出さない。
3. `Invalid`: 理由を区別しない。案内の文言は組込み先が持つ。
4. `Unavailable`: 有効と読まない。
5. コードを出すかは `resume_pending_authz` の戻り値で決め、表示の結果をログインの成否に使わない（`UISF-5`）。
6. `login_hint` でハンドル欄を埋めず、画面にも出さない（`UISF-20`・`OPRV-13`）。

クライアント名を出す口 `client_name_html` は crate 内で、登録の型の公開を待つ。

### 公開された後の役割分担（passkey・一覧）

- passkey: 出来事を `PersonAction` に写すのは呼び出し元。読み込みの完了・タイマー・スクリプトからの呼び出しは `None` にする。`WaitForCandidate` は待機だけを許す（`UISF-7`）。
- 一覧: `viewer` は同じ要求の `authenticate_session` の戻り値を使う。`rows()` だけから描画し、失効の入力にしない（`AUDB-2`）。本人での絞り込みと失効済みの除外は store の契約の義務。

### `#[non_exhaustive]` で倒す側〔提案〕

| 型 | 未知の値のとき |
|---|---|
| `ReturnToDecision` | `target()` を使えば `match` は要らない。分けるなら既定に落ちた側にする |
| `PendingAuthzDisplay` | 表示しない（`Invalid` と同じ扱い） |

## 読み違えの注意

- 判定の結果は、描画や遷移の許可そのものではない。サーバー側の拒否を表示の出し分けに置き換えない。
- `SafeHtml` は URL の scheme を守らない。
- 戻り先の候補・`redirect_uri` をログに出すかは呼び出し側の責任になる（`SECR-23`）。
- 判定を変えるときは、契約テストの表・参照実装・変異をそろえて直し、期待を緩めない（`AUDB-6`）。

## 行と試験の対応

試験は `crates/core/` の下。

| 行 | 本体の試験 | 残り（組込み先の確認を含む） |
|---|---|---|
| `UISF-6`・`CSRF-33`〜`CSRF-35` | `tests/return_to.rs`・`return_to_negative.rs`・`return_to_contract.rs` | `UISF-6` の確定の範囲は旧構成の PoC で、広げない。`Location` の実際の出力は組込み先 |
| `UISF-5`・`UISF-2` | `tests/pending_authz_display.rs`・`pending_authz_display_contract.rs`、module 内の単体試験 | 検討中。画面と案内は組込み先 |
| `UISF-20` | `view_carries_only_client_and_redirect_uri`、`PendingAuthzView` の `login_hint` の `compile_fail` | 検討中。画面の試験は #3833 |
| `UISF-7`・`PKEY-1` | `src/passkey_start/tests.rs` | `UISF-7` は検討中。画面を開いて待つ確認は組込み先 |
| `UISF-9`・`SESS-37`・`LIFE-29`・`AUDB-16`・`AUDB-28`・`AUDB-47` | `src/session_list_display/tests.rs`・`contract_tests.rs` | `UISF-9` は検討中。行ごとの不透明な識別子は #1495（`SESS-29`）、ブラウザと OS の名前・国は欄が無い |
| `UISF-21`・`SESS-36`・`CSRF-26` | `src/session_list_display/revoke_others_tests.rs` | ステータスは未確認。〔モック〕の確認で、確定の根拠にしない。ページの走査は #1497・#2082 |
| `UISF-39` | なし | #6452。この段では扱わない |

## 限界

- 〔仮想〕〔モック〕の確認で、確定の範囲を広げない。行を満たしたとは書かない（`ACPT-7`）。
- 契約テストの「代替実装」を試験の中の参照実装と読むのは Claude の読み。
- ソースの走査は発見的で、人のレビュー（`TASK-83`）の代わりにならない。
- この段で試験の関数は足さず、`validate_return_to` の doctest を 1 つ足した。

## 人が決めること・残り

- `external_login.rs` の `TODO(TASK-774)`（開始の要求に `return_to` を足す）。#5829 の後は、これを受ける開いた子 issue が無い。追跡先を決める。
- `passkey_start`・`session_list_display` の公開と置き場、型・module の名前。
- 戻り先の型の置き場と述語の一本化（`TASK-533`）。
- 無操作の期限（`SESS-19`）を一覧の条件に入れるか。
- 保存先の失敗を `Unavailable` に分ける扱いの確認。
- 組込み先が流せる公開の契約の部品を作るか（`LIB-12`）。
- #5829 が閉じても `TASK-774` の完了の判定は別で、#6452 が残る。

## 検証の記録

- rustc 1.100.0・cargo 1.100.0。この変更の作業ツリーで新しく流した結果。

| コマンド | 終了コード | passed／failed／ignored |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --test return_to --test return_to_negative --test return_to_contract --test pending_authz_display --test pending_authz_display_contract` | 0 | 30／0／0 |
| `cargo test -p fandhe-auth-core --locked --lib pending_authz_display` | 0 | 2／0／0 |
| `cargo test -p fandhe-auth-core --locked --lib passkey_start` | 0 | 7／0／0 |
| `cargo test -p fandhe-auth-core --locked --lib session_list_display` | 0 | 20／0／0 |
| `cargo test -p fandhe-auth-core --locked --doc return_to` | 0 | 1／0／0 |
| `cargo test -p fandhe-auth-core --locked --doc pending_authz_display` | 0 | 7／0／0 |
| `make build` | 0 | — |
| `make lint` | 0 | — |
| `make test` | 0 | 5353／0／247（`test result` の行を足した値） |
| `make check` | 0 | — |
| `make secret-scan` | 0（0 件） | — |

- `ignored` の試験は、この記録では流していない。
- `make html-scan` は流していない（合否に使わない）。
- どの結果も、行を満たしたことにも「確定」にもならない（`ACPT-7`）。

## 判定

（人が記入する。）
