# TASK-236 再認証の専用のエラーの仮の値と、エラー形式の統一の決定後に直す箇所

対象: `TASK-236` 8/8（#1715。`SESS-45`）。コードの記述は `origin/main` の `faf17e76` を読んだ時点のもの。

- 事実の整理と Claude の案で、判定ではない。判定と「確定」への変更は人が行う（`ACPT-7`）。
- `TASK-236` の 1/8 からの記録（`docs/records/` の `reauth-freshness`。以下「鮮度の記録」）が 1 ファイルの予算（30 KB）に近いため、主題を分けた（`.claude/rules/context-budget.md`）。
- spec の記述は計画の段の読み（spec repo の `70fde47`。この repo の pin は `282746f`）によるもので、実装の段では読み直していない（worktree に spec が無い）。`D-2026-12-25-3`〜`D-2026-12-25-5` は pin に入っていない。pin の版と、pin に入っていないという記述は、分岐点 `faf17e76` の時点のもの（その後の `origin/main` の `447f12d4`・#7978 で pin は `70fde47` になった。読み直しはしていない）。

## 1. 今の値と扱い

- 状態コード `403` とコード `reauth_required` は PoC の値を仮に置いたもので、**最終ではない**。
- エラー形式の統一（`TASK-34`。形を決めるのは #2273）は未了（2026-12-26 時点で open。コード表の固定 #2267 も open）。そのため「決定との差分」は未確定である。
- 最終にする判断は利用者が行う。この段では判断せず、値を変えていない。

## 2. 決定の後に直す箇所（この repo）

| 箇所 | 直すもの |
| --- | --- |
| `crates/core/src/reauth_gate/rejection.rs` | 定数 `REAUTH_REQUIRED_STATUS`・`REAUTH_REQUIRED_CODE`、その上の `TODO(TASK-34)`、`status()`・`code()` の doc の「仮の値」、`ReauthGateRejection` の doc にあるコードの文字列 |
| `crates/core/src/reauth_gate/tests.rs` | `sess45_stale_authentication_gets_the_dedicated_error` の期待の組と直前のコメント。`sess45_other_refusals_never_get_the_dedicated_error` の直前のコメント（「状態コードが同じでも」は状態コードを変えると古くなる） |
| `crates/db-tests/src/contract/session/reauth.rs` | 先頭の doc の `reauth_required` の語（文字列を変えたときだけ。値の照合は無い） |
| 鮮度の記録と本ファイル | 書き換えず、日付付きで追記する |

- 値を持つ定数は `rejection.rs` の 2 つだけである。`status()`・`code()` を読むのは `tests.rs` だけで、5 操作の入口と他の試験は種類で見分ける。
- 本体の種類を公開する、または本文の形を足す場合は別の変更になる（公開 API の扱いと `LIB-15` を確かめる）。

## 3. 連動して直さない箇所

- 監査の理由の語 `reauth_required`（同じ綴りの別物）: `api_key/audit.rs`・`host_authorizer/audit.rs` と、その試験 `api_key/flow_tests.rs`・`host_authorizer/audit_tests.rs`。
- `reauth_gate/stale_session_tests.rs` と `stale_session_tests/no_origin_tests.rs` の局所変数 `reauth_required`（件数の計数で、値ではない）。
- `csrf_gate.rs` の `403`（`CSRF-1`。本文なし）。
- `docs/records/` の `TASK-724`（`auth-event-sink`）と `TASK-768`（`api-key-audit`）の記録（記録した時点の文）。

## 4. この repo のコードの外で値を引くもの

- spec の行: `SESS-45`・`DVUI-13`・`IRUI-18`・`IRUI-21`・`LGUI-16`・`LGUI-42`・`UISF-30`。直すのは spec repo で、利用者の指示を待つ。
- spec の表の行でない箇所（`04-behavior/`）: `api-session.md` の「レスポンススキーマ」の例、`screen-device.md` の `/api/device/approve` の応答の表、`screen-login.md` の遷移元の記述、`screen-invite-recovery.md` の他のファイルへの参照の表。
- 上の 2 項目は、レビュー後に spec repo の `9d9f12c5` の `04-behavior/` で照合した（`70fde47` と pin の版では照合していない）。
- 再認証への誘導の open issue: #3948・#3965・#4050・#4057・#4122。値が変わる場合は受け入れ条件の読み替えが要る（Claude の読み）。

## 5. 決定が出たら見比べる点（Claude の整理。決定ではない）

| 点 | 今 | 決定で変わりうること |
| --- | --- | --- |
| 状態コード | `403` | 値。`CSRF-1` の拒否も `403` なので、`SESS-45` の「他の拒否と区別できる」はコードの側で保つ必要がある |
| コード | `reauth_required` | 命名の規則・コード表への掲載 |
| 本文 | 本体は形を持たない | 形と `message` の有無。`message` を持つ場合、内部の理由・本人の情報・秘密値を含めない（`PKEY-35`・`PKEY-36`） |
| 同じ関門の他の拒否 | `SessionInvalid`・`Unavailable` は状態コードとコードを持たない | 値を割り当てるか。`SESS-44`（未ログイン）・`AVLB-22`（fail-closed）との対応 |

変えない条件: 専用のエラーは他の拒否と区別できる。状態を変えず、認証セッションを失効させない（`SESS-45`）。再認証で直らない拒否に専用のコードを使わない。

今の実装の既知の例外: passkey 未登録の本人も `ReauthRequired` になり、再認証では進めない。最後の条件はこの場合まだ満たしていない（鮮度の記録の 12 章の残り。`IDLK-24`・`TASK-759`）。

## 6. 利用者が決めること・確かめること

- `TASK-34` の決定が `SESS-45` の状態コードとコードの文字列まで含むか。`TASK-34` の内容は本文の形を挙げ、`SESS-45` は両方をこの決定の後に最終にすると書く（計画の段の読み）。Claude の案は、#2270 の現状表に `reauth_required` を入れ、#2273 で一緒に決める。
- 監査の理由の語と外向きのコードが同じ綴りのままでよいか。`D-2026-11-30-5` の (3)(d) は監査のラベルを公開のコードと重ならない値にする方針だが、`login/finish` の文脈の決定で、ここに当たるかは未判定。
- 状態コードを本体が持ち続けるか、組込み先に渡すか（`D-2026-12-03-20` の置き場の予定。今の行が有効）。
- `SessionInvalid`・`Unavailable` の値と `WindowInvalid` の外向きの種類（鮮度の記録の 8 章の未決のまま）。
- 決定の後に 2 章を直す作業の追跡先。`TASK-209`（#2858・#2859）と読めるが、`SESS-45` の値の差し替えは明記されていない（Claude の読み）。`TODO` の追跡先は `TASK-34` のままにする。

## 7. 検証（2026-12-26）

- `git grep` で `reauth_required`・`REAUTH_REQUIRED_`・`TASK-34`・`status()`/`code()` の呼び出しを調べ、2 章・3 章と照合した。
- 4 章の spec の箇所は、`04-behavior/` を `reauth_required` の語で探した範囲である。`403` だけで引く記述は探していない。`05-tasks.md`・`spec.md` などの追随する文書は挙げていない。
- `make check` は、レビュー前の版で終了コード 0。4 章の追記後の再実行は 600 秒で終わらず未検証（追記後に確かめたのは、本ファイルの `editorconfig-checker` と `git diff --check` が終了コード 0 であること）。差分は `docs/records/` の 2 ファイルだけで、Rust は変えていないため `make lint`・`make test` は実行していない。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。
- `SESS-38`・`SESS-45`・`PKEY-35` のステータスと確定の範囲は変えていない（`ACPT-7`）。
