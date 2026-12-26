# TASK-236 重要な操作の再認証の鮮度の起点と窓の判定

対象: `TASK-236`（`SESS-38`・`SESS-45`）。1/8（#1708）の記録で、2/8〜8/8 もここへ追記する。

- 事実の整理と Claude の案で、判定ではない。判定と「確定」への変更は人が行う（`ACPT-7`）。spec の本文は写さず ID で引く。
- 基準の spec の pin は `282746f`（計画の段で原文を読んだ）。実装の段の読み直しは pin と一致しない手元の checkout で行ったため、pin の原文の確認には数えない。
- コードの記述は `origin/main` の `3bd5f72a` を読んだ時点のもの。

## 着手の伺い（未回答。決める人は利用者）

- `05-tasks.md` の `TASK-236` の扱いの行と親 #1707 に、着手する前に伺う旨がある（`D-2026-11-21-11`）。
- 伺いの元の `Q-2026-11-20-2` は `D-2026-12-09-2` の (3)(Q-01) で閉じた。`TASK-236` の着手そのものへの答えは、調べた範囲（01 の決定、#1707・#1708 のコメント。計画の段）では見つからなかった。
- 1/8 は何も決めない記録として進めた。コードに入る 2/8（#1709）の前に利用者へ確かめる。

## 1. 範囲の分け方

| 項目 | 持つ行・タスク | ステータス |
| --- | --- | --- |
| 5 操作の拒否（窓を過ぎた・起点が無い）と状態の不変 | `SESS-38`（`TASK-236`） | 確定 |
| 再認証を促す専用のエラー。セッションは失効させない | `SESS-45`（`TASK-236` 3/8） | 確定 |
| 窓 W の値と境界 | `SESS-39`（`TASK-237`） | 検討中 |
| ログインの `auth_time` を鮮度に数える | `SESS-40`（`TASK-237`） | 検討中 |
| `auth_time` の意味と更新の条件 | `SESS-13`・`PKEY-7`・`CLM-19` | 検討中 |
| エージェントの承認の窓（W と同じ 1 つの設定） | `SESS-47`（`TASK-238`） | 検討中 |

5 操作は passkey の追加・passkey の削除・復旧コードの発行・連絡先の変更・招待の発行（`SESS-38`）。`IDLK-5`・`IDLK-17` は外部 Identity の連結・解除にも passkey の再認証を求める。この 2 つは `SESS-38` の 5 操作に無いので、4/8 の配線の対象と混ぜず、別に扱いを確かめる。

`SESS-38` の確定の範囲は PoC-8 の形（再認証の時刻を別に持ち、ログインを数えない）に限る。本番の形（ログインも数える）は `SESS-40` が持ち、確定の範囲を広げて読まない。

今のコードの `SessionRecord::at_login` は `auth_time` に作成時刻を入れ、`SessionAuthentication::auth_time_ms` の契約はログインと再認証の新しい方である。このため `check_recent_auth` は `SESS-40` に近い動きをするが、`SESS-40` を満たしたことにはならない。

## 2. 起点の定義

- 起点は、passkey の UV を伴う assertion をサーバーが検証し終えた時刻（`SESS-13`・`PKEY-7`）。ログインと再認証の新しい方（`SESS-40`）。
- 作成時刻そのもの・最後の操作の時刻・絶対期限は起点にしない。ログインの直後に作成時刻と一致するのは、ログインの assertion の時刻だからである。
- 起点を動かさないもの: 失敗した再認証（`PKEY-7`・`SESS-14`）、最初の passkey の登録（`PKEY-42`・`IDLK-24`）、外部ログインの step-up（`IDLK-5`・`IDLK-17`）。
- 再認証は本人の操作で、AI・自動処理が代行する経路を作らない（`SESS-38`・`HAPR-1`・`HAPR-3`）。
- 契約の上で起点を動かす操作は `record_session_reauthentication` と `renew_session_value`（`SESS-12`）で、どちらも保存済みのスコープが `Standard` の行に限る。

## 3. 窓の判定の条件

経過 = 判定の時刻 − 起点（どちらも UTC ミリ秒。時刻は引数で受け、DB やプロセスの時計を読まない。`AUDB-16`）。

| 条件 | 結果 | 根拠 |
| --- | --- | --- |
| 0 ≤ 経過 < W | 通る（W の 1 ms 前を含む） | `SESS-38`・`SESS-39` |
| 経過 = W | 拒否 | `SESS-38` の操作が境界 W を「過ぎた」側に置く。`SESS-39` は W ちょうどを書いていない |
| 経過 > W | 拒否 | `SESS-38`・`SESS-39` |
| 起点が判定の時刻より未来 | 拒否 | 行に明文は見つからない。`check_recent_auth` と同じ厳しい側 |
| 引き算の桁あふれ | 拒否 | 同上 |
| W が 0・上限超え・無制限 | 本体が拒否する。再認証では直らないので「再認証が要る」と分ける | `SESS-39` の 2026-12-08 の追記（`D-2026-12-08-3`） |
| W が未設定（引数の `None`）・ミリ秒で表せない | 同上 | 行に明文は見つからない。同じ厳しい側（既存は `GateRefusal::WindowInvalid`） |

- W は `AuthConfig::reauth_window` を出所にする（既定 5 分。上限も 5 分で、締める側だけを受ける）。5 分は初期値で、要件の値として確かめたものではない（`SESS-39`・`D-2026-12-09-2` の (3)(V-02)）。
- 今の `check_recent_auth` は窓を呼び出し側の引数（`Option<Duration>`）で受け、`AuthConfig` とは繋がっておらず、上限を判定しない。関門で繋ぐのは 2/8 の案（Claude の案）。
- W の境界の試験は `TASK-237`。時計のずれの許容は足さない（足すと緩む側。Claude の案）。
- `check_recent_auth` を本体の窓の判定として数えることは、`docs/records/task-554-clock-offset.md` の 2026-12-24 の利用者の決定にある（`AVLB-31` の文脈。`CLM-20` に当たるかは同記録の時点で未確認）。

## 4. 起点が無い場合の扱い

共通の扱い: 通さず、状態を変えない。起点や時刻が読めないことを「窓の内」と読まない。

| 場合 | 今の契約での見え方 | 要る扱い | 拒否の種類 |
| --- | --- | --- | --- |
| 再認証していない盗まれたセッション（PoC-8 の形） | 本番の形ではログインの時刻が起点になる | W を過ぎれば拒否（`SESS-38`）。ログインから W の内に通ることは `SESS-40` の受け入れた性質で、`TASK-237` が記録する | 再認証が要る（`SESS-45`） |
| 外部ログインだけで確立（passkey 登録済みの本人） | **見分けられない** | 拒否（`IDLK-17`・`IDLK-24`） | 再認証が要る |
| 外部ログインだけで確立（passkey 未登録の本人） | **見分けられない** | 拒否。最初の登録は許可の経路だけ（`IDLK-22`〜`IDLK-24`） | 最初の登録が要る（`IDLK-24` が区別を求める） |
| 最初の passkey の登録の直後 | `auth_time` は変わらない | 再認証するまで拒否（`IDLK-24`） | 再認証が要る |
| 復旧セッション | スコープが `RecoveryPasskeyRegistration` | 拒否（`LIFE-29`）。再認証では通らず、新しいログインが要る（`SESS-12` の (6)） | 未決。今の `resolve_session` は `SessionInvalid` |
| スコープ未保存 | `scope()` が `None` | 拒否（`AUDB-49`） | 同上 |
| 未知・失効・期限切れ | 読み出しが `None` | 拒否。セッションが無効で、鮮度の問題ではない（`THRT-25`） | 認証なし |
| 保存先の失敗・成否不明 | `StoreError` | 拒否（`AUDB-28`） | 保存先の失敗 |

拒否の種類のうち ID を引いていないもの（認証なし・保存先の失敗）は Claude の案。

### 契約の欠け

- ログインの行は `auth_time` が必ず入り、`SessionAuthentication` は時刻とスコープしか持たない。確立の手段の型 `SessionOrigin` はあるが、`SessionRecord` にも読み出しにも載らず、受ける契約の操作は接続単位の失効（`revoke_sessions_by_connection`）だけである。
- このため、読む側は「UV を伴う認証が一度も無い」を表せない。外部ログインだけのセッションを同じ行の形で作ると、W の内で通りうる。
- `complete_login_session` は `pub(crate)` で、`crates/core/src` では定義と試験だけ（本番の呼び出しは無い）。今動く経路の穴ではなく、配線の前に塞ぐ点。
- 2/8 への案（Claude の案。決定ではない）: 関門は起点が「無い」を表せる形で受け、無ければ必ず拒否する。読み出しの契約に起点の有無（か確立の手段）を足す形は公開の契約の変更になりうるので、`.claude/rules/conventional-commits.md` の破壊的変更の扱いと合わせて利用者に伺う。
- 関係する追跡先: #5405（`TASK-733`）・#5411、#5535（`TASK-753` 5/6）、#5574（`TASK-759` 7/10）、#1720（`TASK-237` 4/6）。

## 5. 今ある判定（2/8 の材料）

| 場所（`crates/core/src/`） | 役割 | 2/8 での見方 |
| --- | --- | --- |
| `api_key/session_gate.rs` の `resolve_session`・`check_recent_auth` | API Key の発行・失効の門 | 共通の関門へ置き換える候補（`TODO(TASK-236)`） |
| `external_login/reauth_check.rs` の `check_step_up_result` | 外部 IdP の step-up の結果の検査 | 別物。満たしても重要な操作の再認証にならない |
| `approval_confirmation.rs`・`host_authorizer/human_approval.rs` の `recently_authenticated` | 判定の結果を `bool` で受ける | 窓の判定は持たない（`TASK-238`） |
| `auth_config.rs` の `reauth_window` | W の設定 | 値の出所 |

仮称の `ReauthGate`・`ReauthRequired` は spec の対応表の名前で、名前・置き場は人の確認待ち（`LIB-15`）。

## 6. 後の段への申し送り（決める人は利用者）

- 着手の伺い（冒頭）。
- 起点の有無を読み出しの契約でどう表すか。復旧セッション・スコープ未保存の拒否の種類。
- API Key の外向きの拒否 1 種類と、`SESS-45` の専用のエラーの食い違い（`docs/records/task-768-api-key-audit.md`。3/8）。外へ返す理由と監査の理由の分け方も 3/8 で扱う。
- `SESS-45` の状態コードとコードの文字列は PoC の値で、エラー形式の統一（`TASK-34`）の後に最終にする（8/8）。
- 鮮度の判定と操作の書き込みの間にセッションが失効する隙間（4/8）。

`SESS-13`・`SESS-38`・`SESS-39`・`SESS-40`・`SESS-45` のステータスと確定の範囲は、この記録で変えていない。

## 7. 2/8（#1709）の記録（2026-12-25 追記。上の文は記録した時点のもので、書き換えない）

- 着手と形の答えは spec の `D-2026-12-25-3` の (3)(a)〜(d)（#7856）。冒頭の「未回答」はこの決定の前の状態である。この repo の `docs/spec` の pin は動かしていない。
- 関門の場所は `crates/core/src/reauth_gate.rs`（crate 内）。`api_key/session_gate.rs` は関門への委譲と理由の写しだけにした。
- 仮の名前（人の確認待ち。`LIB-15` は未判定）: `reauth_gate`・`SessionHolder`・`ReauthGateRefusal`・`resolve_session`・`check_recent_auth`・`require_fresh`・`ActiveAuthentication`（`Verified`・`Absent`）・`SessionRecord::at_login_without_active_auth`・追加した契約テストのケース id。
- 変えた契約: `SessionAuthentication`・`SessionRecord`・`PrincipalSessionSummary`・`SessionStateSnapshot` の認証時刻を `Option<i64>` にした。`AuthCodeGrant` の時刻・トークンのクレーム・seed 用の trait は変えていない。
- 窓は今と同じく引数で受ける。`AuthConfig::reauth_window` との結線と上限は `TASK-237`（#1717）。
- 拒否の種類は変えていない。起点が無い場合は既存の「再認証が要る」、復旧とスコープ未保存は「セッションが無効」、API Key の外向きは 1 種類のまま。「最初の登録が要る」との区別（`IDLK-24`）は作っていない。

### 未決・申し送り（決める人は利用者）

- 外部ログインのトークンの `auth_time`: #5411（`TASK-733`）は確立の時刻にすることを受入条件にしている。鮮度の起点は「無い」なので、トークンのクレームの値とセッションの行の `auth_time` を分ける必要がある。行に確立の時刻を書くと関門の穴が戻る。
- 起点の無いセッションから認可コードを発行するとき、`AuthCodeGrant` に渡す時刻（`CLM-19`）。
- 復旧セッションの行の `auth_time` を「無い」に揃えるか。
- 外部ログインの完了の配線（#5535・#5574）では `Absent` を渡す。本番の呼び出しはまだ無い。
- 鮮度の判定から書き込みまでの間にセッションが失効する隙間（#1711）。

`SESS-13`・`SESS-38`・`SESS-39`・`SESS-40`・`SESS-45`・`IDLK-24` のステータスと確定の範囲は変えていない（`ACPT-7`）。

## 8. 3/8（#1710）の記録（2026-12-25 追記。上の文は記録した時点のもので、書き換えない）

- 足した仮の名前（人の確認待ち。`LIB-15` は未判定）: `reauth_gate::rejection`・`ReauthGateRejection`・`ReauthRequired`・`ReauthGateRefusal::fold`。crate 内に置き、公開 API は変えていない。

| 内部の理由（`ReauthGateRefusal`） | 外向き（`ReauthGateRejection`） |
| --- | --- |
| `ReauthRequired`（窓切れ・起点なし・起点が未来） | `ReauthRequired` |
| `SessionInvalid`（未提示・未知・失効・復旧・スコープ未保存） | `SessionInvalid` |
| `SessionStore` | `Unavailable` |
| `WindowInvalid` | `Unavailable` |

- `SessionStore`・`WindowInvalid` を `Unavailable` にまとめるのは Claude の案。再認証で直らない拒否に再認証を促さないため。
- 専用のエラーは重要な操作とエージェントの承認（`SESS-47`）で使う。閉じた一覧ではない（Claude の読み。#1710 の補足・#7892）。復旧とスコープ未保存は「セッションが無効」のまま。API Key の発行・失効は使わず、外向きは 1 種類のまま（`D-2026-12-25-3` の (3)(c)(d)・#7856）。
- 専用のエラーで認証セッションは失効させない。本番の呼び出しはまだ無い（配線は #1711）。

### 仮の値を直す箇所（8/8・#1715 の入力）

- `crates/core/src/reauth_gate/rejection.rs` の定数 `REAUTH_REQUIRED_STATUS`（403）・`REAUTH_REQUIRED_CODE`（`reauth_required`）。
- その値を照合する `crates/core/src/reauth_gate/tests.rs` の試験。
- 監査の理由コードの `reauth_required`（`api_key/audit.rs`・`host_authorizer/audit.rs`）は同じ綴りの別物で、連動して直さない。

### 未決（決める人は利用者）

- `SessionInvalid`・`Unavailable` の状態コードとコード。
- `WindowInvalid` の外向きの種類。
- 「最初の登録が要る」との区別（`IDLK-24`。4/8 の配線の前に要る）。
- 管理者の操作（`HumanApprovalRefusal::ReauthRequired`。`HOST-15`）で専用のエラーを使うか。

`SESS-38`・`SESS-45`・`SESS-47` のステータスと確定の範囲は変えていない。試験は〔モック〕で、行を満たしたことにしない（`ACPT-7`）。

## 9. 4/8（#1711）の記録（2026-12-25 追記。上の文は記録した時点のもので、書き換えない）

- 着手の伺いの答えは `D-2026-12-25-3` の (3)(a)。管理者の操作でも専用のエラーを使うことは `D-2026-12-25-5` の (3)(a)（8 章の未決の 4 つ目への答え）。この 2 つの決定は計画の段の記載によるもので、実装の段では原文を読み直していない（worktree に spec が無い）。この repo の `docs/spec` の pin は動かしていない。
- 仮の名前（人の確認待ち。`LIB-15` は未判定）: `passkey_add`・`recovery_code_reissue`・`contact_change`・`invitation_issue` と各入口・要求・誤りの型、`ContactChange`・`ContactChangeEffect`。公開 API は変えていない。

| 操作（`SESS-38`） | 入口 | 状態を変える側 |
| --- | --- | --- |
| passkey の追加 | `start_passkey_add`・`finish_passkey_add` | state の発行・消費と `register_credential` |
| passkey の削除 | `delete_passkey_with_session`（誤りの型を `Gate` に直した） | `revoke_credential_with_notice` |
| 復旧コードの発行 | `reissue_recovery_codes_with_session` | `reissue_recovery_codes` |
| 連絡先の変更 | `change_contact_with_session` | `ContactChangeEffect`（契約は無い） |
| 招待の発行 | `issue_invitation_with_session` | `AdminOperationEffect`（契約は無い） |

- finish にも関門を置くのは Claude の案（credential が増えるのは finish のため。厳しい側）。
- 招待は認可を鮮度より先に確定させ、権限の無い本人に再認証を促さない（Claude の案）。
- 走査は `crates/core/tests/important_operation_gate_scan.rs`。呼び出しの有無と順序を見るだけで、鮮度の結果の使い方は各入口の単体試験が見る。`free_text_judgement_scan` の固定の表には、port の trait 2 つと `RecoveryCodeId` を足した。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。試験は〔モック〕で、行を満たしたことにしない。`SESS-38`・`SESS-45` のステータスと確定の範囲は変えていない（`ACPT-7`）。

### 残り・申し送り（決める人は利用者）

- 鮮度の判定から書き込みまでの間にセッションが失効する隙間（7 章で #1711 に置いた）は塞いでいない。保存の契約がセッションの有効性を条件に取らず、塞ぐには公開の契約の破壊的変更が要る。追跡先の TASK・Issue は無く（7 章で置いた #1711 は本段の Issue）、追跡先と扱いは人の判断が要る。起票には利用者の承認が要る。
- passkey の追加の通知と記録が無い。`finish_passkey_add` は `register_credential` を呼ぶだけで、`passkey_added` の通知の記録（`LIFE-21`）と追加の記録（`AAUD-15`）を残さない（削除は `revoke_credential_with_notice` を使う）。本番の呼び出しは無く、本番の経路へつなぐ前に要る。追跡先は通知が `TASK-254`（#2498）、記録が `TASK-484`（#2451）と読む（Claude の読み）。公開の契約は変えていない。
- 招待の発行の入口は、人の確認の入力のうち `human_session` を固定の `true` で渡す。`resolve_session` がスコープ Standard の本人のセッションだけを通すことに拠り、資格情報の種別は型で判別できない（`TASK-457`・`TASK-781`）。
- 長すぎる窓は関門で拒否しない。`AuthConfig` の上限と入口の `window` は `TASK-237`（#1717）まで繋がらないので、本番の経路へつながない。
- 「最初の登録が要る」と「再認証が要る」の区別（`IDLK-24`・`TASK-759`）は作っていない。本番の経路へつなぐ前に要る。
- 連絡先の変更・招待の発行の保存は `TASK-253`・`TASK-560`・`TASK-245`。招待の `ResourceId` の中身は未決。
- passkey の削除は `TASK-614` まで本番へつながない。招待以外の 4 操作の拒否の監査は置いていない。
- `IDLK-5`・`IDLK-17` の外部 Identity の連結・解除は 5 操作に無く、配線していない。

## 10. 5/8（#1712）の記録（2026-12-25 追記。上の文は記録した時点のもので、書き換えない）

- 試験は `crates/core/src/reauth_gate/stale_session_tests.rs`（〔モック〕の保存先）。本番の完了の入口で作ったセッションを時間の経過で古くする。本番のコードと公開 API は変えていない。
- 入口は 5 操作の 6 つ（9 章の表。passkey の追加は start と finish）。起点はログインの完了だけと、窓の内の再認証の後の 2 通り。判定の時刻は起点 + W・起点 + W + 1・絶対期限の 1 ms 前の 3 通り（時刻と W は試験の値で、要件の値ではない）。
- 結果: 36 通りを各 100 回試し、成功 0 件、拒否は全て専用のエラーになる種類、拒否の後の状態（passkey・復旧コード・連絡先・招待・state の発行と消費・検証の呼び出し・セッションの認証の時刻とスコープ）の変化 0 件。
- 空振りの防止: 同じセッションで 1 回拒否された後、本人の再認証の後に同じ要求が成功し、入口ごとに期待した項目だけが変わる。手元で連絡先の変更の関門を一時的に外すと、2 つの試験が失敗することを確かめた（変更はコミットしていない）。
- この段で扱わないもの: 起点の無いセッションと窓の 1 ms 前の 100/100（#1713）、W の本番の値と設定の結線（`TASK-237`）、画面の誘導の材料（#1714）、状態コードと文字列の最終の値（#1715）。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。`SESS-38`・`SESS-45` のステータスと確定の範囲は変えておらず、行を満たしたことにしない（`ACPT-7`）。9 章の残りは変わらない。

## 11. 6/8（#1713）の記録（2026-12-25 追記。上の文は記録した時点のもので、書き換えない）

- 試験は `crates/core/src/reauth_gate/stale_session_tests/no_origin_tests.rs`（〔モック〕の保存先）。起点の無いセッションは本番の完了の入口に `Absent` を渡して作る。試験の補助 `run_with` を足しただけで、本番のコードと公開 API は変えていない。
- 対象は `SESS-38`・`SESS-45` と、`IDLK-24` のうち登録済みの本人の拒否だけ。「最初の登録が要る」との区別（`TASK-759`）、登録の前後の `auth_time`、外部の認証強度の設定は見ない。
- 陽性対照のうち、ログインの完了だけを起点にする側は `SESS-40`（検討中）の動きで、`SESS-38` の確定の範囲に数えない。
- 入口は 10 章の 6 つ。時刻と W は試験の値で、要件の値ではない。

| 試験 | 条件 | 結果 |
| --- | --- | --- |
| 起点の無いセッション | 判定の時刻は作成時刻・作成 + W − 1・作成 + W・作成 + W + 1・絶対期限の 1 ms 前。30 通りを各 100 回 | 成功 0 件、全件が専用のエラーになる拒否、状態の変化 0 件（同じ本人の別セッションの状態を含む） |
| 同じ本人の別セッション | 作成 + W − 1 に起点の無い側が拒否された後、起点を持つ側で同じ要求（6 通り） | 起点を持つ側だけ成功し、期待した項目だけが変わる |
| 本人の再認証の後 | 拒否の後に起点を付け、起点 + W − 1 と起点 + W で同じ要求（12 通り） | 前者は成功、後者は拒否で変化なし |
| 窓の 1 ms 前（陽性対照） | 起点はログインの完了だけと、その後の再認証の 2 通り。12 通りを各 100 回、試行ごとに模擬を作り直す | 各 100 回成功し、期待した変化も各 100 回 |

- 手元の変異（コミットしていない）。どれも `reauth_gate::stale_session_tests` の 6 件中 3 件が失敗した。
  - 起点の無い完了でも起点を書く。
  - 関門が起点の無いセッションを通す。
  - 窓の端を 1 ms 早める。
- 削除の期待は、操作中のセッションは認証の時刻とスコープを含めて変わらず、対象の passkey だけが消える形にした（`SESS-34`・検討中。`TASK-234` 4/6・#7960 を取り込んだ後の振る舞い）。本人の他のセッションの失効は、この段の試験では見ない（`passkey_delete/tests/atomicity_tests.rs` の `a_deletion_ends_every_other_session_of_the_principal` が見る。`SESS-33`）。
- #7960 を取り込んだ後に上の 3 つの変異を流し直し、失敗の件数は同じだった。削除で残すセッションを渡さない（`None`）変異（コミットしていない）では、6 件中 4 件が失敗した。
- 4 章の「盗まれたセッション」のうち、起点が無い場合をこの段が見た。ログインの時刻が起点になる場合の窓切れは 10 章が見た。
- 扱わないもの: 盗んだ値を持つ者の再認証（`SESS-14`・`TASK-220`）、`SESS-39`・`SESS-40` と窓の設定の結線（`TASK-237`）、再招待（`LIFE-40`・`TASK-263`）、実際の DB・HTTP での確認、画面の誘導の材料（#1714）、状態コードと文字列の最終の値（#1715）。
- AI の監査（`security-auditor`。2026-12-26）: この段の差分に高 0・中 0・低 5。低は直した。前からの残り 1 件（9 章の、判定から書き込みまでの隙間）は中とされ、#7965 で追う。本番の経路へつなぐ前に塞ぐ。安全の確定ではない（`CG-2`）。
- `SESS-38`・`SESS-45`・`IDLK-24` のステータスと確定の範囲は変えておらず、行を満たしたことにしない（`ACPT-7`）。9 章の残りは変わらない。

## 12. 7/8（#1714）の記録（2026-12-26 追記。上の文は記録した時点のもので、書き換えない）

下書きは Claude の案で、決定ではない。画面・経路・文言の実行は組込み先、画面での確認は `TASK-143`（`LGUI-16`）。spec の原文はこの段で読み直していない。

| 外向きの種類（`ReauthGateRejection`） | 遷移先の意味 | 根拠 |
| --- | --- | --- |
| `ReauthRequired` | 再認証の画面（`TASK-142` と同じ部品） | `SESS-45`・`LGUI-16` |
| `SessionInvalid` | 新しいログイン。再認証へ送らない | `D-2026-12-25-3` の (3)(c) |
| `Unavailable` | 再認証もログインも促さない（表示は未決） | 8 章 |

- 見分けは種類で行い、状態コードだけで見分けない。
- 使う操作は `SESS-38` の 5 操作・承認（`SESS-47`）・管理者の操作（`IRUI-21`）・本人自身の削除（`LIFE-54`）。API Key の発行・失効は誘導しない。
- 誘導しても認証セッションは失効させず、操作の対象は変えない。窓の内は誘導しない。
- 戻り先は `return_to::validate_return_to` を通した値だけ。認可の再開へは進めない（Claude の読み）。
- 拒否された要求は保存も自動の再送もせず、本人が操作し直す。承認は照会からやり直す（`SESS-47`）。
- 別の本人の passkey は受けず、別の本人のログインにしない（`LGUI-10`・`SESS-15`）。

再認証を代行させない設計:

- `ReauthRequired` は許可の証拠ではなく、画面へ渡しても関門は通らない。
- 再認証で既存のセッションの `auth_time` を進める入口は `record_passkey_reauthentication` と `reauthenticate_session`。UV を伴う検証の後にだけ呼ぶ契約で、本番の呼び出しは無い。走査の固定の表に、この 2 つと保存の契約の 2 操作を足した。
- `passkey_start::decide` は本人の操作が無ければ `Start` を返さない（conditional UI の待機は返す）。再認証の画面に当てるのは Claude の案で、結線は `TASK-142`。
- 限界: 走査は `crates/core/src` の語の出現を見るだけで、新しい行を作る経路（ログインの完了）は対象外。操作の主体が人であることは型で確かめられない（`HAPR-1`・`HAPR-3`）。

残り（決める人は利用者）:

- passkey 未登録の本人も `ReauthRequired` になり、再認証では進めない。本番の経路へつなぐ前に区別が要る（`IDLK-24`・`TASK-759`）。
- `finish_passkey_add` が窓切れのとき、開始からやり直すか。
- 8 章の未決の状態コードと 9 章の残り（#7965）。`SESS-38`・`SESS-45`・`LGUI-16` のステータスと確定の範囲は変えていない（`ACPT-7`）。

検証（2026-12-26）:

- 上の走査・`reauth_gate`・`passkey_start`・`return_to_contract` の試験と、`make check`・`make lint`・`make test` は終了コード 0（`make test` は失敗 0、無視 311）。
- 手元の変異（コミットしていない）: `contact_change.rs` に `record_passkey_reauthentication` の呼び出しを足すと、`sess_38_writes_have_no_other_call_site` が失敗した（陰性対照の試験も失敗した）。
- `security-auditor` の監査は未実施（この段の実行環境に専門のサブエージェントが無い）。安全の確定ではない（`CG-2`）。

## 13. 8/8（#1715）の記録（2026-12-26 追記。上の文は記録した時点のもので、書き換えない）

- `403`・`reauth_required` は最終ではなく、エラー形式の統一（`TASK-34`・#2273）は未了。
- 直す箇所の一覧と未決は、同じ場所の `error-format-diff` の記録（`TASK-236`）が持つ（8 章の一覧を補う）。
- 最終にする判断は利用者が行う。ステータスと確定の範囲は変えていない（`ACPT-7`）。

## 14. #7965（#7990）の記録（2026-12-26 追記。上の文は記録した時点のもので、書き換えない）

9 章の残り（鮮度の判定と書き込みの間にセッションが失効する隙間）と、同じ章の「`finish_passkey_add` は `register_credential` を呼ぶだけ」の記述への追記。

- この変更で、passkey の追加の隙間を塞いだ。`finish_passkey_add` は `register_additional_credential` を呼び、操作中のセッションが今も有効であること（`ActingSessionCondition`）を書き込みと同じ 1 操作の条件にする（`SESS-38`・`AUDB-2`・`D-2026-12-26-1` の (3)(l)）。
- 同じ操作は、本人が登録済み（`Enrolled`）であることも条件にする。未登録・記録なしは、セッションの条件の不成立と同じ 1 種類の拒否で、credential も登録状態も変えない。この操作から登録状態を進める処理は外した。`register_credential` と許可の消費は変えていない。
- 登録済みの条件は `IDLK-17`（`IDLK-21` の (a)(b)）に合わせて厳しくする向きの Claude の案で、`D-2026-12-26-1` の (3)(l) の決定には無い。判定は利用者が行う。
- メモリ実装と PostgreSQL の参照実装（試験専用）にそろえた。契約テストの追加の表は 5 件になり、値を入れ替えた旧いセッション ID の拒否と未登録の本人の拒否を含む。

残り（決める人は利用者）:

- 塞いだのは passkey の追加だけで、他の 4 操作の隙間の扱いはこの段で確かめていない。
- `start_passkey_add` は登録状態を見ず、未登録の本人にも state を発行する（finish で拒否する）。「最初の登録が要る」の区別は作っていない（`TASK-759`）。
- 本番の呼び出しは無い。通知と記録（`TASK-254`・`TASK-484`）は 9 章のまま。

検証（2026-12-26）:

- `cargo test --locked -p fandhe-auth-core -p fandhe-auth-db-tests -p fandhe-auth-minimal-host -p fandhe-auth-adapter-pg -p fandhe-auth-load-harness --no-fail-fast`: 終了コード 0（成功 5501、失敗 0、無視 283）。
- `cargo test --locked -p fandhe-auth-adapter-pg --test <名前> -- --ignored --test-threads=1`: `credential_additional_pg`（2 件）・`enrollment_contract_pg`（1 件）・`credential_lifecycle_pg`（4 件）とも終了コード 0。
- `make lint`・`make secret-expose`・`make secret-impl`・`make crate-deps`・`make crypto-scan`・`make db-contract`・`make audit-ids`・`make check`: いずれも終了コード 0。
- 手元の変異（コミットしていない）: メモリ実装の登録済みの条件を外すと追加の表の 1 件が落ちた。PostgreSQL の保存の文から `e.enrolled` を外すと追加の表の 1 件と `enrollment_no_revert_scan`（R5）が落ちた。偽の実装では条件を省く陰性対照を試験に持つ。
- `security-auditor` の監査はこの修正の後には流していない。安全の確定ではない（`CG-2`）。
