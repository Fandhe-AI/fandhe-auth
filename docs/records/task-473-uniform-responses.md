# TASK-473 失敗の応答の統一の記録

TASK-473 の 10 段で共有する記録。段ごとに節を足す。

## 1/10 `invite/start` の失敗の応答（#1346）

根拠は `THRT-25`（関連: `LIFE-4`・`LIFE-13`・`HOST-26`）と `D-2026-12-31-3` の (3)(b)(i)(iv)。本番の振る舞いと公開 API は変えていない。
足したのは `crates/core/tests/invitation_start.rs` の試験と、`invitation.rs` のコメントの直しだけである。

### 受入基準と試験

| 基準 | 試験 |
| --- | --- |
| 使用済みと不明を区別できず、401・`invite_invalid` の 1 種類 | `invalid_invitations_share_one_response` |
| 上限の後は招待の状態によらず、429・`rate_limited` の 1 種類 | `limited_attempts_share_one_response` |
| 陽性対照（模型がハンドルの状態を反映する） | `usable_invitation_reflects_handle_state` |
| 陰性対照（状態で本文が変わる写し方を検出する） | `state_dependent_mapping_is_detected` |

前段が拒否のときに照会しないことと `admit` が 1 回であることは、crate 内の `verify_tests.rs` の
`denied_attempt_never_starts_and_never_looks_up`・`each_attempt_asks_exactly_once` が見る。

### 応答の写し方（試験の中の組込み先の模型）

出力の実行は組込み先の担当で、本体は状態コード・本文を持たない（`LIB-1`）。

| 本体の結果 | 模型の応答 |
| --- | --- |
| 成功・ハンドル未使用 | 200 |
| 成功・ハンドル使用済み | 409 `handle_taken`（有効な招待を持つ者にだけ見える。`LIFE-13`） |
| `Invalid`・前段が拒否した | 429 `rate_limited` |
| `Invalid` | 401 `invite_invalid` |
| それ以外の失敗 | 503・本文空 |

失敗の応答がハンドルの状態で変わらないことは、模型が成功の後にだけハンドルの状態を読む作りによる。

### 確かめ（2026-12-31）

本番の `invitation.rs` を 1 か所ずつ書き換えて `cargo test -p fandhe-auth-core --test invitation_start --locked` を流し、毎回戻した（コミットしていない）。

| 書き換え | 結果 |
| --- | --- |
| `check_value_reason` の `admit` を形の検査の後へ移す | 終了コード 101。`limited_attempts_share_one_response` が失敗 |
| `decide_reason` の `Consumed` を `Ok(())` にする | 終了コード 101。`invalid_invitations_share_one_response` ほか 3 件が失敗 |

実行した確認は次のとおりで、いずれも終了コード 0。

- `cargo test -p fandhe-auth-core --test invitation_start --locked`（13 件成功）
- `cargo test -p fandhe-auth-core --lib invitation --locked`（131 件成功、1 件 ignored）
- `invitation_registration_paths`・`uniform_failure_wording_scan`・`attempt_gate_scan` の試験、`cargo test -p fandhe-auth-core --doc --locked`
- `cargo fmt --all -- --check`・`make lint`・`make check`
- `make test`（8401 件成功、失敗 0、448 件は ignored で流していない）

### 言えないこと

- 〔仮想〕の試験で、実際の HTTP は見ていない。`THRT-25` を満たした・確定にしたという記録ではない（`ACPT-7`）。
- 試行の制限の行（`THRT-3`・`THRT-9` など）は有効なままで、満たしたとは書かない。
- 本物の回数制限と組み合わせた確かめは後になる。
- 時間の差は見ていない（#1354）。
- 保存先の障害（`LookupFailed`）の応答は見ていない。模型の 503・本文空は仮の値で、どの試験も通らない。
  本体の結果が `LookupFailed` になることは、crate 内の `lookup_failure_never_starts` が見る。
- `THRT-25` の 2026-12-07 の付記（`D-2026-12-07-3` の (5)(e)）: 移管した行に委ねた回数・上限の値は、本体の試験では確かめない（#1345 の 2026-12-31 のコメント。番号 357）。
  利用者の指示「今後の確認は推奨で進めてください」により推奨で進めたもので、個別の答えではない。最後に利用者が確認する。

### 未決（ここでは決めない）

- 前段の拒否を公開の型で区別するか、上限超過でない拒否（接続不可など）をどの応答にするか
  （`task-815-attempt-gate.md` の伺い）。試験の模型は「前段の拒否 = 上限超過」だけを扱う。
- login・recovery の統一は #1347・#1348、4 つの API をまとめた試験と時間の差の記録は #1354。

## 2/10 `login/start` と `login/finish` の失敗の応答（#1347）

根拠は `THRT-25`（関連: `PKEY-33`・`PKEY-36` の 2026-11-30 の追記、`D-2026-11-30-5`）、`D-2026-12-11-1` の (3)(問2)、
`D-2026-12-31-3` の (3)(b)。本番の振る舞いと公開 API は変えていない。
足したのは `crates/core/src/passkey_state/login_response_tests.rs`（対象が crate 内のため `src` の試験 module）と、
`login.rs` の module doc の 1 行である。試験 module の追加に合わせ、`registration_finish_no_external_notice` の
`passkey_state.rs` の `cfg(test)` の数を 9 から 10 に直した（2 か所。本番コードの件数は変わらない）。

### 受入基準と試験

| 基準 | 試験 |
| --- | --- |
| `login/finish` の失敗が `login_failed` の 1 種類 | `thrt25_login_finish_failures_share_one_response` |
| 登録済みと未登録で本文・状態コードの差が 0 件（`login/finish` の模型） | `thrt25_registered_and_unregistered_responses_do_not_differ` |
| 陽性対照（有効な state と検証の成功だけが 200。期限の 1ms 前を含む） | `valid_login_is_the_only_success` |
| 陰性対照（理由で本文を分ける写し方を検出する。未登録だけ本文が変わる写し方は、検証の失敗の組で登録済みとの差になる） | `reason_dependent_mapping_is_detected` |

拒否される入力は 9 種類（正規形でない ID・保存されていない ID・消費済み・期限ちょうど・期限の 1ms 後・
登録／再認証／追加登録の state・検証の失敗）で、登録済みと未登録に各 100 件を送る。

### 失敗の出どころと外への扱い

| 出どころ | 本体の結果 | 模型の応答 |
| --- | --- | --- |
| state の形の不正・不明・消費済み・期限切れ | `Rejected(CeremonyStateInvalid)` | 401 `login_failed` |
| 種類違いの state | `Rejected(StateKindMismatch)` | 401 `login_failed` |
| 検証の失敗・未登録のハンドル | `AssertionInvalid`・`UnknownHandle`（作る本番コードは無い。試験の代役） | 401 `login_failed` |
| 保存先の誤り（`Unknown` を含む） | `Store(_)` | 503・本文空（拒否に畳まない。`AUDB-28`） |
| 内部の不整合 | `Internal` | 500・本文空 |

`login/start` の側で今ある失敗は `issue_state` の `IssueStateError` で、サーバー側の失敗だけであり、ハンドルの有無を運ばない。
本文の形と 5xx の値は仮で、5xx の 2 つは失敗の入力が混ざったことを検出するために分けた値である。

### 確かめ（2027-01-01）

本番のコードを 1 か所ずつ書き換えて `cargo test -p fandhe-auth-core --lib passkey_state::login_response_tests --locked` を流し、
毎回戻した（コミットしていない）。

| 書き換え | 結果 |
| --- | --- |
| `login.rs` の state 不正の腕を `Internal` にする | 終了コード 101。2 件失敗（500 が混ざる） |
| `login.rs` の種類違いの腕を `Internal` にする | 終了コード 101。2 件失敗（500 が混ざる） |
| `login.rs` で `Reauth` も受理する | 終了コード 101。3 件失敗（200 が混ざる） |
| `consume.rs` の `Rejection::Expired` の腕を外す | 終了コード 101。2 件失敗（503 が混ざる） |

実行した確認は次のとおりで、いずれも終了コード 0。

- `cargo test -p fandhe-auth-core --lib passkey_state --locked`・`--lib uniform_failure`
- `uniform_failure_wording_scan`・`free_text_judgement_scan`・`registration_finish_no_external_notice`・`important_operation_gate_scan` の試験、`cargo test -p fandhe-auth-core --doc --locked`
- `cargo fmt --all -- --check`・`make lint`・`make check`・`make secret-scan`
- `make test`（8460 件成功、失敗 0、457 件は ignored で流していない）

### 言えないこと

- 〔仮想〕の試験で、実際の HTTP は見ていない。`THRT-25` を満たした・確定にしたという記録ではない（`ACPT-7`）。
- `login/start`・`login/finish` の入口は core に無い（`TASK-193`。#1782・#1783）。実物の応答は見ていない。
- 登録済みと未登録の差が 0 件なのは、`StateBinding::Login` が本人を持たず、`fold()` がハンドルを受けない作りによる。
  入口での観察ではない。
- `login/start` は、`login_failed` を返す経路がまだ無い。開始の応答の同形は #1349、入口は #1782 で確かめる。
- 上限の後の 429 は、ログインの検証に前段の口の呼び出しが無いので試験していない（#1783）。
- `THRT-3`・`THRT-9` などの制限の行は有効なままで、満たしたとは書かない。
- 移管した回数・上限の値は本体の試験で確かめない（1/10 の「言えないこと」と同じ扱い。番号 357 は推奨で進めたもので、
  最後に利用者が確認する）。
- 時間の差は見ていない（#1354）。
- 模型を通る理由は 5 つのうち 4 つで、`PasskeyCancelled` は通らない（作る本番コードが無い）。理由が増えたときに気付くのは、この試験ではなく
  `fold()` の網羅の `match` と `uniform_failure` の全列挙子の試験である。
- 登録済みと未登録は同じ作りの state を使い、差が出うる入力は検証の失敗だけである。未登録のハンドルに作る偽の state の中身が原因で
  `InvalidBody`・`Internal`（500）に分かれないことは見ていない（#1349・#1782）。
- 保存先の障害（`Store`）と内部の不整合（`Internal`）の応答は見ていない。503・500 の腕は、失敗の混入を見つけるためだけにある。

### 未決（ここでは決めない）

- 本文の形とコード表（`PKEY-34`・`PKEY-35`）、上限超過でない前段の拒否の応答（`task-815-attempt-gate.md` の伺い）。

## 3/10 `recovery/start` の失敗の応答（#1348）

根拠は `THRT-25`（関連: `LIFE-62`・`LIFE-63`・`HOST-26`・`SECR-23`・`AUDB-28`）と `D-2026-12-31-3` の (3)(b)。本番の振る舞いと公開 API は変えていない。
足したのは `crates/core/src/recovery_code_redeem/tests/response_tests.rs`（対象が `pub(crate)` のため `src` の試験 module）と、
`recovery_code_redeem.rs` の module doc の 1 行である。

### 受入基準と試験

| 基準 | 試験 |
| --- | --- |
| 復旧の開始の失敗が `recovery_failed` の 1 種類 | `thrt25_recovery_start_failures_share_one_response`・`thrt25_losing_the_use_of_one_code_gives_the_same_response`・`thrt25_every_store_rejection_gives_the_same_response` |
| 登録済みと未登録で本文・状態コードの差が 0 件 | `thrt25_registered_and_unregistered_responses_do_not_differ` |
| 上限の後はコードによらず 429・`rate_limited` の 1 種類で、保存先に触れない | `thrt25_limited_attempts_share_one_response` |
| 照会の障害の間の差は登録の有無で出ない | `thrt25_lookup_failure_does_not_depend_on_registration` |
| 陽性対照（正しいコードと正しい印だけが 200） | `valid_codes_are_the_only_success` |
| 陰性対照（理由で本文を分ける写し方、未登録だけ本文が変わる写し方を検出する） | `reason_dependent_mapping_is_detected` |

拒否される入力は 9 種類（形の不正・発行していないコード・使用済み・失効済み・別の本人の未使用のコード・
確認の印の本人違い／要求違い／期限切れ／残り時間の超過）で、登録済みと未登録に各 100 件を送る。

### 失敗の出どころと外への扱い

| 出どころ | 本体の結果 | 模型の応答 |
| --- | --- | --- |
| 段 1・段 2 の拒否 | `Refused(_)` | 401 `recovery_failed` |
| 前段の拒否 | `NotAdmitted` | 429 `rate_limited` |
| 照会・開始の失敗 | `Lookup(_)`・`Start(_)` | 503・本文空（拒否に畳まない。`AUDB-28`） |
| 復旧セッションの期限の不正 | `InvalidExpiry` | 500・本文空（呼び出し側の設定の誤り） |

段 1 の成功には応答を割り当てず、段 2 まで通した結果だけを写した。本文の形と 5xx の値は仮である。

### 確かめ（2027-01-01）

`recovery_code_redeem.rs` を 1 か所ずつ書き換えて `cargo test -p fandhe-auth-core --lib recovery_code_redeem --locked` を流し、
毎回戻した（コミットしていない）。失敗した試験のうち、この段で足したものを挙げる。

| 書き換え | 結果 |
| --- | --- |
| 形の不正を `Lookup(StoreError::Unknown)` にする | 終了コード 101。5 件失敗（うち `thrt25_recovery_start_failures_share_one_response`・`thrt25_lookup_failure_does_not_depend_on_registration`・`reason_dependent_mapping_is_detected`） |
| 開始の `Rejected` の腕を `Start(e)` にする | 終了コード 101。4 件失敗（うち `thrt25_losing_the_use_of_one_code_gives_the_same_response`） |
| 確認の印の期限切れの条件を外す | 終了コード 101。4 件失敗（うち `thrt25_recovery_start_failures_share_one_response`・`thrt25_registered_and_unregistered_responses_do_not_differ`・`reason_dependent_mapping_is_detected`） |
| 本人の有無の判定を照会の前へ移す | 終了コード 101。2 件失敗（うち `thrt25_lookup_failure_does_not_depend_on_registration`） |
| `admit` を形の解析の後へ移す | 終了コード 101。1 件失敗（`thrt25_limited_attempts_share_one_response`） |

実行した確認は次のとおりで、いずれも終了コード 0。

- `cargo test -p fandhe-auth-core --lib recovery_code_redeem --locked`（40 件成功）・`--lib uniform_failure`
- `important_operation_gate_scan`・`recovery_means_scan`・`attempt_gate_scan`・`uniform_failure_wording_scan`・`free_text_judgement_scan`・`recovery_screen_scan`・`registration_finish_no_external_notice` の試験、`cargo test -p fandhe-auth-core --doc --locked`
- `cargo fmt --all -- --check`・`make lint`・`make check`・`make secret-scan`
- `make test`（8516 件成功、失敗 0、459 件は ignored で流していない）

### 言えないこと

- 〔仮想〕〔モック〕の試験で、実際の HTTP は見ていない。`THRT-25`・`LIFE-62`・`LIFE-63` を満たした・確定にしたという記録ではない（`ACPT-7`）。
- `recovery/start` の入口は core に無い（#1745・#6340・#5810）。確認コードの印を作る本番の口も無い。
- 最初の要求の応答（復旧コードの正誤で分けないこと。`LIFE-63`）は見ていない。#1745・#6340 に残る。
- 前段の拒否は上限超過だけを扱う。
- 未登録の側では、正しい形のコードは段 1 で `UnknownHandle` になり、確認の印の 4 つの入力が段 2 に届くのは登録済みの側だけである。
  差が 0 件なのは `fold()` がハンドルを受けない作りによるもので、入口での観察ではない。
- 模型の 500（`InvalidExpiry`）の腕は、書き換えていないコードではどの試験も通らない。失敗の混入を見つけるためだけにある。
- 未登録のときに口の実装が同じ上限を掛けることは組込み先の義務で、この試験では見えない。
- `THRT-3`・`THRT-9` などの制限の行は有効なままで、満たしたとは書かない。
- 移管した回数・上限の値は本体の試験で確かめない（1/10 の「言えないこと」と同じ扱い。番号 357 は推奨で進めたもので、
  最後に利用者が確認する）。
- 停止中・削除済みの本人の拒否（#2331）は見ていない。
- 時間の差と 4 つの API のまとめは #1354。

### 未決（ここでは決めない）

- 上限超過でない前段の拒否の応答（`task-815-attempt-gate.md` の伺い）と、上限の後の表示を一様な失敗と同じ型に含めるか（`UISF-33`）。
