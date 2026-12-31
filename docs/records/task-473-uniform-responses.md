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
