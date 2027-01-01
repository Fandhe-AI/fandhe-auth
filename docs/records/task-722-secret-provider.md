# TASK-722 秘密の提供のポート `SecretProvider` の使い方・確認結果の記録

## 位置づけ

- 対象: `TASK-722`（#5253）の 1/8〜8/8。行は `HOST-3`〜`HOST-6`（関連: `HOST-24`・`HOST-25`・`PLG-20`・`LIB-7`・`LIB-13`・`DPOL-1`）。
- base: `fa25478c`。spec の pin: `09d2bfa4d161b2d82420658d1116a418ca07e9a9`。
- 優先度とステータス（作業の計画の段で上の pin で確かめた値。この記録を書いた作業ツリーには spec が無く、引き直していない）: `HOST-3`・`HOST-4`・`HOST-5`・`HOST-24` は Must・検討中、`HOST-6`・`HOST-25` は Should・検討中。
- 全ての行は検討中のまま。この文書は「確定」への変更でも、規則 1 の確認の記録でもない（`ACPT-7`）。型・module の名前と置き場は仮称。

## 段ごとの対応

| 段 | issue | PR | 内容 |
|---|---|---|---|
| 1/8 | #5254 | #6285 | 契約と秘密の入れ物 |
| 2/8 | #5255 | #7621 | 失敗の種別 |
| 3/8 | #5256 | #7641 | 失敗の拒否 |
| 4/8 | #5257 | #7657 | 代替アダプター |
| 5/8 | #5258 | #7694 | 回転 |
| 6/8 | #5259 | #7721 | ログと記録の検査 |
| 7/8 | #5260 | #7725 | 契約テストと変異 |
| 8/8 | #5261 | この記録の PR | 使い方の文書と全体の確認 |

成果物の置き場:

- ポートの契約と誤りの型: `crates/core/src/secret_provider.rs`
- 本体の取得の関数（`pub(crate)`）: `crates/core/src/external_login/connection_secrets.rs`
- 代替アダプター（試験専用）: `crates/core/src/secret_provider/fake.rs`
- 契約テストと変異（試験専用）: `crates/core/src/secret_provider/contract_tests.rs`
- 本体の扱いの試験: `crates/core/src/external_login/connection_secrets_tests.rs`
- ログと記録の検査: `crates/core/src/external_login/connection_secrets_secrecy_tests.rs`
- 回転中の流れの試験: `crates/core/src/external_login/connection_secrets_rotation_tests.rs`

## 使い方（組込み先向け）

### 実装する

`SecretProvider` を実装する。通る例は `crates/core/src/secret_provider.rs` の module doc（doctest）、crate の外の例は `crates/minimal-host/src/ports.rs` の `StubSecrets`（試験専用。本番に使わない）。

実装側の義務は trait の doc が正である。要点は次のとおり。

- 要求された接続の秘密だけを返し、入れ物には要求と同じ接続 ID を入れる。
- 未知・無効の接続や空の秘密を `Ok` にしない。
- 期限を自分で持ち、超えたら `SecretError::Timeout` を返す。本体はタイマーも期限の数値も持たない。
- panic で失敗を表さない。`Send + Sync` を満たし、戻りの future は `Send`。

### 失敗の写し方

| 組込み先で起きたこと | 返す種別 |
|---|---|
| 欠落。存在しない・無効化された接続 ID（これらの接続 ID をここに写すのは〔提案〕） | `Missing` |
| 保管先に接続できない・途中で切れた | `Unavailable` |
| 期限切れ・応答なし（応答なしをここにまとめるのは Claude の読みで、決定ではない） | `Timeout` |
| 保管先が権限なしとして拒んだ | `PermissionDenied` |

保管先の誤りの文字列・パス・名前は捨てる。`SecretError` は種別だけを持つ。組込み先のログ・監査にも、秘密の名前・保管先のパス・保管先の誤りの本文・秘密の値を残さない。

### 本体の扱い

下の表は、crate 内（`pub(crate)`）の `external_login` の `connection_secrets` の関数と試験の振る舞いである。開始・完了の入口には未結線で、組込み先から今観測できるものではない。

| 組込み先の返り値 | 開始 | 完了 |
|---|---|---|
| `Ok`（接続 ID がバイト列で一致し、秘密が空でない） | 次へ進む。得た秘密はその場で破棄する | その時点の秘密を使う |
| `Err`（4 種別）・空の秘密・別の接続 ID の入れ物 | 拒否。状態を保存しない | 拒否。`state` は消費済みなので流れはやり直し |
| 応答なし | `Pending` のままで成功しない | 同じ |

- 「状態を保存しない」は、開始の確かめを状態の保存より前に呼ぶという約束で、型では縛っていない。
- 外向きの誤りは種別を区別しない（`HOST-5`・`THRT-25`）。

2026-12-24 追記（#7776。上の文は記録した時点のもので、書き換えない）:

- 開始の順序は型で縛った。`require_secrets_for_begin` の成功が返す印 `BeginSecretsVerified` が無いと `store_flow_state` を呼べない。固定 → 秘密の確かめ → 保存の順は `external_login/start.rs` の `start_external_login`（仮称。`pub(crate)`）が持つ。
  - 2026-12-28 追記（#7788。上の順は記録した時点のもの）: 今の段の順は `t739-start-wiring.md`。
- 型で縛れない残り: `FlowStateStore::put` は crate 内から直接呼べる。本番の呼び出し元が `store_flow_state` だけであることは字句の走査（`start_tests` の `host5_only_the_checked_path_reaches_put`）で見る。別名の取り込み・マクロは見ない。契約の形は `TASK-793`。
- 入口は crate の外に公開しておらず、本番の呼び出し元は無い（公開は #5295、完了の側の結線は #7168）。
- 足した試験（`external_login::start_tests`）: `plg3_start_stores_once_after_asking_the_pinned_connection`・`host5_rejected_pin_asks_no_secret_and_stores_nothing`・`host5_no_response_keeps_start_pending_and_stores_nothing`・`thrt25_store_failures_look_like_other_rejections`・`host25_start_future_is_send_with_non_sync_pin_ports`・`secr11_begin_proof_debug_is_fixed`・`host5_only_the_checked_path_reaches_put`。`connection_secrets_tests` の開始の試験は `start_external_login` を通る。
- これらは〔モック〕の範囲で、`HOST-5` を満たした根拠にも「確定」にもならない（`ACPT-7`）。

### 回転（`HOST-6`）

- 秘密の更新の実行と、旧い秘密を IdP がいつまで受けるかは組込み先の担当で、本体は数値を持たない。
- 更新した後の呼び出しには更新後の秘密を返す。更新中に得られなければ `Err` を返す。
- 本体は開始と完了のたびに引き直し、旧い秘密を保持せず、旧い値へ戻さない。
- 更新の前に始まった呼び出しは、その値のまま終わってよい。

### 秘密の扱い

- 値の取り出しは `SecretString::expose` だけ。取り出した値をログ・誤り・監査に出さない（`SECR-16`・`SECR-23`）。
- Plugin に `SecretProvider` を渡さない（`PLG-20`・`HOST-21` の追記）。

## 鍵の材料の口

このポートが持つのは接続の秘密の口だけである。鍵の材料（署名鍵・`sub` の導出の鍵・HMAC の鍵・KEK）の扱いは次のとおり。

- 決まったこと（`D-2026-12-19-6` の (3)(a)。利用者の決定）: 用途ごとに処理を頼む口に分け、鍵そのものを返す汎用の口は作らない。置き場は今の core のまま。
- 変わらないこと（同 (4)(b)、`D-2026-11-21-8`）: 接続の秘密の口とは別にし、Plugin には渡さない。
- 未決（同 (5)(a)）: 口の名前・引数、用途の一覧、DPoP の nonce の鍵の口を処理を頼む形に改めるか、「応答なし」と時間切れを 1 つの種別にするか。

(3)(a) の内容と DPoP の nonce の鍵の口の未決は #5253 の 2026-12-19 の追記でも確かめた。項の番号と、(4)(b)・(5)(a) のほかの中身は、この作業ツリーでは spec を引き直していない。
この TASK では鍵の材料の口を足さず、`crates/core/src/dpop/nonce_key.rs` も変えていない。

## 行と試験の対応

試験名は `cargo test … -- --list` の出力の実名（module の path は末尾だけを書く）。

| 行 | 本体で確かめたこと | 残り |
|---|---|---|
| `HOST-3` | `secret_provider::tests` の `host3_returns_only_requested_connection`・`host3_unknown_connection_is_err`、`fake::tests` の `host3_each_connection_gets_only_its_own_secret`・`host3_unregistered_and_empty_are_missing`、`contract_tests` の `host3_implementations_return_only_the_requested_connection`、`crates/minimal-host/tests/ports.rs` の `lib7_host3_secrets_only_for_registered_connection`。本体側で無効の接続なら完了の前にポートを呼ばないことは、`connection_secrets_tests` の `host5_provider_is_not_called_when_an_earlier_check_fails` が見ている | 「公開 API に保管全体への参照を渡す型が 0 件」を公開 API の全体で数える専用の走査は見当たらない（`make plugin-args` は Plugin の trait の引数だけを見る）。鍵の材料の口。無効化された接続 ID の要求が誤りになることは、ポートの試験（`contract_tests`・`fake`）に無い（見ているのは未登録・未知の ID） |
| `HOST-4` | `secret_provider::tests` の `host4_debug_is_fixed`、module doc の `compile_fail`（`Display` なし）、`connection_secrets_secrecy_tests` の `host4_secr18_container_output_is_clean_over_100_trials`、同 module の `ConnectionSecrets` が `serde::Serialize` を持たない静的な確認。`ConnectionSecrets` は型の一覧（`docs/rules/secret-values/type-list.md`）に載っている | 一覧に無い秘密の型の追加を CI で失敗させること（`SECR-32`）。該当の検査は `scripts/`・`Makefile`・`.github/workflows/` に見当たらない。`tracing`・`log` の経路と実環境のログ・ダンプ |
| `HOST-5` | `secret_provider::tests` の `host5_secret_error_kind_reaches_caller`・`host5_secret_error_display_and_debug_are_fixed`・`host5_secret_error_carries_no_value_or_source`、`fake::tests` の `host5_every_failure_reaches_caller`・`host5_failure_stays_on_its_connection`、`connection_secrets_tests` の `host5_every_failure_rejects_begin_and_stores_nothing`・`host5_every_failure_rejects_completion`・`host5_unresolved_provider_never_succeeds`・`host5_thrt25_rejections_look_the_same_outside`・`host5_other_connection_continues_and_failure_is_not_remembered`、`contract_tests` の `host5_host24_implementations_report_failures`、`connection_secrets_secrecy_tests` の `host5_secr23_host_log_of_secret_flows_is_clean` | passkey のログインと既存のセッションが続くことは、ここの試験では確かめていない（確かめたのは別の接続の継続）。監査の記録に秘密の名前・保管先の情報・値が出ないことは試験していない（試験は模擬のログ `HostLog` だけで、本体は未結線で監査のイベントを出さない） |
| `HOST-6` | `fake::tests` の `host6_replace_changes_only_later_calls_of_that_connection`・`host6_call_made_before_replace_keeps_previous_value`、`connection_secrets_rotation_tests` の `host6_` で始まる 8 件（更新の前後の開始と完了、取得の回数、保持の走査）、`contract_tests` の `host6_implementations_follow_rotation` | 保持 0 件は字句の走査で、実行時のメモリは見ない。型名を書かず型推論で受ける呼び出し元は見ない |
| `HOST-24` | `contract_tests` の `host24_every_mutant_is_detected_with_its_violations`・`host5_host24_implementations_report_failures`、`fake::tests` の `host24_no_response_stays_pending` | 組込み先が流せる形（`TASK-718`） |
| `HOST-25` | `secret_provider::tests` の `host25_future_is_send`、`fake::tests` の `host25_send_sync`、`connection_secrets_tests` の `host25_futures_are_send`、`contract_tests` の `host25_implementations_do_not_mix_connections` | 全ポートの並行の試験（`TASK-727`） |

## まだできないこと・限界・残り

- 開始・完了の入口に結線していない。`fetch_connection_secrets` と 2 つの呼び手は `pub(crate)` で、本番の呼び出し元が無い（#7168・#5294・#5295）。
- 契約テストと代替アダプターは `cfg(test)` で、組込み先は流せない。提供形は `TASK-718`（#5234）、束ねは `TASK-727`（#5304）、全ポートの並行の試験は `TASK-727`（#5307）。
- `HostDeps` と `dyn` の取り方は `TASK-714`。
- #5255 の受け入れ条件は `HOST-4` を引くが、失敗の種別を持つ行は `HOST-5`（`D-2026-12-19-6` の (4)(c)。記録者の読み。この作業ツリーでは引き直していない）。
- 7/8 の PR（#7725）は security-auditor の監査を未実施と書いている。
- 試験は〔モック〕〔仮想〕で、行を満たした根拠にも「確定」にもならず、人のレビュー（`TASK-83`）の代わりにならない（`ACPT-7`・`CG-2`）。

## 人が決めること

- 型・module の名前と置き場。
- `SecretError` の種別の集合（応答なしを分けるかを含む）。
- 存在しない・無効化された接続 ID の写し方。
- 鍵の材料の口の残り。
- `TASK-722` の完了の判定。

## 検証の記録

作業ツリーで新しく流した結果。rustc 1.100.0・cargo 1.100.0。

| コマンド | 終了コード | 結果 |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --lib secret_provider` | 0 | 24 passed・0 failed・0 ignored |
| `cargo test -p fandhe-auth-core --locked --lib connection_secrets` | 0 | 28 passed・0 failed・0 ignored |
| `cargo test -p fandhe-auth-core --locked --doc secret_provider` | 0 | 7 passed・0 failed・0 ignored |
| `cargo test -p fandhe-auth-minimal-host --locked` | 0 | 119 passed・0 failed・0 ignored |
| `make build` | 0 | 成功 |
| `make lint` | 0 | 成功 |
| `make test`（`cargo test --workspace --locked`） | 0 | 377 件の `test result` の合計で 5771 passed・0 failed・259 ignored |
| `make check` | 0 | 成功 |
| `make secret-scan` | 0 | 0 件 |

`make check` と `make secret-scan` は、この表を書いた後にも流し直して終了コード 0 を確かめた。

## 判定

（人が記入する。）

## 2026-12-27 追記（#5234）

- `HOST-24` の残りの 1 点目（2026-12-24 の監査の指摘）: 本体の契約テストは、応答なしが `SecretError::Timeout` で解決しない実装を不合格にする形に直した。待ち続ける変異と、期限を持たない `FakeSecretProvider` の応答しない動きを検知する側に置いた。有限回の poll での判定で、実時間の打ち切りは確かめていない。
- ほかの 2026-12-24 の指摘: poll の時点で保管を読む陽性対照を足し、対象の panic は違反として返す（中身は持たない）。
- 組込み先が流す形は `fandhe-auth-db-tests` の `secret_provider`（`t718-port-suite.md`）。

2026-12-31 追記（#1300）: DPoP の nonce の鍵の口は、計算を頼む形の `NonceMacPort`（`dpop/nonce_mac.rs`）に替わった（`docs/records/task-429-dpop-nonce.md`）。上の文は記録した時点のもので、書き換えない。
