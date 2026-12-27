# TASK-718 拒否を見る契約テストの記録（#8007）

`TASK-718`（親 #5230）の記録の続き。残りの項目と提供形の記録への入口は [`t718-items.md`](./t718-items.md)。
事実と ID だけを書く。判定と「確定」への変更は人が行う（`ACPT-7`）。
表の名前とケース id は仮称で、人の確認待ち。

## 足した表

| 表 | ケース id | 根拠 |
| --- | --- | --- |
| `recovery_code::rejection_cases`（2 件） | `LIFE-24/other-principal`・`THRT-25/wrong-secret` | `LIFE-24`・`THRT-25` |
| `recovery_flow::rejection_cases`（3 件） | `THRT-25/start-wrong-secret`・`LIFE-24/start-other-principal`・`THRT-25/start-unknown-code` | `LIFE-24`・`THRT-25` |
| `auth_code::rejection_cases`（7 件） | `OPRV-34/redirect-uri-mismatch`・`OPRV-32/pkce-mismatch`・`AUDB-30/duplicate-code-unconsumed`・`AUDB-30/duplicate-code-consumed`・`AUDB-10/replay-with-mismatch`・`OPRV-32/mismatch-expired`・`AUDB-30/duplicate-code-concurrent` | `OPRV-32`・`OPRV-34`・`AUDB-10`・`AUDB-30`・`AUDB-48` |
| `webauthn_state::rejection_cases`（3 件） | `AUDB-9/duplicate-unconsumed`・`AUDB-9/duplicate-consumed`・`AUDB-9/duplicate-concurrent` | `AUDB-9`・`AUDB-30` |

- 試行は `recovery_flow` の 3 件が各 20、ほかは各 100。同時の 2 件は 1 試行に 64 本。
- `suite` の 4 つの入口に結線した。`auth_code::rejection_cases` の境界に `AuthCodeRecordReadBack` を足した（`suite::auth_code` は元からこの境界を持つので、入口の境界は増えない）。`grant_suite` には結線していない。`recovery_flow::SUITE`（長さ 12 の対応表）には含めない（型を変えないため）。
- 拒否に数えるのは契約の doc の種類だけで、`Ok`・`Unknown`・ほかの拒否は不合格。`recovery_flow` の 3 件は種類を固定せず、存在しないコードの拒否と同じ値であることを見る。
- 同時の保存の `Retryable` は、同時のケースだけ 20 回まで順番を譲ってやり直し、超えたら不合格。
- workspace の版は上げていない（契約テストの追加だけ）。破壊的変更の印と `CHANGELOG.md` の記載は付けた（`LIB-12`）。

## 変えた条件

| 対象 | コードの状態 | 提示・操作 | 本人 | 順 | 記録 | 見るケース |
| --- | --- | --- | --- | --- | --- | --- |
| 認可コード | 未消費・期限内・セッション有効 | `redirect_uri` の省略と不一致 9 種（正規化で同じになる 3 種を含む）・PKCE の省略と不一致 | 同じ | 逐次 | 発行・失効とも 0 | `redirect-uri-mismatch`・`pkce-mismatch` |
| 認可コード | 交換の成功で消費済み | 上の不一致とクライアントの不一致の再提示 | 同じ（クライアントの不一致は別） | 逐次 | 発行 1・失効 1 | `replay-with-mismatch` |
| 認可コード | 未消費・期限切れ | 上の不一致とクライアントの不一致の提示 | 同じ（クライアントの不一致は別） | 逐次 | 発行・失効とも 0 | `mismatch-expired` |
| 認可コード | 未消費・消費済み | 同じ値の再保存 | — | 逐次 | 見ない | `duplicate-code-*` |
| 認可コード | 未保存 | 同じ値の保存 | — | 同時 | 見ない | `duplicate-code-concurrent` |
| state | 未消費・消費済み・未保存 | 同じ ID の保存 | — | 逐次・同時 | 対象外 | `duplicate-*` |
| 復旧の開始 | 未使用 | 秘密部の不一致・存在しないコード | 同じ | 逐次 | 増えない | `start-wrong-secret`・`start-unknown-code` |
| 復旧の開始 | 未使用 | 持ち主のコードを別の本人として提示 | 別 | 逐次 | 増えない | `start-other-principal` |

## 変えていない条件

| 条件 | 理由 |
| --- | --- |
| 期限の後・セッション無効の後の、消費済みの再提示の失効 | 契約の doc で未決 |
| セッション無効 × 不一致 | 拒否の種類が仮置きで、行を変えないことは `session_validity_cases` が一致する提示で見る。不一致の分は未実施 |
| 不一致で消費した後の、不一致の再提示 | 未実施。発行物が無く、失効する対象が無い |
| 不一致で消費した後の正しい再提示の記録 0 | 見ない。契約の doc に明文が無い（不一致の提示そのものの記録 0 は見る）。前の版が求めていた確認を外した。期待を緩めたのではなく、doc に無い要求を外した |
| 使用済みの復旧コードでの開始 | `recovery_flow::cases` の始め直しのケースが見る |
| 開始の拒否の同時実行 | 未実施。同じコードの同時の開始は `race_cases` が見る |

## 流した実装（どれも〔仮想〕）

- 落とせることの確認: `crates/db-tests/tests/` の `recovery_code_rejection_fake.rs`・`auth_code_rejection_fake.rs`・`webauthn_state_rejection_fake.rs`・`recovery_flow_fake.rs`（正しい模擬は全件合格、壊した模擬は期待した位置が不合格）。
  - 認可コードの変異: `NormalizesRedirect`・`RecordsOnMismatch`・`MatchesBeforeRevoke`・`RevokesOnlyForOwnerClient`・`DropsRecordOnMismatchedReplay`・`ConsumesExpiredOnMismatch`・`ReadsThenWrites`・`AlwaysRetryable`。
  - state の変異: `ReadsThenWrites`・`AlwaysRetryable`。復旧の開始の変異: `StartIgnoresSecret`・`StartIgnoresPrincipal`。
  - `ReadsThenWrites` は読みと書きの間で 1 回順番を譲るので、割り込みの順は毎回同じ。
- `contract_domains.rs`: 全部の操作が `Unknown` の型は全件不合格。
- `suite` の入口を通る実装: `MemoryStore`（`crates/minimal-host/src/memory_store/contract_suite_tests.rs` ほか同じディレクトリの試験）、`minimal-host`・`third-party-host` の試験。`third-party-host` が流すのは 3 契約のうち `webauthn_state` だけ。`MemoryStore` の `recovery_flow` は入口でなく表ごとに流す（`contract_recovery_tests.rs`。新しい表を含む）。
- 参照実装 `adapter-pg`: 4 つの `*_contract_pg`（`recovery_flow` を含む）で合格。CI はこの 4 本を流さず、手元の実行が記録の根拠。

## 検証の記録

対象は作業ツリー（HEAD `4c247df58` と、この追記の時点の未コミットの変更）。Docker の試験も同じ。

| コマンド | 結果 |
| --- | --- |
| `cargo test --locked --no-fail-fast`（db-tests・minimal-host・third-party-host・adapter-pg） | 1496 件合格・不合格 0・`#[ignore]` 288 件。この後 minimal-host に試験を 1 件足し、minimal-host を流し直して不合格 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked`（`auth_code`・`recovery_code`・`webauthn_state`・`recovery_flow` の `*_contract_pg`。`-- --ignored --test-threads=2`） | 14 件合格・不合格 0 |
| `cargo check --workspace --all-targets --locked`・対象 4 crate の clippy（`-D warnings --all-targets`）・`cargo fmt --all --check` | 終了コード 0 |
| `make db-contract`・`make secret-expose`・`make check`・editorconfig-checker | 終了コード 0 |

再監査の指摘の修正の後に、db-tests・minimal-host・adapter-pg の `cargo test`（1488 件合格・不合格 0・`#[ignore]` 288 件）、3 crate の clippy、fmt、`make secret-expose`、editorconfig-checker、`auth_code_contract_pg`（7 件合格。1 回目は試験用の DB が起動できず、流し直した）を流した。

`make test`・`make lint`・`make build`・`cargo semver-checks`・`make lib-api` は、この追記の変更の後には流していない。

### main の取り込み後の流し直し（対象 `397c14c4ada7d9ab5ac32f8963ec59fd5b598275`）

| 流したもの | 結果 |
| --- | --- |
| `make check` の 16 種・`make secret-scan`・`make secret-expose`・`make lint` | 終了コード 0（取り出しの呼び出しの総数 182） |
| `cargo test --locked --no-fail-fast`（core・db-tests・minimal-host・adapter-pg・third-party-host） | 5549 件合格・不合格 0・`#[ignore]` 290 件 |
| `recovery_code`・`recovery_flow`・`webauthn_state` の `*_contract_pg`（`--ignored --test-threads=1`） | 7 件合格・不合格 0 |
| `auth_code_contract_pg`（`--ignored`。1 件ずつ） | 7 件合格・不合格 0。その前の 2 回は 4 件・6 件が試験用 DB の起動の失敗（`StartFailed`）で落ちた。契約の判定での不合格は無い |
| `cargo semver-checks`（5 crate・`--release-type minor`・基準 `56c6dadf35fdbcb3fe4323cb10b0203ed2c24404`） | 指摘 0 件 |

## 見ていない範囲（見つけた分で、全部ではない）

- 「変えていない条件」の表の未実施の行。
- 同時の保存は 1 プロセスの 1 タスクから出す。複数プロセスにまたがる原子性（`AUDB-15`）は見ない。
- `redirect_uri` の正規化は、ホストの大小・`:443`・`/./` の 3 種だけ（パーセント符号化などは見ない）。

残りの個別の Issue は未起票（起票には利用者の承認が要る）。追跡は `TASK-718`（#5230）の記録 [`t718-items.md`](./t718-items.md) からこの節を引く。
