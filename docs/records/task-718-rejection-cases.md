# TASK-718 拒否を見る契約テストの記録（#8007）

`TASK-718`（親 #5230）の記録の続き。残りの項目と提供形の記録への入口は [`t718-items.md`](./t718-items.md)。
事実と ID だけを書く。判定と「確定」への変更は人が行う（`ACPT-7`）。
表の名前とケース id は仮称で、人の確認待ち。

## 足した表

| 表 | ケース id（各 100 試行） | 根拠 |
| --- | --- | --- |
| `recovery_code::rejection_cases` | `LIFE-24/other-principal`・`THRT-25/wrong-secret` | `LIFE-24`・`THRT-25` |
| `auth_code::rejection_cases` | `OPRV-34/redirect-uri-mismatch`・`OPRV-32/pkce-mismatch`・`AUDB-30/duplicate-code-unconsumed`・`AUDB-30/duplicate-code-consumed` | `OPRV-32`・`OPRV-34`・`AUDB-30` |
| `webauthn_state::rejection_cases` | `AUDB-9/duplicate-unconsumed`・`AUDB-9/duplicate-consumed` | `AUDB-9`・`AUDB-30` |

- `suite` の 3 つの入口に結線した。trait の境界は増やしていない。`grant_suite` には結線していない。
- 拒否に数えるのは契約の doc の種類だけで、`Ok`・`Retryable`・`Unknown`・ほかの拒否は不合格。
- workspace の版は上げていない（契約テストの追加だけ）。破壊的変更の印と `CHANGELOG.md` の記載は付けた（`LIB-12`）。

## 流した実装（どれも〔仮想〕）

- 落とせることの確認: `crates/db-tests/tests/` の `recovery_code_rejection_fake.rs`・`auth_code_rejection_fake.rs`・`webauthn_state_rejection_fake.rs`（正しい模擬は全件合格、壊した模擬は期待した位置が不合格）。
- `contract_domains.rs`: 全部の操作が `Unknown` の型は全件不合格。
- `suite` の入口を通る実装: `MemoryStore`（db-tests の試験）、`minimal-host`・`third-party-host` の試験。`third-party-host` が流すのは 3 契約のうち `webauthn_state` だけ。
- 参照実装 `adapter-pg`: 3 つの `*_contract_pg` で合格し、行数も照合した。CI はこの 3 本を流さず、手元の実行が記録の根拠。

## 検証の記録

| コマンド | 結果 |
| --- | --- |
| `cargo test -p fandhe-auth-db-tests --locked` | 820 件合格・不合格 0 |
| `cargo test -p fandhe-auth-minimal-host -p fandhe-auth-third-party-host --locked` | 337 件合格・不合格 0 |
| `cargo test -p fandhe-auth-adapter-pg --locked --test auth_code_contract_pg --test recovery_code_contract_pg --test webauthn_state_contract_pg -- --ignored` | 13 件合格・不合格 0 |
| `make test` | 7097 件合格・不合格 0（Review の指摘の修正後は、db-tests・minimal-host・third-party-host の 1157 件と、残りのメンバーの 5940 件の 2 回に分けて流した） |
| `make lint`・`make build`・`make check`・`make secret-scan` | 終了コード 0 |
| `cargo semver-checks -p fandhe-auth-db-tests --baseline-rev b99fbb072 --release-type minor` | 208 検査合格・不合格 0 |
| `make lib-api` | 未検証（`cargo-public-api` が無い） |
| `suite` から表を 1 つ外す負の確認 | `suite_entries` が不合格になった（戻した） |

## 見ていない範囲（見つけた分で、全部ではない）

- 同じ値の認可コード・同じ ID の state の同時の保存。
- 提示の不一致で記録を書かないこと（`AUDB-48`）。
- `start_recovery` の経路での別の本人・秘密部の不一致。

残りの個別の Issue は未起票（起票には利用者の承認が要る）。追跡は `TASK-718`（#5230）の記録 [`t718-items.md`](./t718-items.md) からこの節を引く。
