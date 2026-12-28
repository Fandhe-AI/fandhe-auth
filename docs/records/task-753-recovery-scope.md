# TASK-753 残り: 復旧のスコープを後から付けられなくする記録（#8115）

禁止することは利用者の決定（spec の `D-2026-12-27-3` の (3)(f)）。型で塞ぐ形と、`standard`・`SessionRecoveryScopeSeed` という名前は Claude の案で、人の確認待ち。`task-753-login-methods.md` の 3/6〜6/6 の「残り」の記述は記録した時点のもの。

## 期待と、型・ケース・試験・走査の対応

| 期待 | 受け持ち |
| --- | --- |
| 復旧のスコープを持つ `SessionScopeAssignment` を作れない（`IDLK-16`・`LIFE-29`） | 型（欄にスコープが無い）、`session_auth.rs` の `compile_fail` の例 2 件、`scope_assignment_cannot_carry_the_recovery_scope_idlk16` |
| 本番の core はスコープを後から付けない | 走査 S3。数える語を `SessionScopeAssignment::` に広げた |
| 通常の行と復旧の行を、後の保存が上書きしない | `AUDB-49/scope-once-not-widened`・`AUDB-49/reauth-concurrent` |
| `start_recovery` が作った復旧セッションを、通常のスコープの保存で広げられない（`AUDB-49`・`LIFE-29`） | `IDLK-16/started-recovery-scope-not-widened`（表 `started_session_scope_cases`。`suite::recovery_flow` も流し、境界に `SessionStore` を足した） |
| 保存の値の型に、復旧のスコープとスコープの欄を足し戻せない | 走査 S5（`idlk_16_scope_assignment_type_holds_no_recovery_scope` と自己試験） |
| 試験の準備の口が何もしないとき、拒否のケースが合格にならない | 口の後に `session_authentication` で読み返す。変異 `SeedDoesNothing` |

## 2 ケースの前後

| ケース | 前 | 後 |
| --- | --- | --- |
| `AUDB-49/scope-once-not-widened` | 未保存の行に復旧を保存し、通常・復旧の再保存を拒否 | 復旧の行は準備の口で置き、通常の保存を拒否して値が残る。通常の行は 2 回目の保存を拒否 |
| `AUDB-49/reauth-concurrent` | 未保存の行へ 2 つの値を同時に保存し、勝った値が残る | 未保存の行へ同時に保存して成功 1 件。復旧の行へ同時に保存して全て拒否し値が残る |

失った確かめ: 異なる値の同時の保存で、勝った値が残ること（異なる値の保存を型で作れないので表せない）。

## 変異（一時的に入れて戻した）

| 変異 | 不合格になった試験 |
| --- | --- |
| `scope()` が復旧を返す | `scope_assignment_cannot_carry_the_recovery_scope_idlk16`・`scope_is_unset_until_assigned_then_saved_life29` |
| core の本番部に `standard` の呼び出しを足す | 走査の `idlk_16_no_production_code_assigns_a_session_scope`・`scanner_detects_injected_violations` |
| メモリ実装が既存のスコープを上書きする | `AUDB-49/scope-once-not-widened`・`AUDB-49/reauth-concurrent`、`life_29_scope_is_assigned_once_and_only_to_a_live_session` |
| 偽の実装が拒否を返しながら上書きする・準備の口が何もしない | 上の 2 ケース（`session_reauth_fake.rs` に常設） |

## 監査の指摘の後の追加

準備の口はスコープの列を直接書くので、`start_recovery` が復旧の印を別の列に書き、`assign_session_scope` がスコープの列の空だけを見る保存先を、上の 2 ケースは落とさなかった。`start_recovery` が作った行を使うケースを 1 件足した。

| 偽の実装（`recovery_flow_fake.rs` に常設） | 結果 |
| --- | --- |
| 上の形（`RecoveryMarkBesideScope`） | 追加のケースだけが不合格。復旧の手順の他の表は合格 |
| 拒否を返しながら通常のスコープを書く（`RejectsButWidens`） | 追加のケースが読み返しで不合格 |
| 正しい偽の実装 | 合格 |

型の走査 S5 は `session_auth.rs` の型の定義と impl を字面で見る。別の型や別の操作で復旧を運ぶ変更は見えない（人のレビューで見る）。試験の準備の分岐 2 か所は、想定外のスコープで `panic!` するようにした。

## 流した確認

| コマンド | 結果 |
| --- | --- |
| `make build`・`make test`・`make lint` | 終了コード 0（`make test` は 7460 passed・0 failed・363 ignored） |
| `make check` の各走査（時間の上限で分けて実行）・`make db-contract`・`make sql-embed`・`make secret-scan`・`make secret-expose` | 終了コード 0 |
| 手元の PostgreSQL の `--ignored` の試験（`adapter-pg` の、準備と構築を変えた 18 対象。版を上げる前） | 失敗 0 |
| `cargo semver-checks`（版を上げる前。base `77d09fa1f`。`core`・`db-tests`・`secret`・`client`・`plugin-oidc`） | `core` の `SessionScopeAssignment::new` の削除 1 件だけ |
| 版を上げた後、`main` の `382ea3425` に載せ替えて流し直し（`cargo semver-checks -p fandhe-auth-core`・`cargo test --workspace --locked`・`make lint`） | 差分は同じ 1 件だけ。試験は 7465 passed・0 failed・364 ignored、lint は終了コード 0 |
| `main` の `18cbdaea7`（#8124・#8127 を含む）を取り込み、取り込んだ試験の呼び出し 1 件を `standard` に直して流し直し（取り込み後の `d5746364d`） | `cargo test --workspace --locked`（コードは同じで、`CHANGELOG.md` の衝突の解消前に実行）は 7474 passed・0 failed・365 ignored、`make lint`・`make db-contract`・`make secret-scan` は終了コード 0、PostgreSQL の `--ignored` は、`adapter-pg` の準備・構築を変えた対象と、`revocation_notice_pg`、共通の準備の部品か `assign_session_scope` を参照する対象で失敗 0（`adapter-pg` の全対象は時間の上限で流し切っていない） |
| `cargo semver-checks --release-type minor`（同じ head `d5746364d`、base `18cbdaea7`。`core`・`db-tests`・`secret`・`client`・`plugin-oidc`） | `core` の `SessionScopeAssignment::new` の削除 1 件だけ |
| `make api-diff` | 未検証（`cargo-public-api` が無く終了コード 2。署名の変化は未確認） |
| 監査の指摘の直しの後（`b2cb81959` への未コミットの変更）。`core`・`db-tests`・`minimal-host` の `cargo test --locked` | 5473 passed・0 failed・6 ignored |
| 同じ状態の `cargo fmt --all --check`・4 crate の clippy（`-D warnings`）・`make check`・`make secret-scan`・`make secret-expose` | 終了コード 0 |
| 同じ状態の PostgreSQL の `--ignored`（`recovery_flow_contract_pg` ほか 10 対象） | 59 passed・0 failed |
| `main` の `26dad48e877093fa722b31d3f009e72ea79d93c4`（#8118 を含む）を取り込んだ版（head `95a07fcab989b56c71be8857a00f40749d4262ac`）。`cargo test --workspace --locked`・`make lint`・`make check` の中身・`make secret-scan`・`make secret-expose` | 7533 passed・0 failed・365 ignored、ほかは終了コード 0 |
| 同じ版の PostgreSQL の `--ignored`（8 対象・39 件） | 失敗 0。`invitation_contract_pg` は最初の 1 回で 7 件のうち 1 件が落ち（出力を残しておらず、どの試験かと原因は不明）、続く 6 回は全て通った |
| 同じ版の `cargo semver-checks --release-type minor`（base `26dad48e877093fa722b31d3f009e72ea79d93c4`、head `95a07fcab989b56c71be8857a00f40749d4262ac`。`core`・`db-tests`・`secret`・`client`・`plugin-oidc`） | `core` の `SessionScopeAssignment::new` の削除 1 件だけで、意図した変更。`c086e36e` までの変更はコメントと記録だけ |
| `main` の `f7b56037f0636a637c42fe3ef743a2b0b1607141`（#8133・#8134 を含む）を取り込んだ版（head `9ebf891497e9f185c3fb1872cb19c8bd1e5457a3`）。`cargo test --workspace --locked`・`make lint`・`make check` の中身・`make secret-scan`・`make secret-expose` | 7539 passed・0 failed・374 ignored、ほかは終了コード 0 |
| 同じ版の PostgreSQL の `--ignored`（9 対象・48 件。#8133 の `session_own_revoke_race_pg`・`session_own_revoke_deadlock_pg` を含む） | 失敗 0 |
| 同じ版の `cargo semver-checks --release-type minor`（base `f7b56037f0636a637c42fe3ef743a2b0b1607141`、head `9ebf891497e9f185c3fb1872cb19c8bd1e5457a3`。上と同じ 5 crate） | `core` の `SessionScopeAssignment::new` の削除 1 件だけで、意図した変更。この後の変更はこの記録だけ。いまの head の結果は PR #8130 の本文に置く（記録は自分の head を書けない） |

版は `0.0.10` から `0.0.11` に上げた（`task-717-version-bump.md`）。db-tests の境界の追加は差分検査が数えないので、`CHANGELOG.md` に手で書いた。

## 走査の表の追加

`free_text_judgement_scan.rs`（`HAPR-9`）の型の分類表 `EXTERNAL` に `SessionRecoveryScopeSeed`（文字列を運ばない trait）を 1 行足した。共通の準備の関数の名前が判定の語（`recover`）を含み、総称の境界が解けないと検査不能になるため。ほかの行と規則は変えていない。

## 残る限界

- 準備の口は db-tests の trait と試験の中の実装だけで、本番の crate には足していない。
- 保存先が自分の DB でスコープを直接書き換えることは、型では防げない。
- セキュリティ監査は AI の一次監査を 4 回流した。1 回目は以前からの中 1・この PR の低 4 で、直した。2 回目（取り込み後の `7283a934`）は高 0・中 0・低 2 で、文を直した。3 回目（`main` の `26dad48e` の取り込みの分）は指摘 0 件。4 回目（`f7b56037` の取り込みの分）は高 0・中 0・低 1 で、この記録の文を直した。安全の確定ではない（`CG-2`）。人のセキュリティレビューは `TASK-83`。
- `IDLK-16`・`LIFE-29`・`LIFE-62` のステータスは変えていない（`ACPT-7`）。合格は〔モック〕と手元の PostgreSQL の試験の範囲で、確定の根拠にしない。
