# TASK-684 2/8 1 つの PR に収まる例の記録

`task-684-db-crates.md` から節を原文のまま移したもの。前提と扱いは同ファイルの冒頭による。

## 2/8 1 つの PR に収まる例の確かめ（#1057）

### 1. 目的と範囲

- Issue の読み替えの節（2026-12-22 の利用者の決定）に従い、契約 trait・契約テスト・試験専用の参照実装の変更が 1 つの PR に収まる例を、
  マージ済みの PR で示し、手順を記録する。組込み先の実装と呼び出し側は対象外。
- 「手順」は、例を確かめた手順（3）と、契約を変えるときの手順（5）の両方とした（Claude の読み）。

### 2. 基準

- 実行時の base: `origin/main` の `3e3f99f6`。`gh` 2.107.0。
- spec の pin: `e28b49f5`（`docs/spec`）。この節では spec の本文を読み直さず、1/8 と Issue の ID で引いた。

### 3. 確かめた手順

`<n>` は PR 番号、`<sha>` は squash のコミット。`gh` には `-R <この repo>` を付ける。

| 順 | 対象 | コマンド | 終了コード |
|---|---|---|---|
| 1 | マージの状態 | `gh pr view <n> --json state,baseRefName,mergedAt,mergeCommit,changedFiles` | 0 |
| 2 | main に含まれること | `git merge-base --is-ancestor <sha> origin/main` | 0 |
| 3 | ファイルの一覧 | `git show --name-only --format= <sha>` と `gh api repos/<この repo>/pulls/<n>/files --paginate --jq '.[].filename'` を並べ替えて `diff` | 0（差なし） |
| 4 | 前後の出現行数 | `git grep -c <名前> <sha>^ -- <パス>` と `<sha>`（ファイルごとの行数を合計） | 前は 1（該当なし）、後は 0 |
| 5 | CI | `gh pr view <n> --json statusCheckRollup` | 0 |
| 6 | 参照実装の有無 | `git grep -nE '^impl.* [A-Za-z]+Store for \|^impl.*AuditCopyReconciler for' origin/main -- crates/adapter-pg/src` | 0 |

### 4. 例

2 件とも base は `main` で `MERGED`。`ci-complete` と `make build + make test` は `SUCCESS`。

| 層（ファイル数） | #6906（`TASK-609` 3/8、`c54f40c8`） | #6874（`TASK-615` 3/6、`abb79447`） |
|---|---|---|
| 契約 trait（`crates/core/src/`） | 3 | 2 |
| core の試験 | 5 | 2 |
| 契約テスト（`crates/db-tests/src/`） | 2 | 1 |
| 偽の実装などの試験（`crates/db-tests/tests/`） | 2 | 3 |
| 参照実装（`crates/adapter-pg/src/`） | 2 | 1 |
| 参照実装の試験（`crates/adapter-pg/tests/`） | 2 | 3 |
| 記録（`docs/records/`） | 1 | 1 |
| 合計 | 17 | 13 |

- #6906 は新しい trait `PendingAuthzStore`（操作 4 つ）を足した例。`contract::pending_authz::cases()` を
  `crates/adapter-pg/tests/pending_authz_contract_pg.rs` が `PgPendingAuthzStore` に流す。
- #6874 は、既にある `IssuanceStore` に既定の実装の無いメソッド `issued_clients_of_principal` を足した破壊的変更の例。
  `contract::issuance::cases()` を `crates/adapter-pg/tests/issuance_contract_pg.rs` が流す。

| 出現行数（親のコミット → そのコミット） | `PendingAuthzStore`（#6906） | `issued_clients_of_principal`（#6874） |
|---|---|---|
| `crates/core/src/db_contract*` | 0 → 9 | 0 → 3 |
| `crates/db-tests/src` | 0 → 7 | 0 → 3 |
| `crates/adapter-pg/src` | 0 → 9 | 0 → 1 |
| `crates/adapter-pg/tests` | 0 → 2 | 0 → 5 |

### 5. 契約を変えるときの手順

例の 2 件と今の crate の構成から読める順の記録で、新しい規則や決定ではない（Claude の整理）。

1. `crates/core/src/db_contract/` の trait を変え、core の試験を合わせる。
2. `crates/db-tests/src/contract/` に契約のケースを足し、`crates/db-tests/tests/` の偽の実装と変異の試験を合わせる。
3. `crates/adapter-pg/src/` の参照実装を合わせ、`crates/adapter-pg/tests/` の `*_contract_pg.rs` で契約のケースを流す。
    参照実装が無い領域では、この段が無いことを PR に書く。
4. `make lint`・`make build`・`make test`・`make db-contract`・`API_BASELINE_REV=<基準の rev> make api-diff`（公開 API の差分検査）を流す。
    Docker のある環境では `make it-db` も流し、流していなければ未検証と書く。
    版が基準と同じ crate の破壊的変更は `api-diff` が終了コード 1 になる（`D-2026-12-17-2`・`D-2026-12-17-3`）。版を上げる変更は人のリリース PR に限る
    （`D-2026-12-17-4` の (3)(b)）。`D-2026-12-21-1` の例外は PR #7295 に限るので、破壊的変更を含むときは版の扱いを人に伺う。 （→ 2026-12-25: 最初の公開までの意図した破壊的変更の PR は、`D-2026-12-25-4` の (3)(j) で改められた。`task-717-versioning.md` の「追記: 版を上げる手順」に従う）
5. 1〜3 を同じ PR に入れる。件名の破壊的変更の印は `.claude/rules/conventional-commits.md` の「破壊的変更」に従う。

3 つの crate は同じ workspace のメンバーで、依存の指定は `path`。参照実装のある trait に既定の実装の無いメソッドを足し、
実装側を直さなければ、workspace のビルドは通らないと読める（Claude の読み。この段では試していない）。

### 6. 判定の欄（人が記入）

| 照合 | 判定 | 記入者・日付 |
|---|---|---|
| 1 つの PR に収まる例がある | | |
| 手順の記録がある | | |

### 7. 限界と残り

- 例の 2 件の `*_contract_pg.rs` は、そのコミットで試験 1 件が `#[ignore]` 付き。流すのは `make it-db`（Docker 必須・CI 外）で、
  CI の `it-db-ci` は枠の試験だけを流す。CI の成功は、参照実装が契約のケースに合格した証拠にならない。
  #6874 の本文は `make it-db` を未検証とし、#6906 の本文には言及が無い。この段でも流していない（未検証）。
- 示したのは例で、全ての契約の変更が 1 つの PR に収まるという主張ではない。`crates/adapter-pg/src` を変えていないマージ済みの PR がある。
  - #7461・#7192 は core だけ、#6809 は core と `crates/db-tests/tests/` の 1 ファイル（ほかに規約の文書）。
  - #7163 は core と `db-tests`。対象の `IdentityLinkStore` には参照実装が無い。
- core の `db_contract` の `pub trait` 21 件のうち、手順 6 で実装が見つかったのは 17 件。無いのは `AuditCopyReconciler`・`ExternalStore`・
  `IdentityLinkStore`・`RateLimitStore`。行の先頭の `impl` だけを見る照合で、ほかの書き方やマクロは数えない。
- 参照実装は試験専用で、組込み先の実装の代わりにならない。組込み先の側は見ていない。
- 契約の変更を 1 つの PR に入れることを規約にするか、機械の検査を置くかは、この段では決めていない。
- `DPOL-37`・`DPOL-38` のステータスは変えない（`ACPT-7`・`CG-2`）。
