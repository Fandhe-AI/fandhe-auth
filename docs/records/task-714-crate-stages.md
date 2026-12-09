# TASK-714 crate の段階と切り出し基準の記録

2026-12-05 追記: `host-stub`（`fandhe-auth-host-stub`）は `rp-stub`（`fandhe-auth-rp-stub`）へ名前替えした（利用者の回答）。以下の記録中の旧名は、記録した時点の名前と出力のまま残していたが、2026-12-09 に、組込み先の名前を含む旧名（`host-stub`・`fandhe-auth-host-stub`・`host_facing` など）を中立の名前に置き換えた（記録の中身は変えていない）。

`TASK-714`（親 Issue #5157）の記録の置き場。根拠は `LIB-14`（crate の段階）と `LIB-15`（切り出しの基準）。
5/8（Issue #5162）の節を埋め、8/8 は見出しだけ置く。

この文書は時点の記録で、規則の正本ではない。段階の区分の正は `.claude/rules/coding-rust.md` の「workspace と crate」の表で、
ここはそれを引くだけにする。実行したコマンドと出力の事実だけを書き、判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
「検証済み」とは書かない。判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 5/8 段階 1 の crate 一覧と段階 2 を足す基準（#5162）

### 1. 目的と範囲

- 段階 1 の crate 一覧と、段階 2 を足す基準の所在を記録する（根拠 `LIB-14`・`LIB-15`）。
- 「一致」は「記録の一覧と workspace の members が同じ集合である」の意味で使う。「workspace が `LIB-14` を満たす」の意味ではない。
  `backend` と試験専用の 6 件は members に入っており、最初のリリースから除く仕組みは未決である（`Q-2026-11-20-1`）。
- 段階は〔提案〕で、`LIB-14`・`LIB-15` は検討中である。決まっているのは名前だけ（`D-2026-10-27-8`・`D-2026-10-28-1`・`D-2026-10-29-2`・`D-2026-11-20-2`）。
- 出力中の絶対パスは書かない。

### 2. 基準

- 実行時の base: `origin/main` の `41cd4cd`。
- spec の pin: `7674f48e95206d86bc98701ac9a22cb8110840da`（`docs/spec`）。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、rustc 1.100.0 (0ef1bc386 2026-11-09)。

### 3. 測り方

| 順 | コマンド | 終了コード |
|---|---|---|
| 1 | `cargo metadata --no-deps --format-version 1 --locked`（`packages[].name`） | 0 |
| 2 | `ls crates` と、ルート `Cargo.toml` の `members`・`exclude` の読み取り | 0 |
| 3 | `grep -n '^publish' crates/*/Cargo.toml` | 0 |
| 4 | 置かない名前ごとの `grep -c '"crates/<名前>"' Cargo.toml` と `ls crates \| grep -cx '<名前>'` | 0 |
| 5 | `grep -n '判定 ([1-4])' docs/interim/README.md \| grep -c 未記入` | 0 |
| 6 | `awk '/^## /{s=$0} /判定 \([1-4]\)/ && /未記入/{c[s]++} END{for(k in c) print c[k], k}' docs/interim/README.md`（節ごとの件数） | 0 |

### 4. 結果 1: workspace のメンバーの分類（12 件）

区分名は `coding-rust.md` の表に合わせる。

| crate | ディレクトリ | 区分 | 本体（`LIB-1`・`LIB-14` の 4 crate） | 最初のリリースの扱い | 根拠 |
|---|---|---|---|---|---|
| `fandhe-auth-core` | `crates/core` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-secret` | `crates/secret` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-db-tests` | `crates/db-tests` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-client` | `crates/client` | 段階 1 | はい | 含む（案） | `LIB-14` |
| `fandhe-auth-plugin-oidc` | `crates/plugin-oidc` | 段階 1（同梱の Plugin） | いいえ（別枠） | 含む（案） | `PLG-26`・`D-2026-11-20-2` |
| `fandhe-auth-backend` | `crates/backend` | 段階 2（暫定の置き場） | いいえ | 含めない扱い。除く仕組みは未決 | `D-2026-11-20-1`・`D-2026-11-20-3`・`Q-2026-11-20-1` |
| `fandhe-auth-host-stub` | `crates/host-stub` | 試験専用（`TASK-7`） | いいえ | 未決（案: 含めない。`coding-rust.md` の表による） | `coding-rust.md` の表・`Q-2026-11-20-1` |
| `fandhe-auth-console-stub` | `crates/console-stub` | 試験専用（`TASK-8`） | いいえ | 同上 | 同上 |
| `fandhe-auth-it-harness` | `crates/it-harness` | 試験専用（`TASK-10`） | いいえ | 同上 | 同上 |
| `fandhe-auth-e2e-harness` | `crates/e2e-harness` | 試験専用（`TASK-11`） | いいえ | 同上 | 同上 |
| `fandhe-auth-load-harness` | `crates/load-harness` | 試験専用（`TASK-12`） | いいえ | 同上 | 同上 |
| `fandhe-auth-trial-deps` | `crates/trial-deps` | 試験専用（`TASK-4`・#35） | いいえ | 同上 | 同上 |

- 試験専用の名前は仮称である。
- `publish` の設定（実測）: `trial-deps` だけ `publish = false`。ほかの 11 件は `publish.workspace = true` で、ルートの `[workspace.package]` の `publish = false` を継ぐので公開されない。
- `crates/trial-deps/fuzz` は `exclude` に入っており、`cargo metadata` の packages に出ない。

### 5. 結果 2: 一致の確認

| 集合 | 件数 |
|---|---|
| (a) ルート `Cargo.toml` の `members` | 12 |
| (b) `cargo metadata --no-deps` の packages（接頭辞 `fandhe-auth-` を除く） | 12 |
| (c) `crates/` 直下のディレクトリ | 12 |
| (d) 上の結果 1 の表 | 12 |

(a)〜(d) の名前の差は 0 件だった（目視で全件を照合した）。

### 6. 結果 3: 置かない crate の件数

`task-3-build-check.md` と同じ形で、members の件数とディレクトリの件数を数えた。

| 名前 | 区分 | members | ディレクトリ |
|---|---|---|---|
| `frontend`・`webauthn-wasm` | 段階 2 | 各 0 | 各 0 |
| `server`・`db-pg`・`db-fandhe`・`db-migrate` | 組込み先の担当 | 各 0 | 各 0 |
| `db-contract`・`types`・`webauthn`・`provider`・`keys` | 位置が未定 | 各 0 | 各 0 |

SAML 等の外部ログイン Plugin の crate は名前が未決のため数えられない。

### 7. 段階 2 を足す基準（`LIB-15`）と記録の所在

- 基準は `LIB-15` の (1)〜(4) で引く（本文は写さない）。公開の `.claude/rules/library-boundary.md` に短い言い換えがある。
- 判定の記録欄は `docs/interim/README.md` にある。判定 (1)〜(4) の「未記入」の件数は次のとおり。

| 節 | 未記入の件数 |
|---|---|
| backend の切り出しの記録 | 4 |
| frontend の枠 | 4 |
| db の枠 | 4 |

- 手順の所在（引くだけで、言い換えない）:
  - `README.md` の「ビルド」の約束（members・許可表・`LIB-15` の基準の記録を同じ変更で行う）
  - `.claude/rules/coding-rust.md`（表に無い crate、段階 2・組込み先の crate は作る前に利用者へ確かめる）
  - `.claude/rules/library-boundary.md`（判定の記録まで `crates/backend` に中身を足さない）
- 既存の検査: `scripts/check-crate-deps.sh` は許可表に無い member を失敗にする（fail-closed）。
  `scripts/check-crypto-primitives.sh` は分類の無い member を検査不能として止める。

### 8. 判定の欄（人が記入）

| 項目 | 判定 | 記入者 | 日付 |
|---|---|---|---|
| 記録の一覧と workspace の一致を確かめた | 未記入 | | |
| 分類（〔提案〕）の確認 | 未記入 | | |

### 9. 限界・人の確認待ち

- `Q-2026-11-20-1`（試験専用と暫定の置き場を最初のリリースのメンバーから除くか）は未決。
- 記録と workspace の自動の突き合わせは作っていない。作るかは人が決める。
- この記録は時点のもので、members を変える変更では更新が要る。

## 8/8 検査全体の結果と手順（#5165）

#5165 で記入する。
