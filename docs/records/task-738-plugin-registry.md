# TASK-738 Plugin の登録と分岐の走査: 使い方と確認結果の記録

## 位置づけ

- 対象: `TASK-738` の 1/8〜8/8（#5422〜#5429）。行は `PLG-23`・`PLG-25`。記述子の検査は `PLG-24`・`PLG-37`。
- base: `ebae7b4`（下の結果の表はこの base で流した記録）。その後 base が `d543344` に進み、結果 1 の先頭の行（core の 4 つの結合試験）だけ `d543344` 上で再実行し、件数が同じ（12・12・11・7 passed / 0 failed）ことを確かめた。ほかの行は再実行していない。spec の pin: `9d9f12c`。実行日: 2026-12-14。`cargo 1.100.0`・`rustc 1.100.0`。
- 事実の記録で、判定・「確定」への変更は人が行う（`ACPT-7`）。`PLG-23`・`PLG-24`・`PLG-25` は検討中のまま。
- 試験の合格は〔仮想〕〔モック〕の範囲で、満たしたとは書かない（CG-2）。型・module・試験の名前は全て仮称（`D-2026-11-21-9` の (4)(n)）。
- Plugin の信頼の範囲（`PLG-22`）は `docs/records/task-737-plugin-scope.md` と README の「外部ログイン Plugin の信頼の範囲」を引き、ここには重ねて書かない。
  登録の成功は、監査・契約テストへの合格を意味しない。

## 使い方

### 組込み先

1. 起動処理で `PluginRegistry::new()` を作り、各 Plugin の `PluginDescriptor::new(id, method, contract_version, capabilities)`（出所は方式から決まる。明示は `new_with_subject_source`。登録は方式と subject の出所の組も検査する。`TASK-732` 3/8）を `register(&mut self)` で明示的に登録する（`crates/core/src/plugin_registry.rs`）。
2. 登録の後は `&PluginRegistry` で渡す。共有の参照からは登録できず、`compile_fail` の doctest で固定されている。
3. 誤り `PluginRegisterError` は 4 種別: 識別子の重複・契約の版を受けない・方式を今は登録できない（SAML は暫定で拒否。`D-2026-12-02-4`）・subject の出所を受けない。拒否されても登録済みの集合は変わらない。
4. 本体は Plugin を探さず、動的にロードせず、自動でも登録しない。契約テストに合格していない Plugin を本番に登録しないのは組込み先の責務（`PLG-22`）。
5. 接続の解決は `ConnectionLookup` の後に登録簿の `contains`・`descriptor` を引く。未登録の Plugin の接続は開始で拒否される（#6591）。有効化の側の拒否はまだ無い（`TASK-743`）。（→ 2026-12-29: 接続の解決は `ConnectionRegistry::connection`。`ConnectionLookup` は削除した）

### Plugin の作者

- 記述子に方式（閉じた列挙）・契約の版（`PluginContractVersion::CURRENT` と major が同じで minor が以下）・能力（今は列挙子 0）・subject の出所（`SubjectSource`。`new_with_subject_source` で明示、`new` は方式から決める）を入れる。自己申告で検査を省く欄は無い（`PLG-43`）。

### 3 種類目以降を足す人

- 本体の crate（core・secret・db-tests・client）を変えずに足せる。個別の IdP 名で分岐を書かない。方式の列挙による分岐は数えない（`PLG-41`）。
- 例は `crates/plugin-oidc/tests/support/mod.rs` の模擬 Plugin（置き場は暫定）。
  - 2026-12-24 の追記: 例は `crates/core/tests/support/mod.rs` へ移した（#7793）。

### 試験・走査を流す人

- 下の「結果 1」のコマンドで流す。`no_idp_branch_scan` は core の結合試験で `make test` に含まれる。
- 走査が落ちたら、名前を直して解く。外す口（許可リスト・環境変数・feature）は置かない（`DPOL-30`〜`DPOL-32`）。期待・語の一覧を減らして通さず、緩める変更は人に伺う。
- 出力に home のパスが含まれうるので、記録・PR・Issue に生で貼らない。

## 変えるときの手順

- 方式を足す: `register` の網羅の `match`・`plugin_registry.rs` の試験の `expected`・`ALL`（手書きで、漏れは型で検知されない）を合わせて直す。
- 出所を足す: `subject_source_allowed`・試験の `expected_source`・`ALL_SOURCES`（手書きで、漏れは型で検知されない）を合わせて直す。方式を足すときも `subject_source_allowed` の組を決める。
- 契約の版を上げる: `CURRENT` と、`TASK-717` の版の対応の記録を直す。
  - 2026-12-17 の追記: 対応の記録は `crates/core/plugin-contract-versions.md`、検査は `crates/core/tests/plugin_contract_version_table.rs`（`TASK-717` 5/8・#5217）。行は末尾に足す。
- 能力の欄を足す: `TASK-745` の受け持ち（subject の出所は `TASK-732` 3/8 で足した）で、`PLG-24` の期待を緩めない。
- IdP の語を足す: `no_idp_branch_scan.rs` の `IDP_WORDS` と、各語が各形で検知される試験を合わせて直す。

## 結果 1: 全体の確かめ

生の出力は貼らず、件数だけを記録する。

| コマンド | 終了コード | passed / failed / ignored |
|---|---|---|
| `cargo test -p fandhe-auth-core --locked --test plugin_registry --test plugin_descriptor_check --test plugin_registry_negative --test no_idp_branch_scan` | 0 | 11・12・7・12 / 0 / 0 |
| `cargo test -p fandhe-auth-core --lib --locked plugin_registry` | 0 | 3 / 0 / 0 |
| `cargo test -p fandhe-auth-core --doc --locked plugin_registry` | 0 | 1 と 5（結果が 2 行出た）/ 0 / 0 |
| `cargo test -p fandhe-auth-plugin-oidc --locked --test mock_third_plugin --test third_plugin_no_core_branch` | 0 | 2・5 / 0 / 0 |
| `cargo test -p fandhe-auth-core --lib --locked external_login` | 0 | 105 / 0 / 0 |
| `make build` | 0 | - |
| `make lint` | 0 | - |
| `make test` | 0 | 1636 / 0 / 17（129 の結果行の合計） |

2026-12-24 の追記: `--test mock_third_plugin --test third_plugin_no_core_branch` の行は記録した時点のコマンド。今の package は `fandhe-auth-core`（#7793）。

`make check`・`make secret-scan` の結果は PR の本文に記す（この文書の追加後に流す）。

## 結果 2: `PLG-25` の本体のパスの変更

- 3 種類目の模擬 Plugin は e349020（#6602）、本体に分岐が要らないことの試験は 8458bce（#6617）。
- `git show --stat e349020 8458bce -- crates/core/src crates/secret crates/db-tests crates/client` の出力は空で、本体の src の変更は 0 行。
- `Cargo.lock` と `crates/plugin-oidc` の dev-dependencies が変わったのは、試験専用の辺を足したため。8458bce の件名の scope は `core` だが、変えたのは `crates/plugin-oidc/tests/` だけ。
- 7/8 の走査（#6621）は本体の `tests/` への追加で、本体の src の変更でも 3 種類目を足す変更でもない。

## 結果 3: `PLG-23` の動的ロード系の crate（一度だけの確認）

- `cargo tree -p <crate> -e normal,build --locked` を core・secret・db-tests・client で流し、`libloading`・`dlopen`・`dlopen2`・`inventory`・`linkme`・`ctor` の一致は 4 crate とも 0 件。
- 一度だけの確認で、常に効く検査ではない。`scripts/check-lib-deps.sh` の禁止の表にこれらは無い。ソースの探索や URL からの取得を走査するものも無い。

## 受け入れ条件との対応

| 条件 | 根拠 |
|---|---|
| 使い方の文書がある | 「使い方」「変えるときの手順」 |
| `cargo test` が通る | 結果 1 |
| 結果の出力を記録している | 結果 1〜3（件数と終了コード。生の出力は貼らない） |

## 限界・残り

- `PLG-23`: 有効化の経路の拒否は `TASK-743`。`RegisteredConnection::new` が公開の間は、接続が登録済みである保証が無い（`TASK-743`）。動的ロード系の crate・探索の恒常の検査が無い。（→ 2026-12-29: `RegisteredConnection` は削除し、開始は登録簿だけから引く。有効化だけの関数は置かない〔`D-2026-12-29-1` の (3)(r)〕。検査は `load` の時点で、後から Plugin の登録簿が変わる場合は開始のときに確かめる）
- `PLG-24`: 必須の能力は `TASK-745`、subject の出所は `TASK-732` 3/8 で実装済み（提供元ごとの項目の対応は未決）、接続の方式との一致は `TASK-743`、版の対応の記録は `TASK-717`。
- `PLG-25`: 3 種類目を契約テストに掛けることは `PLG-36` の契約テスト待ち。開始から完了までの流れは #5391・`TASK-714` の後。Plugin の trait は未決。
- 走査は発見的で、一覧に無い名前・`concat!` やマクロで組む名前・エスケープで書いた名前は見えない。人のレビュー（`TASK-83`）の代わりにならない。
- この Issue を閉じても上の残りは解消しない。追跡は親 #5421。

## 人が決めること（推奨は付けない）

- 登録簿を起動後に凍結する型が要るか（#5421。選択肢は今のまま・`freeze(self)`・実行時のフラグ）。
- 「3 種類目」の読み（別の `PluginId` の Plugin の種類と読んだ）と、模擬 Plugin の置き場（`plugin-oidc/tests/` か `minimal-host`）。
  - 2026-12-24 の追記: 模擬 Plugin の置き場は `crates/core/tests/` になった（#7793）。
- IdP の語の一覧と、試験用の名前のファイルの規約。
- SAML を拒否する暫定（`D-2026-12-02-4`）・`CURRENT = 1.0`・登録順の保持・`PluginId` を正規化しないこと。
- 型・module・試験の名前。
- 動的ロード系の crate を `check-lib-deps.sh` の禁止の表に足すか。

## 判定の欄

人が記入する。AI は未記入のまま残す。

| 項目 | 判定 |
|---|---|
| 使い方の文書 | 未記入 |
| 結果の扱い | 未記入 |
| 残りの扱い | 未記入 |

## 追記 2026-12-24 模擬 Plugin と試験の置き場（#7793）

上の `crates/plugin-oidc/tests/`（`support/mod.rs`・`mock_third_plugin`・`third_plugin_no_core_branch`）は記録した時点の置き場。利用者の決定（`D-2026-12-24-9` の (3)(g)。#7793）で
`crates/core/tests/` へ移した。今の流し方は `cargo test -p fandhe-auth-core --locked --test mock_third_plugin --test third_plugin_no_core_branch`。
`PLG-25` の変更 0 行は、core について本番のコード（`src` と `Cargo.toml`）だけで数える（利用者の決定。`D-2026-12-24-10`）。`tests/` は数えない。「結果 2」と「3 種類目以降を足す人」の「本体の crate を変えずに」は、記録した時点の置き場での文。
