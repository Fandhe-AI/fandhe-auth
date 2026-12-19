# TASK-673 licenses・sources の記録

`TASK-673`（親 Issue #353）の記録の置き場。根拠は `DPOL-22`〜`DPOL-25`（このファイルの今の節は `DPOL-23`・`DPOL-22` の LGPL の例外）。
4/6〜6/6（Issue #357〜#359）の節は、各段で後から追記する。

この文書は実行したコマンドと出力の事実だけを書く。判定・「確定」への変更・例外の承認は人が行う（`ACPT-7`）。
判定の欄は空けてある。spec の本文は転記せず ID で引く。

## 2/6 OR と AND の式の扱い（#355）

### 1. 目的と範囲

- 1/6（#354・PR #7131）で入った `[licenses]` の許可リストに対し、`OR` の式は許可済みの選択肢が 1 つあれば通り、`AND` の式は全ての項が許可済みのときだけ通ることを、実行した結果で示す（`DPOL-23`）。
- 記録だけの段で、`deny.toml`・`Cargo.toml`・`Cargo.lock`・スクリプト・Makefile・CI は変えない。常設の検査と CI への結線は `TASK-680` の範囲。

### 2. 基準

- base: `origin/main` の `4572456c`。`deny.toml` の blob hash: `f3ae1bbfe7a740c7f7b56fca65ff178dd3614d74`。`Cargo.lock` の blob hash: `43c17f024427b6a1ebfffba60625b7ee479f4a17`。`crates/trial-deps/fuzz/Cargo.lock` の blob hash: `579049c1ae090c0cb225efa397c68ea4d39b8da0`。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、cargo-deny 0.19.8。取得日: 2026-12-19。

### 3. 構成と手順

使い捨ての構成は `mktemp -d` で repo の外（`<tmp>`）に作る。構成ごとに違うのは `name` と `license` だけ。GPL 等を宣言する manifest は repo に置かない。

```toml
[package]
name = "<構成名>"
version = "0.1.0"
edition = "2024"
publish = false
license = "<式>"

[workspace]
```

`src/main.rs` は `fn main() {}`。各構成で `cargo generate-lockfile --offline` を流し、構成のディレクトリで次を実行した（`--config` を省くと repo の設定が読まれない）。

```text
cargo deny --locked --offline --format json check --config <worktree>/deny.toml licenses
```

読み方は終了コードだけにせず、JSON の `type` が `diagnostic`・`severity` が `error`・`code` が `rejected` の件数と、`graphs[].Krate.name` で見た。summary の `errors` と件数は全て一致した。

実の依存は次を実行した（設定は repo の `deny.toml` のまま。コピーは `<tmp>` に置いた）。

- repo のルートで同じコマンド。
- `deny.toml` のコピーから `"Apache-2.0",` の 1 行だけを外したもの（`diff` で 1 行の差を確認。`"Apache-2.0 WITH LLVM-exception"` は残した）で同じ検査。
- `crates/trial-deps/fuzz` で、設定をそのままに同じ検査。
- コピーの `[licenses]` に `include-dev = true` を足したもの、それから `Apache-2.0` を外したもので同じ検査。
- `cargo tree --locked --offline --workspace --all-features --target all -e normal,build -i aws-lc-sys` と、`-e normal,build,dev` の逆引き。

### 4. 結果

使い捨ての構成（判定の列は空）:

| 構成 | 式 | 終了コード | `rejected` | 判定 |
|---|---|---|---|---|
| single-ok | `MIT` | 0 | 0 | |
| single-ng | `GPL-3.0-only` | 4 | 1 | |
| or-one | `GPL-3.0-only OR MIT` | 0 | 0 | |
| or-one-rev | `MIT OR GPL-3.0-only` | 0 | 0 | |
| or-none | `GPL-3.0-only OR AGPL-3.0-only` | 4 | 1 | |
| and-all | `MIT AND ISC` | 0 | 0 | |
| and-part | `MIT AND GPL-3.0-only` | 4 | 1 | |
| and-part-rev | `GPL-3.0-only AND MIT` | 4 | 1 | |
| and-none | `GPL-3.0-only AND AGPL-3.0-only` | 4 | 1 | |
| nest-ok | `(MIT OR GPL-3.0-only) AND ISC` | 0 | 0 | |
| nest-ng | `(MIT OR ISC) AND GPL-3.0-only` | 4 | 1 | |
| prec-ok | `MIT OR GPL-3.0-only AND AGPL-3.0-only` | 0 | 0 | |
| with-ok | `Apache-2.0 WITH LLVM-exception` | 0 | 0 | |

`prec-ok` は `AND` が `OR` より強く結合する読みのときだけ通る式。

実の依存（判定の列は空）:

| 実行 | 終了コード | error | `rejected` | 判定 |
|---|---|---|---|---|
| repo の設定のまま（warning 2 は `license-not-encountered`） | 0 | 0 | なし | |
| `Apache-2.0` を外したコピー | 4 | 1 | `ring` 0.17.14（`Apache-2.0 AND ISC`） | |
| `crates/trial-deps/fuzz`（設定のまま） | 4 | 1 | `libfuzzer-sys` 0.4.13（`(MIT OR Apache-2.0) AND NCSA`。`NCSA` が許可外） | |
| `include-dev = true` のコピー | 0 | 0 | なし | |
| `include-dev = true` で `Apache-2.0` を外したコピー | 4 | 3 | `aws-lc-sys` 0.47.0・`dunce` 1.0.5・`ring` 0.17.14 | |

- `cargo metadata` の `license` の式の種類は、`OR` を含む 152・単独 50・`AND` を含む 6。`AND` を含む crate は `aws-lc-rs`・`aws-lc-sys`・`ring`・`unicode-ident`・`unicode-normalization`・`unicode-properties`。
- `Apache-2.0` を外したコピーで、`Apache-2.0 OR MIT` の形の crate は通り、`ring`（`AND`）だけが落ちた。同じ項を外して `OR` は通り `AND` は落ちる。
- 通過の件数（summary の `helps`）は、素の実行で 169、`include-dev = true` で 204。
- 逆引き: `-e normal,build` の `aws-lc-sys` は `nothing to print`。`-e normal,build,dev` では `aws-lc-rs` → `jsonwebtoken`（`[dev-dependencies]`）の経路で届く。

### 5. 読み（書き手の読み。判定ではない）

- 使い捨ての構成は、`OR` は許可済みの選択肢が 1 つあれば通り（順序によらない）、`AND` は 1 項でも許可外なら `rejected` になる向きだった。括弧と優先順位も同じ向きだった。
- 実の依存でも、同じ項を外したとき `OR` は通り `AND` は落ちた。

### 6. 限界

- cargo-deny の licenses の検査は、既定では dev-dependencies だけで届く crate を見ない。`aws-lc-sys`・`dunce` は dev だけで届くため、素の実行ではその式は評価されていない。`include-dev = true` の結果は一時コピーでの参考で、`deny.toml` には入れていない。
- cargo-deny は 1 版だけで見た。
- 式は各 crate が宣言したもの。ライセンス本文の照合の正しさは見ていない。使い捨ての構成は root の package の式で見ている。
- 参考結果である（CI への結線は `TASK-680`）。`DPOL-23` を満たした・確定したとは書かない。`DPOL-22`・`DPOL-24`・`DPOL-25` はこの段では未評価。

### 7. 未決・人が決めること

- `[licenses]` に `include-dev = true` を入れるか（入れないと dev だけの crate は検査の外。#359 の 6/6 に関わる）。
- `NCSA` を許可リスト全体に足すか crate 限りの例外にするか（`TASK-668` の未決。`crates/trial-deps/fuzz` の失敗は直していない）。

## 3/6 LGPL の限定的な例外（#356）

### 1. 目的と範囲

- `deny.toml` の `[licenses]` に `[[licenses.exceptions]]` を 1 件足した（`crate = "r-efi"`・`allow = ["LGPL-2.1-or-later"]`）。`allow` には LGPL を足していない。根拠は `DPOL-22`・`D-2026-10-16-2` の (2)・`DPOL-24`・`D-2026-10-17-34` の (2)・`DPOL-20`（理由・対象を同じ場所に書く）。
- 同じ差分で、食い違う `deny.toml` の冒頭と `[licenses]` のコメントを直した。`Cargo.toml`・`Cargo.lock`・スクリプト・CI は変えていない。
- 期限は spec に定めが見当たらず、`deny.toml` のコメントに「未定」と書いた。仮の日付は置いていない。

### 2. 基準

- base: `origin/main` の `70d1e922`。`deny.toml` の blob hash は変更前 `f3ae1bbfe7a740c7f7b56fca65ff178dd3614d74`、変更後 `973c2d4f30652ca4869c3e1c8c48ed42d67e6063`。`Cargo.lock` の blob hash: `43c17f024427b6a1ebfffba60625b7ee479f4a17`（変更なし）。
- ツールの版: cargo 1.100.0、cargo-deny 0.19.8。取得日: 2026-12-19。

### 3. 構成と手順

2/6 と同じ形の使い捨ての構成を `<tmp>` に作り、`name`・`version`・`license` だけを変えた。変更前（`git show origin/main:deny.toml` の写し）と変更後の `deny.toml` の両方で次を実行した。

```text
cargo deny --locked --offline --format json check --config <設定> licenses
```

実の依存では、変更後の設定のコピーから `"MIT",` と `"Apache-2.0",` の 2 行だけを外したもの（`diff` で 2 行の差を確認）を作り、例外ありと、例外の節も外したものを比べた。

### 4. 結果

使い捨ての構成（判定の列は空。終了コード・`rejected` の件数は変更前 → 変更後）:

| crate 名・版 | 式 | 変更前 | 変更後 | 判定 |
|---|---|---|---|---|
| lgpl-single | `LGPL-2.1-or-later` | 4・1 | 4・1 | |
| lgpl-only | `LGPL-2.1-only` | 4・1 | 4・1 | |
| lgpl3 | `LGPL-3.0-or-later` | 4・1 | 4・1 | |
| other-and | `MIT AND LGPL-2.1-or-later` | 4・1 | 4・1 | |
| other-triple | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 0・0 | 0・0 | |
| r-efi-alloc（名前が似た別 crate） | `LGPL-2.1-or-later` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 0・0 | 0・0 | |
| r-efi 6.0.0 | `LGPL-2.1-or-later` | 4・1 | 0・0 | |
| r-efi 7.0.0 | `LGPL-2.1-or-later` | 4・1 | 0・0 | |
| r-efi 6.0.0 | `LGPL-2.1-only` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `LGPL-3.0-or-later` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `GPL-3.0-only` | 4・1 | 4・1 | |

実の依存（判定の列は空）:

| 実行 | 終了コード | error | `rejected` | 判定 |
|---|---|---|---|---|
| repo の設定のまま（warning 2 は `license-not-encountered`。例外の未使用の warning は無い） | 0 | 0 | なし | |
| `MIT`・`Apache-2.0` を外したコピー（例外あり） | 4 | 139 | `r-efi` を含まない | |
| 同コピーから例外の節も外したもの | 4 | 140 | `r-efi` を含む | |

- `cargo metadata`（`--all-features`）で式に LGPL を含む crate は `r-efi` 6.0.0（`MIT OR Apache-2.0 OR LGPL-2.1-or-later`）だけ。今の `r-efi` は `MIT` で通るため、例外は使われていない。
- `make check`・`make rsa-absent`（`C1 deny.toml shape: ok`）は終了コード 0。`git diff --exit-code Cargo.lock` は 0。

### 5. 読み（書き手の読み。判定ではない）

- 例外は `r-efi` の `LGPL-2.1-or-later` だけに効き、ほかの単独の LGPL・`-only`・3.0・GPL・名前が似た別 crate は拒否のままだった。
- 他 crate の式は、`LGPL` を含むだけでは拒否されず、`OR` に許可済みの選択肢があれば例外なしで通った（other-triple）。
- 例外が実の `r-efi` に効くことは、2 行を外したコピーでの `rejected` の 140 件から 139 件への変化で確かめた。

### 6. 限界

- `r-efi` 自身の式が `LGPL-2.1-or-later` だけに変わっても通る（7.0.0 の構成で確認）。`DPOL-22` の「三重のものに限る」は機械では止められない。
- 参考結果である（CI への結線は `TASK-680`）。`DPOL-22` を満たした・確定したとは書かない。`DPOL-20`・`DPOL-24` の例外の様式と期限切れの確認は `TASK-671`。
- 使い捨ての構成は root の package の式で見ている。`crates/trial-deps/fuzz` は `NCSA` で変更前から失敗し、直していない（`TASK-668` の未決）。

### 7. 未決・人が決めること

- 例外の期限（`DPOL-20` が記録を求めるが、決まった値が見当たらない。`TASK-671` で様式と期限切れの確認を作る）。
- `crate = "r-efi@6.0.0"` と版で絞るか（絞ると 7.0.0 の単独 LGPL は拒否されるが、版を上げるたびに直す）。
