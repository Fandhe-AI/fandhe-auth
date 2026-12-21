# TASK-673 licenses・sources の記録

`TASK-673`（親 Issue #353）の記録の置き場。根拠は `DPOL-22`〜`DPOL-25`（このファイルの今の節は `DPOL-23`・`DPOL-22` の LGPL の例外・`DPOL-24` の許可リストの維持）。
5/6（Issue #358）の sources の記録は `task-673-sources.md` に置く。6/6（Issue #359）の licenses と sources の結果は、予算の 30 KB のため `task-673-sources.md` の 6/6 の節に置く。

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

- `deny.toml` の `[licenses]` に `[[licenses.exceptions]]` を 1 件足した（`crate = "r-efi@=6.0.0"`・`allow = ["LGPL-2.1-or-later"]`）。`allow` には LGPL を足していない。根拠は `DPOL-22`・`D-2026-10-16-2` の (2)・`DPOL-24`・`D-2026-10-17-34` の (2)・`DPOL-20`（理由・期限・対象を同じ場所に書く）。
- 同じ差分で、食い違う `deny.toml` の冒頭と `[licenses]` のコメントを直した。例外を足した時点では `Cargo.toml`・`Cargo.lock`・スクリプト・CI は変えていない（後で足した検査は 8 章）。
- 例外の範囲は利用者の決定（2026-12-19。spec の `D-2026-12-19-12` の (3)(a)。選ばれた選択肢は「6.0.0 に絞り期限をつける」）による。対象は `r-efi` の 6.0.0 だけ、期限は 2027-06-12。期限が来たら利用者が見直す。期限切れの自動の検出は `TASK-671` の範囲で、まだ無い。

### 2. 基準

- 実行したツリー: `origin/main` の `70d1e922` の上のこの PR の変更。`deny.toml` の blob hash は変更前 `f3ae1bbfe7a740c7f7b56fca65ff178dd3614d74`、変更後 `5e8eb4ac6f4d57b4a548b33351c80a95b861a108`（表と、`MIT`・`Apache-2.0` を外したコピーの検査は、コメントを変える前の `e9272b12dad07dbec06d27bfca2fb0bfb41ed00c` で流した。その後はコメントだけを変えて `2e0c1891…`、さらに検査の説明のコメントを足して `3063a125…`、監査の指摘を直して `5e8eb4ac6f4d57b4a548b33351c80a95b861a108` になった。`cargo deny --locked --offline check --config deny.toml licenses`（repo の設定のまま）は最後の版で流し直して終了コード 0）。`Cargo.lock` の blob hash: `43c17f024427b6a1ebfffba60625b7ee479f4a17`（変更なし）。
- 記録時点のローカルの `origin/main`（`249db3f3`）でも、`deny.toml` と `Cargo.lock` の blob hash は上の変更前・変更なしの値と同じ。
- ツールの版: cargo 1.100.0、cargo-deny 0.19.8。取得日: 2026-12-19。

### 3. 構成と手順

2/6 と同じ形の使い捨ての構成を `<tmp>` に作り、`name`・`version`・`license` だけを変えた。変更前（`git show 70d1e922:deny.toml` の写し）と変更後の `deny.toml` の両方で次を実行した。

```text
cargo deny --locked --offline --format json check --config <設定> licenses
```

版の書式は、`crate = "r-efi@6.0.0"` と `crate = "r-efi@=6.0.0"` の両方を同じ構成（r-efi の 6.0.0・6.0.1・7.0.0 の、単独 `LGPL-2.1-or-later` と三重の式）で試した。どちらも 6.0.0 にだけ当たり、6.0.1・7.0.0 の単独 LGPL は拒否された。cargo-deny が版を semver の範囲として読むかを実行の結果だけで言い切らないため、`=` で完全一致を明示する書き方を選んだ。

実の依存では、変更後の設定のコピーから `"MIT",` と `"Apache-2.0",` の 2 行だけを外したもの（`diff` で 2 行の差を確認）を作り、例外ありと、例外の節も外したもの（`diff` で 4 行の差を確認）を比べた。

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
| r-efi 6.0.1 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 0・0 | 0・0 | |
| r-efi 6.0.1 | `LGPL-2.1-or-later` | 4・1 | 4・1 | |
| r-efi 7.0.0 | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 0・0 | 0・0 | |
| r-efi 7.0.0 | `LGPL-2.1-or-later` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `LGPL-2.1-only` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `LGPL-3.0-or-later` | 4・1 | 4・1 | |
| r-efi 6.0.0 | `GPL-3.0-only` | 4・1 | 4・1 | |

変更後の設定では、`r-efi` 6.0.0 で式に `LGPL-2.1-or-later` を含む 2 構成（三重と単独）以外の全ての構成に、「license exception was not encountered」の warning が出た（例外が使われなかったため。当たらない版・別の crate・式に `LGPL-2.1-or-later` を含まない 6.0.0 の構成を含む）。

実の依存（判定の列は空）:

| 実行 | 終了コード | error | `rejected` | 判定 |
|---|---|---|---|---|
| repo の設定のまま（warning 2 は `license-not-encountered`。例外の未使用の warning は無い） | 0 | 0 | なし | |
| `MIT`・`Apache-2.0` を外したコピー（例外あり） | 4 | 139 | `r-efi` を含まない | |
| 同コピーから例外の節も外したもの | 4 | 140 | `r-efi` を含む | |

- `cargo metadata`（`--all-features`）で式に LGPL を含む crate は `r-efi` 6.0.0（`MIT OR Apache-2.0 OR LGPL-2.1-or-later`）だけ。今の `r-efi` は `MIT` で通るため、例外は使われていない。
- `make check`・`make rsa-absent`・`git diff --exit-code Cargo.lock` の結果: `make check` は終了コード 0。`make rsa-absent` は `C1 deny.toml shape: ok` を出すが、その後の自己試験（fixture ごとの `cargo tree`）が実行のたびに別の fixture で `tree=ERR` になり終了コード 1（この変更を外した状態でも 2 回中 1 回同じ失敗で、この変更の影響とは言えない。原因は調べていない）。`git diff --exit-code Cargo.lock` は 0。

### 5. 読み（書き手の読み。判定ではない）

- 例外は `r-efi` 6.0.0 の `LGPL-2.1-or-later` だけに効き、ほかの単独の LGPL・`-only`・3.0・GPL・名前が似た別 crate・`r-efi` の 6.0.1 と 7.0.0 の単独 LGPL は拒否のままだった。
- 他 crate の式は、`LGPL` を含むだけでは拒否されず、`OR` に許可済みの選択肢があれば例外なしで通った（other-triple。`r-efi` の 6.0.1・7.0.0 の三重の式も同じ）。
- 例外が実の `r-efi` に効くことは、2 行を外したコピーでの `rejected` の 140 件から 139 件への変化で確かめた。

### 6. 限界

- `cargo deny` 単独の実行では、この例外は名前と版だけを見て効く。`r-efi` 6.0.0 の単独 `LGPL-2.1-or-later`、`checksum` の無いローカルの package、`6.0.0+x`（ビルドメタデータは区別されない）、git・path・`[patch]` での差し替えは、`cargo deny` だけでは通る（上の表の r-efi 6.0.0・単独の行、監査での実行、8 章の使い捨ての構成）。止めるのは 8 章の検査で、`make lint`（CI の `lint` ジョブ）の中で並べて見る。
- 8 章の検査の範囲はルートと `crates/trial-deps/fuzz` の workspace に限る。`.cargo/config` の source 置換（vendoring 等）による出所の置換は `cargo metadata` に出ず見えない（式が変われば L3 で検知する。式が三重のまま中身だけ違う差し替えは残る）。リポジトリの外の上位のディレクトリにある別の例外のファイルも見ない。`checksum` は 64 桁の 16 進の形だけ見て、値は固定していない。`[sources]`（出所の検査）は `TASK-673` (5/6) までまだ無い。
- 版が上がると例外は効かない。6.0.1 以降の単独の LGPL は `cargo deny` でも拒否される。三重の式のままなら `MIT` などで通るが、8 章の検査は `r-efi` の版が 6.0.0 でないと違反（L1）にする（見直しを促すため。`r-efi` の版を上げる変更では例外と検査の見直しが要る）。
- 参考結果である（CI への結線は `TASK-680`）。`DPOL-22` を満たした・確定したとは書かない。`DPOL-20`・`DPOL-24` の例外の様式と期限切れの確認は `TASK-671` で、期限（2027-06-12）の自動の検出はまだ無い。
- 使い捨ての構成は root の package の式で見ている。`crates/trial-deps/fuzz` は `NCSA` で変更前から失敗し、直していない（`TASK-668` の未決）。

### 7. 未決・人が決めること

- 期限（2027-06-12）が来たときの見直しは利用者が行う。期限切れの自動の検出の様式は `TASK-671` で作る。
- 8 章の検査の規則（L1〜L3・K1〜K3・D1〜D6・E1）と範囲（`r-efi` の版が違えば違反にする厳しさ、`crates/trial-deps/fuzz` を含めること）は書き手の案で、人が決める。
- `[licenses]` に `include-dev = true` を入れるか、`NCSA` の扱い（2/6 の未決と同じ）。

### 8. 三重の式・出所を確かめる検査の追加（AI レビューの P1 への対応）

利用者の決定（2026-12-19。AI レビューの P1 への対応の伺い。選ばれた選択肢は「確かめる検査を足す」。spec の `D-2026-12-19-14` の (3) に記録済み）による。

- 足したもの: `scripts/check-license-exceptions.sh`（`make license-exceptions`）。`scripts/lint.sh` の末尾から呼ぶので、CI の `lint` ジョブ（`make lint`）で動く。workflow・`Cargo.toml`・`Cargo.lock` は変えていない。
- 内容: ルートと `crates/trial-deps/fuzz` の workspace で、`cargo metadata --locked --all-features` の標準出力（標準エラーの file lock の待ちの表示は結果に使わない）と `Cargo.lock` から、`r-efi` の package を全部取り、次を確かめる。`r-efi` が依存に 1 つも無いときは、例外が使われないだけなので合格とする（情報として出す）。
  - L1 版が 6.0.0 と一致。L2 `source` が crates.io の registry。L3 `license` が `MIT`・`Apache-2.0`・`LGPL-2.1-or-later` の 3 項だけの `OR`（順序の違いは許す。`AND`・別の項・欠落・`license_file` だけ・括弧は違反）。
  - K1〜K3 `Cargo.lock` の同じ package の版・`source`・`checksum`（64 桁の 16 進）。
  - D1〜D6 `deny.toml` の例外が `crate = "r-efi@=6.0.0"`・`allow = ["LGPL-2.1-or-later"]` の 1 件だけ（増えた・形が変わった・`allow` や `clarify` に LGPL が入った・コメント以外の行にバックスラッシュがある）。
  - E1 別の例外のファイル（`deny.exceptions.toml`・`.deny.exceptions.toml`・`.cargo/deny.exceptions.toml`）が、検査する workspace のディレクトリからリポジトリのルートまでのどこかにある（存在だけで違反。未追跡・シンボリックリンク・ディレクトリも含む）。
  - `cargo` の標準出力・`sort` などパイプの全段の終了コードを見て、失敗は検査不能（2）にする。
  - 追跡された `Cargo.lock`（`.agents/` の見本を除く）が上の 2 workspace 以外にあれば検査不能（2）。終了コードは 0 合格・1 違反か自己試験の失敗・2 検査不能。
- 自己試験（S1〜S49 と E1 の 72 通り）: 単独 LGPL・`git`・`path`・`AND`・別の項・欠落・版違い（6.0.1・6.0.0+x）・順序の違い・無関係な package・例外の追加・形の変化・`allow` への LGPL・`clarify`・壊れた入力・実際の `cargo metadata`（path の `r-efi`）・標準エラーに file lock の待ちが混じる場合・コメント以外の行のバックスラッシュ・`sort` の失敗・別の例外のファイル（3 つの名前 × ルートと中間と workspace のディレクトリ × 通常のファイル・ディレクトリ・壊れたシンボリックリンク）を確かめる。
- 使い捨ての構成（`mktemp -d` の下。取得日 2026-12-19、cargo-deny は使わず script の関数を直接呼んだ）:

| 構成 | 検知した規則（`cargo metadata` 側・`Cargo.lock` 側） |
|---|---|
| crates.io の `r-efi = "=6.0.0"` を `[patch.crates-io]` で path の単独 LGPL に差し替え | L2・L3、K2・K3 |
| `r-efi` を git の依存（ローカルの git repo）にした単独 LGPL | L2・L3、K2・K3 |
| 実の `deny.toml` に別の例外を 1 件足した版 | D1 |
| 実の `deny.toml` の `crate` を `r-efi`（版なし）に戻した版 | D3 |

- 残る限界は 6 章。判定の欄は空。この検査は発見的で、`DPOL-22` を満たした・確定したとは書かない（`ACPT-7`）。

cargo-deny 0.19.8 が自動で読む設定の場所（使い捨ての構成で実行して確かめた。判定の欄は空）:

| 実行 | 結果 |
|---|---|
| `--config` で別の場所の設定を渡し、その設定の隣に `deny.exceptions.toml`・`.deny.exceptions.toml`・`.cargo/deny.exceptions.toml` を置く | 例外は読まれない（単独 GPL は拒否のまま） |
| 同じ 3 つの名前を manifest のあるディレクトリに置く（`--config` あり） | 例外が効き、単独 GPL が通った |
| 同じ 3 つの名前を manifest の親のディレクトリ・3 階層上のディレクトリに置く | 例外が効いた（git の根でも止まらない） |
| `--config` なしで `deny.toml`・`.deny.toml`・`.cargo/deny.toml` を置く | `deny.toml` が先に使われた。`--config` ありでは `.cargo/deny.toml` は読まれない（例外を足す場所にならない） |
| `deny.exceptions.toml` を `/dev/null` へのシンボリックリンクにする | 設定の誤りで終了コード 1 |

- 例外を足せる場所は、別の例外のファイルの 3 つの名前を、manifest のディレクトリ以上の全てのディレクトリに置く形だった。E1 はこの 3 つの名前を、2 つの workspace のディレクトリからリポジトリのルートまでで見る。
- 監査の指摘（高 0・中 1・低 5）を受けて、E1・D6・パイプの終了コードの確認・限界の書き直しを足した。

## 4/6 許可リストの維持（#357）

### 1. 目的と範囲

- `DPOL-24` の維持の対象のうち、`BSL-1.0` と `LGPL-2.1-or-later` が今の設定に残っていて、外す変更が履歴に 0 件であることを、実行した結果で示す（根拠 `D-2026-10-17-34` の (2)・`D-2026-12-19-12` の (3)(a)・`D-2026-12-19-14`）。
- `BSL-1.0` は `[licenses].allow` に入っている（1/6）。`LGPL-2.1-or-later` は全体の許可にせず、`r-efi@=6.0.0` に限った `[[licenses.exceptions]]` として維持している（3/6。期限 2027-06-12）。
- 記録だけの段で、`deny.toml`・`Cargo.toml`・`Cargo.lock`・スクリプト・Makefile・CI は変えない。常設の検査と CI への結線は `TASK-680` の範囲。

### 2. 基準

- base: `origin/main` の `df15ce81`。`deny.toml` の blob hash: `123e86c73b6ea6275577ccc8221c4dce0a4ac2ee`。`Cargo.lock` の blob hash: `6fb0d82239b3dceccecf1f945b6db0ec3529ab85`。`crates/trial-deps/fuzz/Cargo.lock` の blob hash: `579049c1ae090c0cb225efa397c68ea4d39b8da0`。
- ツールの版: cargo 1.100.0 (3acc79c0c 2026-11-05)、cargo-deny 0.19.8。取得日: 2026-12-20。

### 3. 構成と手順

- 履歴: `git log -p -- deny.toml`（5 commit）の差分のうち、`"BSL-1.0"` を含む削除行、`LGPL-2.1-or-later`・`r-efi@` を含むコメント以外の削除行を数えた。`git log -S` で追加の commit も確かめた。
- 設定: `deny.toml` の `"BSL-1.0",` の行数と `[[licenses.exceptions]]` の節の数を `grep` で数えた。
- 検査: repo のルートと `crates/trial-deps/fuzz` で、次を実行した（終了コードは同じ呼び出しの中で読んだ）。

```text
cargo deny --locked --offline --format json check --config <設定> licenses
```

- 外したときの比較: `deny.toml` のコピーを `<tmp>` に 3 つ作った。(i) `"BSL-1.0",` の 1 行だけを外したもの（`diff` の差 1 行）、(ii) `[[licenses.exceptions]]` の見出しと 2 行を外したもの（差 3 行）、(iii) 両方を外したもの（差 4 行）。ルートで同じ検査を流した。
- 使われ方: `cargo metadata --locked --offline --format-version 1 --all-features` で、式に `BSL`・`LGPL` を含む crate と `whoami` を列挙した（ルートと `crates/trial-deps/fuzz`）。
- 既存の検査: `make license-exceptions`。`git grep -n "BSL-1.0" -- scripts Makefile .github` の件数。

### 4. 結果（判定の列は空）

| 確認 | 結果 | 判定 |
|---|---|---|
| `deny.toml` で `"BSL-1.0"` を削除する差分の行 | 0 件 | |
| `LGPL-2.1-or-later`・`r-efi@` を含むコメント以外の削除行 | 0 件 | |
| `git log -S'"BSL-1.0"' -- deny.toml` | `22e934b0`（追加）だけ | |
| `git log -S'LGPL-2.1-or-later' -- deny.toml` | `3d8e0219`（追加）だけ | |
| 今の `deny.toml` の `"BSL-1.0",` | `allow` の 38 行目に 1 行 | |
| 今の `[[licenses.exceptions]]` | 1 節（`crate = "r-efi@=6.0.0"`・`allow = ["LGPL-2.1-or-later"]`） | |
| `make license-exceptions` | 終了コード 0。`selftest ok (S1-S49, E1 x 72)` | |
| `git grep -n "BSL-1.0" -- scripts Makefile .github` | 0 件 | |

licenses の検査（終了コード・summary の error・`rejected`）:

| 実行 | 終了コード | error | `rejected` | 判定 |
|---|---|---|---|---|
| ルート（repo の設定のまま。warning 2 は `license-not-encountered`。対象は `allow` の 36・37 行目の `BSD-2-Clause`・`MPL-2.0`） | 0 | 0 | なし | |
| (i) `BSL-1.0` を外したコピー | 0 | 0 | なし | |
| (ii) 例外の節を外したコピー | 0 | 0 | なし | |
| (iii) 両方を外したコピー | 0 | 0 | なし | |
| `crates/trial-deps/fuzz`（設定のまま） | 4 | 1 | `libfuzzer-sys` 0.4.13（2/6・3/6 と同じ） | |

- `cargo metadata`（`--all-features`）の `license` の式: `BSL-1.0` を含むのは `whoami` 2.1.3（`Apache-2.0 OR BSL-1.0 OR MIT`）だけ。`LGPL` を含むのは `r-efi` 6.0.0（`MIT OR Apache-2.0 OR LGPL-2.1-or-later`）だけ。`crates/trial-deps/fuzz` では `r-efi` だけ。
- `cargo tree -i whoami` では、`whoami` は `sqlx-postgres` 経由で届く（先頭の経路は `fandhe-auth-adapter-pg` の `[dev-dependencies]`）。

### 5. 読み（書き手の読み。判定ではない）

- 履歴では、2 件はどちらも追加の commit だけで、外す変更は 0 件だった。今の設定にも 2 件がある。
- どちらの項も、今の依存の式は `OR` の他の選択肢（`MIT` 等）で通るため、外しても licenses の検査の結果は変わらなかった（(i)〜(iii) とも終了コード 0）。つまり、`cargo deny` の結果だけでは 2 件の削除は検知できない。
- `BSL-1.0` の行の削除を止める機械的な検査は、`scripts/`・`Makefile`・`.github/` に無い。`LGPL-2.1-or-later` の例外の削除・変更は `make license-exceptions` の D 系の規則が止める（`r-efi` がある限り。3/6 の 8 章）。

### 6. 限界

- 参考結果である（CI への結線は `TASK-680`。本番の依存解決での検査は #359）。`DPOL-24` を満たした・確定したとは書かない。
- `[licenses]` は既定で dev-dependencies だけで届く crate を見ない（2/6 の 6 章）。`whoami` の届き方は上のとおりで、その式が評価されたかは追っていない。
- cargo-deny は 1 版だけで見た。履歴の確認は origin/main の `deny.toml` の 5 commit に限る。
- `BSL-1.0` の行の削除は、機械では止まらない（5 章）。

### 7. 未決・人が決めること

- `BSL-1.0` の行の維持を機械的に守る検査を足すか。足すなら置き場（`scripts/check-license-exceptions.sh` の拡張か `TASK-680`）。決める人は利用者。
- 期限（2027-06-12）が来たときの見直しは 3/6 の 7 章のとおり。

## 3/6 の追記: licenses の節の検知と記述の揃え（#7182）

### 1. 扱い（Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）

- `judge_licenses` を足した。拒否を既定にし、`[licenses]` の節で認める形（`allow = [` の複数行の配列・`confidence-threshold = <数値>`）以外を D7、`allow` の項目が `KNOWN_ALLOW`（今の 11 項目）に無ければ D8、配列が閉じない形・配列中の見出しは ID を出さず 2 で止まる扱いとした。allow の行が無い形も D7。違反は 1。
- 項目の削除・並べ替えは見ない。削除を守るかは 4/6 の §7 の未決で、先取りしない。
- 限界: `confidence-threshold` の値、`[bans]` の skip 系・`[advisories]` の ignore は対象外（期限は `make deny-expiry`）。
- 項目を足すときは、人の承認・記録と同じ PR で `KNOWN_ALLOW` も直す。

### 2. 結果（判定の欄は空）

- 自己試験は S50〜S70（allow の行が無い形を含む。正しい形・追加・削除・並べ替え・1 行の配列・引用符・複数要素・行末コメント・未知のキー・別の見出し・空白入りの見出し・引用符付きのキー・ルートの dotted key・他の節の licenses の語・閉じない配列・読めないファイル・sort の失敗）。`make license-exceptions` は終了コード 0。

### 3. 記述の揃え

- `cargo metadata` の実体は `--locked --all-features`。`commands.md`・`README.md`・`deny.toml`・スクリプト冒頭を実体に揃えた。`README.md` の「`--all-features` でビルド・試験をしない」（DPOL-31）はビルド・試験の話で、メタデータの読み取りとは矛盾しないと読む（Claude の読み）。

判定: （空）
