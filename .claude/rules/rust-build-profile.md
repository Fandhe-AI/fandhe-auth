---
paths:
  - "Cargo.toml"
  - "**/Cargo.toml"
  - ".cargo/**"
  - "rust-toolchain"
  - "rust-toolchain.toml"
description: >
  Rust（Cargo）を導入・設定する際の方針。ルート Cargo.toml の dev プロファイル（依存の debuginfo を行番号のみ）、
  README に置く target/ の掃除手順、ビルド出力の置き場（/tmp・scratchpad に置かない）、[profile]・RUSTFLAGS 等を
  変えるときの CI キャッシュのキーへの影響の確認を規定する。
---

# Rust ビルド設定（Cargo）編集ルール

## 目的

本リポジトリは Rust 製の認証基盤の実装 repo で、crate 群を 1 つの workspace に置く（`D-2026-10-29-1`・DPOL-41。
crate の構成は `.claude/rules/coding-rust.md`、依存の方針は `.claude/rules/dependency-policy.md`）。
ルートの `Cargo.toml`・`.cargo/`・`rust-toolchain.toml` を作成・編集するとき（最初は TASK-3 の雛形）に本ルールが読み込まれる。

Rust の `target/` は依存クレートの debuginfo で膨らみ、組織内ではローカルの `target/` が 20 GB を超えて
ディスクを圧迫した（2026-10-11 時点で fandhe-db 25 GB・rust-ai-library 23 GB）。また、ビルド設定の変更は CI の
`target/` キャッシュのキーに入らないことがあり、気付かないまま依存を毎回全再ビルドし続ける。
Rust を導入するときは次の 3 点に従う。

## ルート `Cargo.toml` の dev プロファイル

ワークスペースのルートの `Cargo.toml` に、次の設定をコメントごと入れる（なぜ入っているかを `Cargo.toml` だけで読めるようにする）。

```toml
# 依存クレート（workspace メンバー以外）のデバッグ情報を行番号のみにする。
# panic 位置・バックトレース・プロファイラの行番号は残り、失うのはデバッガで依存の
# 変数・型を見る機能だけ。自分たちのクレートは full debuginfo のまま。
[profile.dev.package."*"]
debug = "line-tables-only"
```

- **効く範囲**: `"*"` は workspace メンバー以外（依存クレート）にだけ効く。`dev` を継承する `[profile.test]` と
  `inherits = "dev"` のカスタムプロファイルにも効く。`release`・`bench` は変わらない
- **失うもの**: デバッガ（lldb・gdb）で依存クレートの変数・型を見る機能だけ。依存の中をデバッガで追うときは、
  `[profile.dev.package.<crate>] debug = true` で対象のクレートだけ戻す（クレート名の指定は `"*"` より優先される）
- **ルートに書く理由**: プロファイルはワークスペースのルートの `Cargo.toml` の設定だけが使われ、メンバーの
  `Cargo.toml` に書いた `[profile]` は警告付きで無視される
- **副作用**: 依存のビルドスクリプト・proc-macro にも効き（`[profile.dev.build-override]` より優先される）、
  依存のコンパイル設定と `-C metadata` が変わる。入れた直後は依存が全再ビルドされ、CI の `target/` キャッシュは
  古い内容のまま使えなくなる（後述の「CI キャッシュへの影響」）
- `.claude/rules/github-actions.md` の「サイズを抑える」にある CI 限定の `CARGO_PROFILE_DEV_DEBUG=line-tables-only` は、
  メンバーを含む全クレートを行番号のみにする CI 向けの縮小策で、本設定（ローカル開発でもメンバーは full のまま）とは別物。併用してよい

## README の開発環境節: `target/` の掃除

README のセットアップ（開発環境）の節に、`target/` の掃除の段落を置く。例:

```markdown
`target/` は放置すると数十 GB になります。14 日以上使っていないビルド成果物は
`cargo sweep --time 14` で削除してください（導入: `cargo install cargo-sweep`）。
worktree はそれぞれ別の `target/` を持つため、不要になった worktree は `git worktree remove` で
`target/` ごと消し、残している worktree は `cargo sweep -r --time 14 .claude/worktrees` でまとめて掃除します。
```

- `cargo sweep --time 14` は組織内で 1 回に 9.5 GiB 減らした実績がある（2026-10-11、fandhe-db）
- worktree（`implement-issue-tree` 等が `.claude/worktrees/` に作るもの）は、それぞれが本体と同じ規模の `target/` を持ち、
  肥大化の原因になる。`cargo sweep -r` は `.` で始まるディレクトリを辿らないため、`.claude/worktrees` はパスを明示して渡す
- worktree の配置先が `.claude/worktrees/` 以外なら、例の該当パスを実際の配置先に合わせる

## ビルド出力の置き場

cargo を流すときのビルド出力の置き場（開発の運用の決まり。根拠は #7589）。

- 既定の `target/`（作業ツリーの中）を使う。別の出力先に分けるとき（変異の試験・別の feature の組など）は、作業ごとに一意のディスク上のパス
  （例: `"${XDG_CACHE_HOME:-$HOME/.cache}/fandhe-auth-target/<worktree の slug>-<用途>"`）を `CARGO_TARGET_DIR` に渡す。既にあるディレクトリは使わず別の名前にする
- 置き場は自分だけが書ける場所に限る（出力の中の実行ファイルを cargo が動かすため）
- `/tmp`・`$TMPDIR`・エージェントの scratchpad の下に置かない。tmpfs（メモリ上）の環境があり、`cargo test --workspace` 1 回の出力は
  数 GB で、一杯になると同じ計算機の並行する作業も止まる（2026-12-23 に使用率が数分で 76% まで上がった）。scratchpad を使う一般の指示があっても、
  ビルド出力はこの決まりを優先する
- 既存のスクリプト・手順（`scripts/check-api-diff.sh`・`check-deprecation.sh`・`check-lib-api.sh`・`check-non-exhaustive.sh`、`docs/harness/e2e.md`、
  `docs/records/task-677-login.md`）が `mktemp -d` の下に出力を置く形は当面このままとし、揃えるかは #7591 で決める
  （2026-12-25 追記: `check-api-diff.sh` のうち `cargo public-api` の補完の出力は、#7956 で `${XDG_CACHE_HOME:-$HOME/.cache}/fandhe-auth-target/` の下へ移した。`cargo-semver-checks` の出力は `mktemp -d` の下のまま）
- 自分が作った別の出力先は、残す記録（例: 出力先の `tmp/` の下の e2e の記録）を移してから `cargo clean --target-dir <自分の出力先>` で消す。
  親の `fandhe-auth-target` 自体は渡さず、ほかの作業のものは消さない。`rm -rf` は使わない（`./context-budget.md`・`./worktree.md`）
- 分けた出力先は `git worktree remove` では消えない。持ち主の分からない残りを見つけたら、消さずに一覧を示して利用者に確かめる
- 人の開発環境で個別に設定した `CARGO_TARGET_DIR` を変える決まりではない

## CI キャッシュへの影響

次のいずれかを変えると、CI の `target/` キャッシュのキーが変わらないまま中身が使えなくなることがある。

- ルートの `Cargo.toml` の `[profile]`（上の dev プロファイルの導入・変更を含む）
- `RUSTFLAGS`・`CARGO_PROFILE_*` 等の env
- `.cargo/config.toml`・`rust-toolchain.toml`
- CI のビルドコマンド・フラグ

変更する PR では、CI のキャッシュの方式ごとに対処が必要かを確かめ、PR 本文に結果（対処した内容、または不要な理由）を書く。
方式ごとの判断と対処（版セグメントの引き上げ・`Swatinem/rust-cache` の `prefix-key`・`rust-base-ci.yml` のマージ後の削除）は
`.claude/rules/github-actions.md` の「キャッシュ方針」→「キーの設計」に従う。
self-hosted runner の永続 `CARGO_TARGET_DIR` を使い GitHub のキャッシュを使わないジョブは、依存を 1 回再ビルドするだけで対処は要らない。
