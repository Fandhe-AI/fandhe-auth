# fandhe-auth

Keycloak を使わない Rust 製の共通認証基盤の実装リポジトリです。
組込み先が組み込むライブラリ（本体）として、型・判定・拡張契約・ストレージ契約・安全条件を提供します（`D-2026-10-30-1`）。
passkey・認証セッション・失効・復旧・登録済み自社クライアント向けの OIDC・ローカルエージェント認可を担い、
自社の各サービスで共通して使うことを目指します。
HTTP の受付・Cookie の発行・DB の実装と migration・配送などの実行と運用は組込み先の担当です。

開発基盤は [Fandhe-AI/template-dev](https://github.com/Fandhe-AI/template-dev) から作成しています。
言語固有の設定・実装は、実装着手の指示後にタスクに沿って追加します。

## 仕様（`docs/spec`）

仕様・フェーズ文書は private リポジトリ `Fandhe-AI/fandhe-auth-spec` を `docs/spec` に
submodule として置いています（閲覧には権限が必要です）。

認証の無い環境での clone が失敗しないよう `.gitmodules` で `update = none` を指定しているため、
`git clone --recurse-submodules` や `git submodule update --init` では取得されません。
spec リポジトリへの読み取り権限がある環境で、次のように明示的に取得します。

```bash
git -c submodule.docs/spec.update=checkout submodule update --init docs/spec
```

参照の更新は `update-external.yml` が日次で PR を作成します（後述の「CI」）。

## ライセンス

MIT OR Apache-2.0 のデュアルライセンスです（[LICENSE-MIT](./LICENSE-MIT) / [LICENSE-APACHE](./LICENSE-APACHE)）。

## 構成

| パス | 役割 |
|---|---|
| `.agents/skills/`・`.claude/skills/` | エージェント用スキル（`skills-lock.json` で管理する外部取得物。`.claude/skills/` は `.agents/skills/` への symlink） |
| `CLAUDE.md` | Claude Code 向けの案内（Overview・委譲方針・Conventions を持つ）。サブエージェント・ルール・スキルの一覧は持たず、実体（`.claude/agents/`・`.claude/rules/`・`skills-lock.json`）を参照する |
| `docs/claude-md-details.md` | `CLAUDE.md` から原文のまま移した詳細（Overview の `crates/backend` の追記。常時は読み込まれない） |
| `.claude/agents/`・`.claude/rules/` | サブエージェント定義（research / implement / testing / quality / author）とルール（委譲・セキュリティ・spec の参照・Rust の規約・秘密値・DB 層・依存方針・既存の hooks / Makefile / Actions / Rust ビルド設定など）。一覧は各ディレクトリの実体を正とし、スキルは `skills-lock.json`（実体は `.agents/skills/`、`.claude/skills/` は symlink）。`.claude/` 配下は `_/dotclaude/` で作成してから `mv` で配置する（`dotclaude-via-temp.md`） |
| `.claude/settings.json`・`.claude/hooks/` | Claude Code の hooks（SessionStart のリマインダー、編集した `.rs` への `rustfmt`） |
| `.claude/workflows/` | `implement-issue-tree` の named workflow（スキル内スクリプトへの相対 symlink） |
| `Cargo.toml`・`Cargo.lock`・`crates/` | Cargo の workspace（virtual workspace）と段階 1 の crate 雛形（`crates/<名前>`、crate 名は `fandhe-auth-<名前>`）。members は明示列挙する（後述の「ビルド」） |
| `Makefile` | `scripts/` を呼ぶだけの薄い入口（`make help` で一覧） |
| `rustfmt.toml` | rustfmt の設定（edition のみ。値は 2024。`D-2026-11-20-12`） |
| `scripts/` | 処理の実体（`help` / `jwt-accept` / `doctor` / `setup` / `check` / `lint` / `check-crate-deps` / `check-lib-deps` / `check-core-deps` / `check-secret-deps` / `check-core-calls` / `check-db-deps` / `check-db-writes` / `check-sign-deps` / `check-plugin-sdk` / `check-storage-api` / `check-sql-embed` / `check-secret-expose` / `check-set-cookie` / `check-console-iso` / `check-ops-impl` / `check-openssl-vendored` / `check-openssl-roots` / `check-openssl-direct` / `check-test-paths` / `check-jwt-backend` / `check-jwt-features` / `check-rsa-absent` / `check-license-exceptions` / `check-deny-expiry` / `check-deny-settings` / `check-crypto-primitives` / `check-safe-html` / `check-plugin-args` / `check-method-addition` / `check-secret-impl` / `check-db-contract` / `check-audit-ids` / `check-principal-exits` / `check-ci-complete` / `spec-status-count` / `dev-pg-check` / `it-db` / `it-db-ci` / `e2e-chrome`）。Make なしでも直接実行できる |
| `scripts/hooks/` | lefthook から呼ばれる Git hooks の実体 |
| `dev/postgres/` | 開発・検証用 PostgreSQL の Docker 構成（`TASK-5`）。契約テストを流す参照実装向けで、本番では Docker を必須にしない。手順は [dev/postgres/README.md](./dev/postgres/README.md) |
| `dev/ledger-store/` | 台帳と監査の保存先の候補を手元で確かめる Docker 構成（`TASK-27`・`ORST-2`）。試験用で、CI では流さない。手順は [dev/ledger-store/README.md](./dev/ledger-store/README.md) |
| `dev/front-proxy/` | 前段のリバースプロキシ（nginx。TLS の終端と https）と、信頼するプロキシの許可リストを確かめる模擬の上流、失効の通知の受け口と送り手の設定の模擬の、検証用の設定の下書きと、まとめて起動して疎通を確かめるスクリプトと、headless の Chromium で Cookie・`Origin`・HSTS を確かめるスクリプト（`TASK-97`）。Docker を使わず、本番の製品の決定ではない。CI では流さない。手順は [dev/front-proxy/README.md](./dev/front-proxy/README.md) |
| `lefthook.yml` | Git hooks 定義（pre-commit / commit-msg） |
| `.editorconfig`・`.editorconfig-checker.json` | 文字コード・改行・インデントの宣言と、その検査の除外設定（ライセンス本文は除外） |
| `.shellcheckrc` | shellcheck が `source` 先（`scripts/lib.sh`）を追って検査するための設定 |
| `.envrc`・`.env.example` | direnv による `.env` の読み込みと、その雛形 |
| `.mcp.json` | Claude Code のプロジェクト共有 MCP サーバー定義（ベースは空） |
| `docs/spec/` | 仕様・フェーズ文書（private の submodule。前述の「仕様」） |
| `docs/security-review/` | 人のセキュリティレビュー（`TASK-83`）の資料・記録票（`TASK-82`）。範囲の各行と対応ビヘイビア ID の表など |
| `docs/human-evaluation/` | 人の評価（`TASK-127`）の手順書と記録票（様式）。観察と評価は人が行い、AI・自動処理に代えない |
| `docs/approver-procedures/` | 承認者の手順書（`TASK-36`。下書き）。承認と判断は人が行い、AI・自動処理に代えない |
| `docs/real-device/` | Safari と実機の authenticator での確認（CG-1。`TASK-75`）の手順書・準備・記録票（様式）。実施・記入・判定は人が行う |
| `docs/records/` | TASK ごとの確認・走査の記録（判定は人が記録する） |
| `docs/interim/` | 暫定の実装の置き場と差し替え対象の台帳（`TASK-9`） |
| `docs/stubs/` | 検証用 stub（`TASK-7`・`TASK-8`）の振る舞いと実物との差の文書 |
| `.gitmodules` | submodule 定義（`docs/spec` を `update = none` で登録） |
| `LICENSE-MIT`・`LICENSE-APACHE` | ライセンス（前述の「ライセンス」） |
| `.github/workflows/` | CI・AI PR レビュー・外部ソース自動追従・main の赤の通知（後述の「CI」） |

## 必要なツール

| ツール | 用途 | 必須 |
|---|---|---|
| [GNU Make](https://www.gnu.org/software/make/) 3.81+ | `make` 入口 | ✓ |
| [lefthook](https://lefthook.dev/) | Git hooks | ✓ |
| [editorconfig-checker](https://github.com/editorconfig-checker/editorconfig-checker) | `.editorconfig` 準拠チェック | ✓ |
| [ShellCheck](https://www.shellcheck.net/) | シェルスクリプトの lint | ✓ |
| Rust toolchain（cargo・rustfmt・clippy） | `make fmt`・`make lint`・`make core-deps`・`make secret-deps`・`make sign-deps`・`make plugin-sdk`（stable の 1.100 以上が要る。`D-2026-11-20-12`） | ✓ |
| [Python](https://www.python.org/) 3.11 以上（`python3`・標準の `tomllib`） | `make no-vendored`・`make ssl-direct`・`make test-paths`・`make core-calls`・`make pid-exits`・`make check`・`make lint`（`scripts/check-openssl-vendored.sh` が `.cargo/config*` の TOML の解析に、`scripts/check-openssl-direct.sh`・`scripts/check-test-paths.sh` が `Cargo.toml` の解析に、`scripts/check-core-calls.sh`（`make core-calls`）と `scripts/check-secret-expose.sh`（`make secret-expose`）と `scripts/check-set-cookie.sh`（`make set-cookie`）と `scripts/check-console-iso.sh`（`make console-iso`）と `scripts/check-ops-impl.sh`（`make ops-impl`）が `Cargo.toml` の解析に使う。無い・3.11 未満だと検査不能で失敗する） | ✓ |
| [Python](https://www.python.org/) 3（`python3`・標準ライブラリだけ） | `make secret-deps`（単独実行。`tomllib` を使わないため 3.11 は要らない。無いと検査不能で失敗する） | ✓ |
| [cargo-deny](https://github.com/EmbarkStudios/cargo-deny)（CI の版 0.19.8） | `make rsa-absent`（`make lint` には入れない。CI の lint ジョブの別 step で入れる） | 任意 |
| [direnv](https://direnv.net/) | `.env` の自動読み込み | 任意 |
| Docker・Docker Compose v2 以降・openssl | 開発・検証用 PostgreSQL 、`make pg-check`・`make it-db`（[dev/postgres/README.md](./dev/postgres/README.md)） | 任意 |

macOS（Homebrew）の例:

```bash
brew install lefthook editorconfig-checker shellcheck direnv python@3.12
# python@3.12 は `python3` を PATH に入れないため、libexec/bin を PATH の先頭に足す（シェルの設定ファイルへ）
export PATH="$(brew --prefix python@3.12)/libexec/bin:${PATH}"
```

`libexec/bin` には versionless の `python3` が入っており、先頭に置くことで 3.11 以上の `python3` が選ばれます。

`make doctor` で導入状況を確認できます（読み取りのみで、何も導入・変更しません）。

## セットアップ

```bash
make doctor   # 必要なツールが揃っているか確認する
make setup    # Git hooks を有効化し、.env が無ければ .env.example から作成する
direnv allow  # direnv を使う場合のみ。.envrc の読み込みを許可する
```

`make setup` は何度実行しても安全です（既存の `.env` は上書きしません）。

`target/` は放置すると数十 GB になります。14 日以上使っていないビルド成果物は
`cargo sweep --time 14` で削除してください（導入: `cargo install cargo-sweep`）。
worktree はそれぞれ別の `target/` を持つため、不要になった worktree は `git worktree remove` で
`target/` ごと消し、残している worktree は `cargo sweep -r --time 14 .claude/worktrees` でまとめて掃除します。

## ビルド

前提は Rust toolchain（cargo・rustfmt・clippy）です。MSRV は 1.100、edition は 2024 と決まっています（`D-2026-11-20-12`）。そのため stable の 1.100 以上が要ります。ルートの `Cargo.toml` の `rust-version` で 1.100 を指定し、CI も 1.100 で検査します。MSRV の方針は `docs/records/task-4-msrv-policy.md` に記録しています（判定は人が行います）。

workspace の members は 15 crate で、ルートの `Cargo.toml` に明示して並べています（glob にしません）。
段階 1 の 5 crate（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`）に、次の 10 個を足しています。
段階 2 の `frontend`・`webauthn-wasm` と、組込み先が担当する crate（`server`・`db-pg`・`db-fandhe`・`db-migrate`）は
この repo では置きません（`LIB-14`・`LIB-15`）。

`db-tests` の通常の依存は `core`・`secret`・`client` です。`client` への依存は、保存の口の契約ケースを組込み先が流すためのものです（`TASK-325`）。`client` から `core`・`db-tests` への依存は置きません（`LIB-16`）。

- `backend`（`fandhe-auth-backend`）: `TASK-9` の暫定の置き場として残しています（`D-2026-11-20-1`）。spec 上は段階 2 で、
  `LIB-15` の判定の記録までは中身を足しません（`D-2026-11-20-3`）。最初のリリースから除く仕組みは未決です（`Q-2026-11-20-1`）。
- `rp-stub`（RP の検証用 stub。`TASK-7`）: 試験専用で、段階 1 のリリースのメンバーではなく、どの crate からも依存しません。
  名前と置き場は仮称・暫定で、人が確定します。
- `console-stub`（console の検証用 stub。`TASK-8`）: 試験専用で、扱いは `rp-stub` と同じです。
- `it-harness`（結合試験のハーネスの枠。`TASK-10`）: 試験専用で、扱いは `rp-stub` と同じです。Host の構成要素のため、通常の依存に `minimal-host` があります（`TASK-716`）。構成は `docs/harness/integration.md` です。
- `e2e-harness`（passkey の E2E のハーネスの枠。`TASK-11`）: 試験専用で、扱いは `rp-stub` と同じです。構成は `docs/harness/e2e.md` です。
- `load-harness`（計測・負荷のハーネスの計測・集計・負荷の生成・対象の呼び出し・段階を変える実行・記録の出力の部品。`TASK-12`）: 試験専用で、どの crate からも依存されません。試験（dev）だけ `it-harness`・`minimal-host`・`rp-stub`・`secret`・`ring` に依存します。`minimal-host` への呼び出しは通信と DB を含まない測定です（`TASK-716`）。構成は `docs/harness/load.md` です。
- `trial-deps`（依存選定の試し実装。`TASK-4`・#35）: 試験専用で、どの crate からも依存されません。`crates/trial-deps/fuzz` は別 workspace で、`exclude` に入れています。
- `adapter-pg`（credential 登録・復旧コード消費の PostgreSQL 参照実装。`TASK-587`・`TASK-590`）: 試験専用（`publish = false`）で、本番の crate からは依存されません。本番の DB 実装・migration ではありません。試験の依存に `minimal-host` があり、DB 版の最小の組込み先を試験で組みます（`TASK-716`）。名前と置き場は仮称で、人が確定します。
- `minimal-host`（最小の組込み先・メモリの代替アダプター・模擬 Plugin の置き場。`TASK-716`）: 試験専用で、本番の crate・Plugin からは依存されません（試験専用の crate からの辺は、今は `it-harness` の通常の依存と、`load-harness`・`adapter-pg` の試験の依存だけ〔`D-2026-12-25-3` の (3)(h)〕）。依存は `core`・`secret`・`ring`（保存する秘密値の SHA-256 用と、下の試験用の証明書の鍵と署名）・`rcgen`（その証明書の組み立て）・`rustls`（下の試験用の外向き通信の TLS）と、試験だけの `db-tests` で、依存ポートの代替実装（固定値と失敗の注入）を持ちます。ストレージ契約のメモリ実装 `MemoryStore` は、外部接続の登録と、一度だけの消費（WebAuthn の state・デバイスコード・認可の保留・復旧コード・認可コード・招待と再招待・refresh の回転と再利用の検知）、登録の冪等の記録と照合、復旧の開始と復旧コードの失効・再発行、要求 ID つきの冪等な発行、署名鍵の登録と切り替え、本人の credential の登録状態の読み取り、認証セッションの作成・認証・延長・失効・一覧・スコープの保存・値の回転と入れ替え・再認証の記録（コード交換と refresh の回転は、通常のスコープを保存したセッションだけに許します）、refresh の系列 1 本の失効、通知つきの失効と送信 outbox の貸出・完了を持ちます（ほかの必須の操作は `Err(StoreError::Unknown)` を返します）。失効の操作が返った直後の参照・更新は失効後の状態を見ます。`fail_session_operation` で認証セッションの操作を失敗させられます（`tests/session_failure.rs`）。契約テストは認証セッション・refresh・失効と outbox・コード交換のセッションの有効性の表を crate 内の試験で流し、`tests/placement.rs` は一部の表と判定の流れを同じプロセス（同居）と子プロセス（分離）の 2 通りで流して比べます（このほかに、一部の契約は全部の表を流す入口 `suite` で流します。`docs/records/t718-items.md` の 2/10。残りの表は未実施です。分離の比較の記録は `docs/records/` の `TASK-719` の文書）。結果は〔仮想〕〔モック〕で、確定に数えません。名前と置き場は仮称で、人が確定します。模擬の外部ログイン Plugin `MockPlugin`（OIDC 型・OAuth 型）は起動前に `register_plugin` で登録でき、固有メソッドで開始と完了を返します。本体の開始から完了までの通しの流れは未実施です（入口が非公開で、Plugin の trait の形は未決です）。全ての代替を渡し、認可・招待・認可要求の保留・乱数・模擬 Plugin・認証セッションの公開の判定を続けて流して、依存の失敗で止まることを見る試験（`tests/judgement_flow.rs`）があります。結果は〔仮想〕〔モック〕で、確定に数えません。構成と使い方は `docs/records/task-716-minimal-host.md` です。試験専用の外向き HTTP クライアント `TestOutboundClient` と、実装をファクトリで受ける `OutboundHttp` の契約テストの入口 `run_outbound_contract`（今のケースは正常な応答・打ち切り・CA の限定・名前の照合・3xx を追わないこと・内容の符号化を付けないこと。3xx は、同じ実装へ 20 件ずつ続けて送り、生の口と `ConnectionOutbound` で包んだ口の件数を `OutboundReport::redirects` に残します。`TASK-401`）も持ちます。`TestOutboundClient` は `OutboundHttp` を実装せず Plugin に渡せない形で、固定したループバックの接続先にだけ送ります。同じ `TASK-401` で、接続の許可リストを必ず通す Plugin に渡す口 `TestPluginOutboundClient`・登録済みの宛先にだけ送る絞らない口 `TestUnscopedOutboundClient`（別の型で、接続プールも別）と、両方の口の組を受ける契約テストの入口 `run_plugin_outbound_contract`（代理の変数を入れた子プロセスで流します）も持ちます（どれも試験専用で、結果は〔モック〕で、確定に数えません）。本番の実装ではなく、記録は `docs/records/` の `TASK-401` の文書です。
- `third-party-host`（第三者の組込み先に見立てて契約テストを流す。`TASK-718`）: 試験専用で、どの crate からも依存されません。通常の依存は `core` と `secret` で、試験だけ `db-tests` と `client` に依存します。名前と置き場は仮称で、人が確定します。

crate の段階と一覧の記録は `docs/records/task-714-crate-stages.md` にあります（判定は人が行います）。

手順は次の順です。直接実行する場合のコマンドも併記します。

| 順 | `make` | 直接実行 | 内容 |
|---|---|---|---|
| 1 | `make build` | `cargo build --workspace --locked` | workspace 全体をビルドする |
| 2 | `make test` | `cargo test --workspace --locked` | 試験を流す（現時点で試験は 0 件） |
| 3 | `make fmt` | `cargo fmt --all` | 整形を適用する（ソースを書き換える） |
| 4 | `make lint` | `scripts/lint.sh` | rustfmt の差分検査・clippy `-D warnings`・crate 間の依存の向き・vendored の検査・本体の禁止の依存の検査（`make lib-deps` と同じ。末尾で呼ぶ）・DB 実装への依存の検査・openssl の根・直接宣言・JWT の backend・JWT の feature の検査（`ssl-roots`・`ssl-direct`・`jwt-backend`・`jwt-features`。末尾で呼ぶ）・ライセンスの例外 2 件（`r-efi`・`libfuzzer-sys`）の前提の検査（`license-exceptions`。末尾で呼ぶ）・認証コアの禁止の依存の検査（`core-deps`。末尾で呼ぶ）・秘密値の型の crate の依存と参照の検査（`secret-deps`。末尾で呼ぶ）・`deny.toml` の設定の値の検査（`deny-settings`）・署名鍵の部品の HTTP の枠組みへの依存の検査（`sign-deps`。末尾で呼ぶ）・本体と共通部品の接続先ごとの SDK への依存の検査（`plugin-sdk`。末尾で呼ぶ） |
| 5 | `make crate-deps` | `scripts/check-crate-deps.sh` | crate 間の依存の向きを許可表と照合し、member を `.claude/rules/coding-rust.md` の表とも照合し、`publish` の形も区分と照合する。試験専用でない crate の依存解決に試験専用の crate が推移で現れても失敗にする |

約束:

- `--locked` を付け、`Cargo.lock` の外を解決しません
- `--all-features` でビルド・試験をしません（`DPOL-31`）
- crate を足すときは次の 3 つを同じ変更で行い、いずれも利用者の確認を経ます。`Cargo.toml` の members、
  `scripts/check-crate-deps.sh` の許可表、`LIB-15` の基準の記録。許可表に無い member があると検査は失敗します（fail-closed）
- CI では、`make build` と試験の組 1（`make test-ci-1`）を `build-test` ジョブで、組 2（`make test-ci-2`）を `build-test-2` ジョブで流します（`make test` と同じ試験を 2 つに分けた形。名前は暫定）。`make lint` は CI の `lint` ジョブで流します（TASK-6）
- ターゲット名 `build`・`test` は暫定で、人が確定します

確認した結果は `docs/records/task-3-build-check.md` に残しています（判定は人が記録します）。

## コマンド

| コマンド | 直接実行 | 内容 |
|---|---|---|
| `make help` | `scripts/help.sh` | 操作の一覧を表示する |
| `make doctor` | `scripts/doctor.sh` | 開発環境を診断する |
| `make setup` | `scripts/setup.sh` | Git hooks 有効化と `.env` 雛形の配置 |
| `make check` | `scripts/check.sh` | editorconfig-checker + shellcheck + 暗号の自作の走査（`make crypto-scan` と同じ）+ `ci-complete` の `needs` の検査（`make ci-needs` と同じ）+ 秘密値の型の実装の数の走査（`make secret-impl` と同じ）+ 契約テストの語・契約 trait の crate の SQL／ロック／誤りコード・汎用 CRUD の trait の走査（`make db-contract` と同じ）+ 監査の記録の内部 ID の走査（`make audit-ids` と同じ）+ 表への書き込みの走査（`make db-writes` と同じ）+ 試験用の経路と入力の経路の走査（`make test-paths` と同じ）+ 認証コアの直接の呼び出しの走査（`make core-calls` と同じ）+ ブラウザ側のストレージ API の使用の走査（`make storage-api` と同じ）+ 値の SQL への埋め込みの走査（`make sql-embed` と同じ）+ 秘密値の取り出しの呼び出し箇所と一覧の照合（`make secret-expose` と同じ）+ `Set-Cookie` を組み立てる箇所の走査（`make set-cookie` と同じ）+ console の分離の走査（`make console-iso` と同じ）+ 本人 ID の出口の走査（`make pid-exits` と同じ）。ソースは変更しない |
| `make fmt` | `cargo fmt --all` | rustfmt で整形を適用する（ソースを書き換える） |
| `make lint` | `scripts/lint.sh` | rustfmt の差分検査 + clippy `-D warnings` + crate 間の依存の向きの検査 + vendored の検査 + 本体の禁止の依存の検査（`lib-deps`）+ DB 実装への依存の検査（`db-deps`。DPOL-7）+ openssl の根・直接宣言・JWT の backend の検査（`ssl-roots`・`ssl-direct`・`jwt-backend`。DPOL-10・DPOL-11・TASK-665 5/6）+ JWT の feature の検査（`jwt-features`。DPOL-17・TASK-669 4/4）+ ライセンスの例外 2 件（`r-efi`・`libfuzzer-sys`）の前提の検査（`license-exceptions`。TASK-673 3/6）+ 認証コアの禁止の依存の検査（`core-deps`。DPOL-1・TASK-659 5/8）+ 秘密値の型の crate の依存と参照の検査（`secret-deps`。DPOL-41・TASK-686 3/6）（CI の `lint` ジョブと同じ契約。`rsa-absent` は cargo-deny が要るため `lint` ジョブの別 step）。#7500 から `deny.toml` の設定の値の検査（`deny-settings`）も流す。署名鍵の部品の HTTP の枠組みへの依存の検査（`sign-deps`。SIGN-62・TASK-792 1/6）も末尾で流す。本体と共通部品の接続先ごとの SDK への依存の検査（`plugin-sdk`。PLG-27・TASK-739 8/10）も末尾で流す |
| `make crate-deps` | `scripts/check-crate-deps.sh` | crate 間の依存の向きを許可表と照合し、member と `coding-rust.md` の表の食い違い・`publish` の形と区分の食い違い・試験専用でない crate の依存解決への試験専用 crate の混入（推移を含む）も失敗にする（外部の禁止 crate は `make lib-deps`、RP 向けの DB 実装への非依存は `make db-deps`） |
| `make lib-deps` | `scripts/check-lib-deps.sh` | 本体の crate（core・secret・db-tests・client）の通常の依存（normal・build。既定 feature + `PROD_FEATURES`）に、禁止の crate（Plugin・組込み先・SDK・HTTP サーバー・HTTP クライアントの具象 crate（`reqwest`・`ureq`・`isahc`・`surf`）・`web-sys`・DB ドライバー・非同期ランタイム）が 0 件かを `cargo tree` で検査する（LIB-2・TASK-714）。禁止の表は〔提案〕・暫定。全 feature の走査は参考の警告。表が空・表が本体の crate 自身に当たる・対象が無い・`cargo tree` の失敗は検査不能（2）。陰性対照つき。`make lint` の末尾からも呼ぶ（#5164）。`deny.toml` の bans の一覧は TASK-668 のまま。名前は暫定 |
| `make core-deps` | `scripts/check-core-deps.sh` | `fandhe-auth-core` の依存（推移を含む）に DPOL-1 の分類の禁止の crate と検索・LLM の禁止（`scripts/search-llm-deny.txt`。SECR-28・TASK-521 2/4）が 0 件かを `cargo tree` と自己試験で確かめる（DPOL-1・TASK-659 2/8・4/8）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。cargo が要るため `make check` には入れない。`make lint` の末尾で流れ、CI の lint ジョブで実行される（#1673）。名前は暫定 |
| `make secret-deps` | `scripts/check-secret-deps.sh` | 秘密値の型の crate（`fandhe-auth-secret`）の全 feature の依存（normal・build・全 target）が許可の表の名前だけで禁止の依存が 0 件、直接の normal・build の宣言が `serde`（`default-features = false` で、`features` に挙げるのは `alloc` だけ）に限られ、同名の package が `crates/secret` の 1 件だけ、`core`・`client`・`db-tests` に normal の辺があるかを `cargo tree`・`cargo metadata` と自己試験で確かめる（DPOL-41・TASK-686 3/6）。`backend` の辺は結果を出すだけで合否に入れない。cargo と `python3` が要る。許可の表は暫定。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。`make lint` の末尾でも流れる。名前は暫定 |
| `make core-calls` | `scripts/check-core-calls.sh` | `fandhe-auth-core` の本番ソースに時刻・乱数・ファイル・ネットワークの直接の呼び出しと検索・LLM の呼び出し（規則 K7。SECR-28）が 0 件かを字句で走査する（DPOL-1・TASK-659 3/8・4/8）。git と python3 3.11 以上が要り、cargo は要らない。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。発見的で人のレビュー（TASK-83）の代わりにならない。`make check`（CI の `check` ジョブ）からも呼ばれる。名前は暫定 |
| `make db-deps` | `scripts/check-db-deps.sh` | RP 向け・共有型・frontend の crate（今は `client`・`rp-stub`。`types`・`frontend` は足されたら効く）と、契約テストの本体 `db-tests`（DPOL-37・TASK-684 4/8）の推移の依存（normal・build・dev・全 feature）に、`fandhe-auth-db` 系・`adapter-pg`・`minimal-host`・外部の DB ドライバーが 0 件かを `cargo tree` と陰性対照で確かめる（DPOL-7・TASK-663 2/4）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。CI の `lint` ジョブ（`make lint` の末尾）から呼ばれる（TASK-663 4/4）。名前は暫定 |
| `make plugin-sdk` | `scripts/check-plugin-sdk.sh` | 本体の 4 crate と OIDC 共通部品（`plugin-oidc`）の推移の依存（normal・build・dev・全 feature）に接続先ごとの SDK（`check-lib-deps.sh` の表の区分 `sdk` と補いの行）が 0 件かを `cargo tree` と自己試験で確かめる（PLG-27・TASK-739 8/10）。一覧に無い Plugin の crate は検査不能（2）。`make lint` の末尾から呼ばれる。名前は暫定。表と限界は `docs/rules/makefile/plugin-sdk-contract.md` |
| `make sign-deps` | `scripts/check-sign-deps.sh` | 署名鍵の部品を持つ crate（`core`・`db-tests`・`adapter-pg`・`minimal-host`）の推移の依存（normal・build・全 feature）に HTTP の枠組み（`check-lib-deps.sh` の表の区分 `http`）が 0 件かを `cargo tree` と自己試験で確かめる（SIGN-62・TASK-792 1/6）。区分の無い member・部品の所在の表の欠けは検査不能（2）。`make lint` の末尾から呼ばれる。名前は暫定。区分と限界は `docs/rules/makefile/sign-deps-contract.md` |
| `make db-writes` | `scripts/check-db-writes.sh` | RP 向け・共有型・frontend の crate（今は `client`・`rp-stub`）のソースに、SQL の書き込み・DDL（W1。表の名前は問わない）・ストレージ契約の名指し（W2）・`*.sql`（W3）が 0 件かを走査と陰性対照で確かめる（DPOL-7・TASK-663 3/4）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。CI の `check` ジョブ（`make check` の末尾）から呼ばれる（TASK-663 4/4）。名前は暫定 |
| `make storage-api` | `scripts/check-storage-api.sh` | `crates/` の全ファイル（コードとアセット）に、ブラウザ側のストレージ API の使用（B1 名前・B2 web-sys 等の型・B3 feature 名）が 0 件かを走査と自己試験で確かめる（TASK-190 6/8・PKEY-9）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。CI の `check` ジョブ（`make check`）からも呼ばれる。発見的で人のレビュー（TASK-83）の代わりにならず、PKEY-9 を満たしたとは扱わない。名前は暫定 |
| `make sql-embed` | `scripts/check-sql-embed.sh` | sqlx に依存する crate の全 `*.rs` に、値を SQL へ文字列で埋め込める口（Q1 `AssertSqlSafe`・Q2 `leak`・Q3 クエリビルダー・Q4 生の文の API）が 0 件かを走査と自己試験で確かめる（TASK-632 1/6・AUDB-44。名前は暫定）。終了コードは 0 合格・1 違反・2 検査不能（直接実行のとき）。参照実装の合格は組込み先の合格に数えず、AUDB-43 を確定にしない |
| `make secret-expose` | `scripts/check-secret-expose.sh` | 秘密値の取り出し（`expose`・`expose_*`・`reveal`・`reveal_*`）の呼び出し箇所（全 member の `src/` と `build.rs`。`cfg(test)` の外）が `scripts/secret-expose-list.txt` と一致するかを確かめる（TASK-515 3/4・SECR-16）。試験の範囲は件数だけの参考。終了コードは 0 一致・1 不一致か自己試験の失敗・2 検査不能（直接実行のとき）。`make check`（CI の `check` ジョブ）からも呼ばれる。発見的な走査で人のレビュー（TASK-83）の代わりにならず、SECR-16 を確定にしない。名前は暫定 |
| `make set-cookie` | `scripts/check-set-cookie.sh` | `Set-Cookie` を組み立てる・付ける箇所が、認証 Cookie の発行と消去の部品（`crates/core` の `session_cookie`）と `state` の Cookie の部品（`crates/client` の `set_cookie`）の中だけかを本番メンバーで走査する（SESS-1・CSRF-49・TASK-214 5/8・TASK-321 2/6）。試験の範囲は件数だけの参考。終了コードは 0 合格・1 違反か自己試験の失敗・2 検査不能（直接実行のとき）。`make check`（CI の `check` ジョブ）からも呼ばれる。発見的な走査で人のレビュー（TASK-83）の代わりにならず、SESS-1 を確定にしない。名前は暫定 |
| `make console-iso` | `scripts/check-console-iso.sh` | console 固有の表（T1）・console の stub の名前（N1・N2）・stub への依存（D1〜D3）、会話 session の識別子との混同（C1〜C3）が 0 件かを走査と自己試験で確かめる（TASK-239 1/4〜3/4・SESS-41・SESS-42。発見的な走査で、人のレビュー（TASK-83）の代わりにならない。`make check`（CI の `check` ジョブ）からも呼ばれる。名前は暫定） |
| `make ops-impl` | `scripts/check-ops-impl.sh` | 本体の repo に運用の実装（配備・監視の定義、SQL・migration、実行ファイル、待ち受け・常駐、DDL・接続 URL、監視などの crate、配備のコマンド）が無いかを走査する（LIB-18・TASK-719 4/6）。範囲と限界は `docs/rules/makefile/ops-impl-contract.md`。終了コードは 0 合格・1 違反か自己試験の失敗・2 検査不能（直接実行のとき）。`make check`・CI には結線していない。発見的な走査で人のレビュー（TASK-83）の代わりにならず、LIB-18 を確定にしない。名前は暫定 |
| `make no-vendored` | `scripts/check-openssl-vendored.sh` | `openssl-sys` の `vendored` feature が 0 件かを `cargo tree -e features` で検査する。合否は試験専用メンバーを除いた本番対象メンバーの normal・build 依存に限る。feature は既定 + 環境変数 `PROD_FEATURES`（`<crate>/<feature>` のカンマ区切り。無ければ空）で、全 feature と試験専用メンバーを含む走査は参考の警告、dev 依存は対象外。メンバーが本番・試験専用のどちらの表にも無ければ検査不能（2）。静的リンクを強いる設定（環境変数と repo の `.cargo/config*` の `[env]` の `OPENSSL_STATIC`・`<TARGET>_OPENSSL_STATIC`・`PKG_CONFIG_ALL_STATIC`・`<TARGET>_PKG_CONFIG_ALL_STATIC`。上流が実際に読むのは、openssl-sys 0.9.117 が `OPENSSL_STATIC` と大文字・`_` 化した `<TARGET>_OPENSSL_STATIC`、pkg-config 0.3.34 が接頭辞なしの `OPENSSL_STATIC` と `PKG_CONFIG_ALL_STATIC`。`<TARGET>_PKG_CONFIG_ALL_STATIC`・ハイフン入りの名前・接尾辞の `OPENSSL_STATIC_<target>`・`PKG_CONFIG_ALL_STATIC_<target>` は上流が読まないが、安全側に多めに数える。上流の版を上げたら確かめ直す）が 1 件でもあれば違反（R4）で、本番の木の `openssl-sys` の件数と版の記録の要否を参考として出す。違反（1）と検査不能（2）を終了コードで分けられるのはスクリプトを直接実行したときだけで、`make` 経由では GNU Make が中のコマンドの 1 も 2 に変える（陰性対照つき。DPOL-13・TASK-667。名前は暫定） |
| `make ssl-roots` | `scripts/check-openssl-roots.sh` | `openssl`・`openssl-sys` の逆依存の根が許可表（`webauthn-rs-core`・`webauthn-attestation-ca` と、`openssl-sys` の親としての `openssl`。正確な名前）の中だけかを `cargo tree --prefix depth` で検査する。直接の親を照合し、来源が crates.io でない親（path・git）は表の名前でも違反。範囲は `no-vendored` の走査 A と同じ（試験専用メンバーを除く本番メンバー・normal と build・既定 feature + `PROD_FEATURES`）。全 feature・全メンバーの走査は参考の警告。許可表と読みは〔提案〕で暫定（決めるのは人）。終了コード 0 合格・1 違反または自己試験の異常・2 検査不能。CI の `lint` ジョブ（`make lint` の末尾）から呼ばれる（DPOL-10・DPOL-11・TASK-665 2/6。名前は暫定） |
| `make ssl-direct` | `scripts/check-openssl-direct.sh` | `openssl`・`openssl-sys` の直接宣言が本番の `Cargo.toml`（ルートと本番メンバー）に 0 件かを検査する。`Cargo.toml` を tomllib で構造として読み（dependencies・dev・build・`target.*`・`workspace.dependencies`・`patch`・`replace`、別名の `package`、`_` と `-` の揺れ）、`cargo metadata --no-deps` の依存名も照合する。試験専用メンバー・別 workspace（`crates/trial-deps/fuzz`）は参考の警告。規則は〔提案〕で暫定（決めるのは人）。終了コード 0 合格・1 違反または自己試験の異常・2 検査不能。CI の `lint` ジョブ（`make lint` の末尾）から呼ばれる（DPOL-10・DPOL-11・TASK-665 3/6。名前は暫定） |
| `make test-paths` | `scripts/check-test-paths.sh` | 試験用の経路を示す feature 定義・`cfg(…)` の分岐と、環境変数・設定・引数・ヘッダの入力の経路（規則 E1〜E6。本番の領域は `mod` の木と `cfg(test)` の項目の外）を走査する（`DPOL-28`・`DPOL-30`・`DPOL-32`・`HOST-22`。TASK-676 2/8・3/8）。`Cargo.toml` を tomllib で、ソースを字句解析して述語を閉じ括弧まで読み（複数行の `cfg_attr`・`cfg!`・入れ子を含む。文字列・コメントの中は数えない）、規則 F1〜F5（語の表への一致・未定義の feature・既知でない cfg 名・`any(test, …)`・`debug_assertions`）が本番メンバー（ルートの `Cargo.toml` を含む）で 0 件かを見る。試験専用メンバーは `T:` の参考。許可リストは 1 件だけで、規則 E4 が `crates/plugin-oidc/src/outbound.rs` の小文字の通常の文字列リテラル（接頭辞・エスケープなし） `content-type`・`accept`・`authorization`（完全一致）を数えない（当たった件数を出し、どれかが実体に無ければ終了コード 2。利用者の決定。`D-2026-12-24-7`）。`.cargo/config*` の存在・未知のメンバー・番兵の欠け・読めない形は終了コード 2。自己試験つき。規則・語の表・名前は〔提案〕で暫定。発見的で人のレビュー（TASK-83）の代わりにならない。`make check`（CI の `check` ジョブ）からも呼ばれる（8/8・#368） |
| `make jwt-backend` | `scripts/check-jwt-backend.sh` | JWT の署名・検証が `aws-lc-rs`・`ring` に限られることを検査する。本番の木（ssl-roots の走査 A と同じ範囲）で、JWT の crate の下の推移閉包（`(*)` の省略を辺の集合で補う）に openssl 系・別の暗号 backend が無く `aws-lc-rs`・`ring` があること、表に無い JWT の crate・本番メンバーの直接の別 backend が無いことを確かめる。JWT の crate が 0 件でも合格（署名は口で受ける）。参考の B・C は警告。規則は〔提案〕で暫定（決めるのは人）。終了コード 0 合格・1 違反または自己試験の異常・2 検査不能。CI の `lint` ジョブ（`make lint` の末尾）から呼ばれる（DPOL-10・DPOL-11・TASK-665 4/6。名前は暫定） |
| `make jwt-features` | `scripts/check-jwt-features.sh` | `jsonwebtoken` の暗号 backend の feature が `aws_lc_rs` だけであることを `cargo tree -e features` で検査する。本番の木（`ssl-roots` の走査 A と同じ範囲）で、`jsonwebtoken` の節に `rust_crypto`（`rsa` を引く）が無く `aws_lc_rs` があること、許可の表（`aws_lc_rs`・`use_pem`・`default`）の外の feature が無いことを確かめる。`jsonwebtoken` が 0 件でも合格だが `DPOL-17` を満たしたとは言わない。参考の B（全 feature）・C（試験専用メンバーを含む）・D（C に dev の辺を加える）は警告。規則は〔提案〕で暫定（決めるのは人）。終了コード 0 合格・1 違反または自己試験の異常・2 検査不能。`make lint` の末尾で流れ、CI の lint ジョブで実行される（TASK-669 4/4。DPOL-17・TASK-669 1/4。名前は暫定）。RP 向け crate（`fandhe-auth-client`）が走査の範囲に無ければ 2（TASK-669 3/4）。 |
| `make rsa-absent` | `scripts/check-rsa-absent.sh` | 本番 crate 全体で `rsa`（RUSTSEC-2023-0071）が 0 件であることを 2 経路で検査する。B1: 厳格版 `deny.toml` の bans の `banned` 診断（`--format json`。終了コードは `wildcard` 等で 2 になるため使わない）。T1: `cargo tree -e normal,build --target all -i rsa`（本番メンバー + `PROD_FEATURES`。「一致なし」または木が空のときだけ合格）。C1: `deny.toml` の `rsa` の項目（版なし・`wrappers` なし）と `[graph]` が `all-features = true` だけであること。workspace 全体の bans の `rsa` 以外の error・warning は参考の件数で、残る間は `DPOL-18` を満たしたとは言わない。規則は〔提案〕で暫定（決めるのは人）。終了コード 0 合格・1 違反または自己試験の異常・2 検査不能。CI の lint ジョブの別 step で実行される（cargo-deny が要るため `make lint` には入れない。TASK-669 4/4。DPOL-18・TASK-669 2/4。名前は暫定）。RP 向け crate（`fandhe-auth-client`）が走査の範囲に無ければ 2（TASK-669 3/4）。RP 向け crate（`fandhe-auth-client`）を根にした bans の error（全 code）が 1 件以上なら違反（規則 RB。`DPOL-21`・TASK-370 6/8）。 |
| `make license-exceptions` | `scripts/check-license-exceptions.sh` | `deny.toml` の例外（`r-efi@=7.2.0` の LGPL と `libfuzzer-sys@=0.4.13` の NCSA）の前提を検査する（`cargo metadata --locked --all-features` と `Cargo.lock` で `r-efi` が crates.io 由来・7.2.0（ほかに例外を使わない 5.3.0 だけを認め、5.3.0 と `webauthn-`・`openssl` で始まる package に届いてよいのは `minimal-host` だけ。#8328）・`MIT OR Apache-2.0 OR LGPL-2.1-or-later` の 3 項の OR であること、`libfuzzer-sys` が crates.io 由来・0.4.13・`(MIT OR Apache-2.0) AND NCSA` で `crates/trial-deps/fuzz` の外に無いこと、`deny.toml` の例外がこの 2 件だけで別の例外のファイルが無いこと、`[licenses]` の節が想定の形で `allow` に既知でない項目が無いこと。DPOL-22・DPOL-24・TASK-673 3/6）。`make lint` の末尾からも呼ぶ。自己試験つき。`cargo deny` 単独の実行では例外がそのまま効く。名前は暫定。終了コード 0 / 1（違反か自己試験の失敗）/ 2（検査不能）。追跡された `Cargo.toml` が検査する workspace の外にあれば違反（#7500） |
| `make audit-cfg` | `scripts/check-audit-config.sh fetch` | 取得の前の段（`CARGO_HOME` は未設定か空だけ）。cargo-audit が読む設定（cwd の `.cargo/audit.toml`・`CARGO_HOME` の `audit.toml`・repo 内の同名ファイル）が無いこと（承認済みは無し）を検査する。cargo-audit 0.22.2 の読み込み先の実測に基づき、版が違えば検査不能（2）。cargo-audit は流さない（DPOL-34・TASK-679。名前は暫定） |
| `make audit-cfg-nofetch` | `scripts/check-audit-config.sh no-fetch` | 取得なしの段。上に加えて、advisory-db が git の作業ツリーの最上位で advisory が 1 件以上あり、変更（未追跡・無視されたファイルを含む）が無いことを確かめる（DPOL-33・DPOL-34・TASK-679。名前は暫定） |
| `make audit-fetch` | `scripts/fetch-advisory-db.sh` | advisory DB の取得を 1 回に固定する入口（DPOL-33・TASK-679 1/4。名前は暫定）。git で 1 回だけ取得し、cargo-deny 用の DB は cargo-audit 用の DB からローカルで埋めて同じ commit にそろえる。変更のある DB・fast-forward できない DB は消さず 2 で止める。通信する |
| `make deny-expiry` | `scripts/check-deny-expiry.sh` | `deny.toml` の例外ごとの期限（直前のコメントの塊の `# 期限: YYYY-MM-DD`。UTC の日）を UTC の今日と比べる（DPOL-20・TASK-671 2/4。名前・規則 X1〜X5・A1〜A3 は暫定）。承認の根拠の行（`# 承認の根拠: <役割>の決定（<日付>。<決定 ID> の <項>）`。TASK-671 4/4）の欠け・形の誤り（役割が利用者・利用者が指名した人以外・未来の日付等）・塊に属さない行も 1。人の承認であることと決定 ID の実在は確かめない。期限切れ（当日は合格）・見出しの欠け・値の誤り・塊に属さない見出し・別の例外のファイルは 1、例外の行の形を読めないときは 2。自己試験つき。`make audit-run` から呼ぶ。`make lint` へは結線していない。CI では `make audit-run` 経由で `deps-audit` ジョブから走る（TASK-680 2/6） |
| `make deny-settings` | `scripts/check-deny-settings.sh` | `deny.toml` の licenses の例外以外の設定が認めた値のままかを検査する（`ignore` は空、`skip`・`skip-tree` と未知のキー・表は違反。DPOL-20・#7500。名前・規則 V1〜V4 は暫定）。値を変えるときは、人の承認と同じ PR で期待値も直す。`make lint`・`make audit-run` からも呼ぶ。自己試験つき。終了コード 0 / 1（違反か自己試験の失敗）/ 2（検査不能） |
| `make audit-run` | `scripts/run-dependency-audit.sh` | 取得なしの依存の監査の実行の入口（DPOL-33・TASK-679 2/4。名前は暫定）。cargo-deny の 4 検査と cargo-audit を、ルートと `crates/trial-deps/fuzz` の 2 つの lockfile で流す。cargo-deny は `--locked --disable-fetch`、cargo-audit は `--no-fetch --file Cargo.lock`（cargo-audit に `--locked` は無い）。前に `make audit-fetch`。0 全て合格・1 検出あり・2 検査不能。`deny.toml` の例外の期限・設定の値・例外の前提の確認も含み、crates.io の index を読めない実行は 2（#7500。`cargo`・`jq` が要る） |
| `make it-db` | `scripts/it-db.sh` | ハーネスの DB 結合試験（Docker 必須・`#[ignore]` の試験を流す。CI では流さない。名前は暫定） |
| `make it-db-ci` | `scripts/it-db-ci.sh` | CI の DB ジョブの入口（Docker・Docker Compose・openssl 必須・枠の試験 `db_job_frame` と関数の実行権限の点検 `function_privilege_pg` だけを流す。どちらかが一致 0 件か、点検の必要な試験が無ければ失敗。名前は暫定） |
| `make e2e-chrome` | `scripts/e2e-chrome.sh` | ハーネスの Chrome の E2E（chromedriver 必須・`#[ignore]` の試験を流す。結果は〔仮想〕。CI では流さない。名前は暫定） |
| `make e2e-firefox` | `scripts/e2e-firefox.sh` | ハーネスの Firefox の E2E（geckodriver と Firefox 本体が必須。仮想 authenticator の WebDriver エンドポイントが使える組み合わせであること〔記録のある組み合わせは Firefox 156〜158 + geckodriver 0.37.1。2 つの pref は `moz:firefoxOptions.prefs` で渡す。この repo では未実行〕・`#[ignore]` の試験を流す。結果は〔仮想〕。CI では流さない。名前は暫定） |
| `make load-trial` | `scripts/load-trial.sh` | 計測・負荷のハーネスの小さな試し実行 `trial_run`（Docker 不要・stub が相手・負荷の記録の本文を標準出力に出す・0 件は失敗。結果は〔仮想〕。CI では流さない〔同じ試験は `make test` に入っている〕。名前は暫定。手順は `docs/harness/load.md`） |
| `make scan-report` | `scripts/scan-report.sh` | 試験の後処理の走査（検出力の対照つき。TASK-500 5/6）の結果の要約だけを出す。固定の語彙と件数だけで、要約が揃わなければ失敗。CI の `build-test` でも流す。走査は発見的で、`AAUD-30`・`AAUD-31` の確定ではない。名前は暫定 |
| `make jwt-accept` | `scripts/jwt-accept.sh` | 下流を接続する前の受け入れ試験（client の偽の口〔モック〕と core の発行経路）を流し、件数だけを出す。0 件一致は失敗。CI では専用の step を持たず、同じ試験が `make test-ci-1`（`make test` の組 1）で流れる。`SIGN-48`・`SIGN-51` の確定ではない。名前は暫定 |
| `make test-ci-1`・`make test-ci-2` | `scripts/ci-test-group.sh 1`・`2` | CI の試験を 2 組に分けて流す。組 2 は名指しの重い統合試験、組 1 は残りの全部と doctest。流した対象がその組の一覧と 1 対 1 でなければ失敗。`jq` が要る。ローカルでは `make test` が全部を流す。名前は暫定 |
| `make ci-timing` | `scripts/ci-timing.sh report` | CI のジョブごとの実行時間の記録を取る（GitHub の REST の GET だけ。gh の認証・jq・ネットワークが要る。CI 外。形式と読み方は `docs/records/task-6-ci-timing.md`。名前は暫定） |
| `make spec-count` | `scripts/spec-status-count.sh` | spec の 04-behavior の振る舞いの行を数え、README のステータスサマリーの表と突き合わせる（一致は材料で判定ではない。読むだけ。spec 未取得なら 2。make check・CI には入れない）（`TASK-74` 4/6・`ACPT-7`。spec の取得が要る。CI 外。名前は暫定） |
| `make spec-check` | `scripts/spec-status-check.sh` | spec の 04-behavior の確定の根拠・仮想の合格・確定の記録を数える全行の検査（該当ありは 1・検査不能は 2。読むだけ。変更の検査は直接 `scripts/spec-status-check.sh --base <base> <head>`。結果は材料で判定ではない。CI 外）（`TASK-74` 5/6・`ACPT-7`。spec の取得が要る。名前は暫定） |
| `make fault-trial` | `scripts/fault-trial.sh` | 障害注入のハーネスの試し実行 `fault_trial`（Docker 不要・基準線と注入ありの 2 つの記録の本文を標準出力に出す・0 件は失敗。結果は〔仮想〕。CI では流さない〔主試験は `make test` に入っている〕。名前は暫定。手順は `docs/harness/fault-injection.md`） |
| `make api-diff` | `scripts/check-api-diff.sh` | 基準の rev との公開 API の差分の検査（`LIB-8`・`TASK-717` 2/8）。`API_BASELINE_REV=<rev>` が必須（既定値なし。無ければ 2）。`python3` 3.11 以上（`tomllib`。lint の水準の検査が使う。`make doctor` が確かめる）、`cargo-semver-checks`（主。合否を決める）と `cargo-public-api`（補完。同じ経路の公開関数の署名の文字列が変わったものを数えるだけで、互換かどうかは判定しない。`const` 化・`unsafe` を外す変更は除く。引数の型の変更を主が見逃す版の穴を埋める）が要る。自己試験つき。終了コード 0 破壊的変更も未判定の署名の変化も無い・1 `cargo-semver-checks` が破壊的と判定・2 検査不能・3 署名が変わっていて互換かどうかを人が確かめる。CI の `api-diff` ジョブは `API_DIFF_SEMVER_ONLY=1` で `cargo-semver-checks` だけを流す（基準は PR の base の先端。`cargo-public-api` の補完と終了コード 3 はローカルのみ。`API_DIFF_SEMVER_ONLY=1` は `GITHUB_ACTIONS=true` のときだけ受け付けるが、これは誤用よけで保証ではない。base と版が同じ crate は `--release-type minor`、版を上げた crate だけ上げ幅から判定し、版を上げずに公開 API を壊す PR は CI で失敗する。`D-2026-12-17-2`・`D-2026-12-17-3`）。`cargo-semver-checks` の lint の水準を書き換える設定（`package.metadata`・`workspace.metadata`・`[lints]` 系の `cargo-semver-checks` のキー）が、HEAD 側にも基準側にも、workspace のメンバーとルートの `Cargo.toml`（`cargo metadata --no-deps` の集合。メンバー外は数えない）に 1 つでもあれば 2（緩めは人の例外の承認が要る。TOML として読めない形も 2。2026-12-17 の利用者の選択。spec の記録は `D-2026-12-17-4`）。名前は暫定。記録は `docs/records/task-717-versioning.md` |
| `make lib-api` | `scripts/check-lib-api.sh` | 本体の 4 crate の公開 API を責務表の区分へ分類し（対応表 `scripts/lib-api-classes.txt`。書き手の提案で、確定は人）、`LIB-3` の走査（型の経路の根が `std`・`core`・`alloc`・本体の 4 crate の外なら違反）をする（`LIB-1`・`LIB-3`・`TASK-717` 追記）。`cargo-public-api` と nightly が要る。自己試験つき。終了コード 0 区分の無い項目も `LIB-3` の違反も 0 件・1 どちらかが 1 件以上・2 検査不能。CI では流さない。名前は暫定。判定の関数の試験は `make test-hooks` の part 17。記録は `docs/records/task-717-versioning.md` |
| `make provider-api` | `scripts/check-provider-api.sh` | OIDC Provider の 7 つの口の公開 API の走査（`OPRV-74` の静的な期待。`TASK-779`。対象は `fandhe-auth-core`。対応表 `scripts/provider-api-entries.txt` は書き手の分類で、確定は人）。`cargo-public-api`・nightly・python3 3.11 以上が要る。自己試験つき。終了コード 0 合格・1 違反か自己試験の異常・2 検査不能、または違反 0 件だが公開の口が 0 件（`result:` の行で区別。今は後者）。CI では流さない。名前は暫定。判定部の試験は `make test-hooks` の part 41。記録は `docs/records/task-779-api-scan.md` |
| `make deprecation` | `scripts/check-deprecation.sh` | 破壊的変更時の `deprecated` の規則の検査（`LIB-9`・`TASK-717` 4/8）。`API_BASELINE_REV=<rev>` が必須（既定値なし。無ければ 2）。`cargo-semver-checks` が要る。削除された公開項目が基準の木で `#[deprecated]`（`since`・`note` つき）を持ち、`since` が基準の版以下で、版が major に上がっていることを見る（`DP0`〜`DP3`。書き手の提案で、確定は人）。公開の事実・移行期間の長さ・変更記録は見ない（人の確認の手順は記録に書いた）。自己試験つき。終了コード 0 違反も検査不能も無い・1 違反・2 検査不能。CI では流さない。名前は暫定。判定の関数の試験は `make test-hooks` の part 20。記録は `docs/records/task-717-deprecation.md` |
| `make pg-check` | `scripts/dev-pg-check.sh` | 開発・検証用 PostgreSQL の起動の確かめ（起動中のインスタンスが対象。起動・停止はしない。CI では流さない。名前は暫定） |
| `make secret-scan` | `scripts/hooks/secret-scan.sh --tracked` | 追跡ファイル全体の秘密情報の混入検査（検査のみ。値は出さず件数で判定。`.env` 系の名前の検査は全パスに掛かり、本文の走査の除外は、検出器の repo の `skills-lock.json` に登録された `.agents/skills/<名前>/` だけで、本文の走査にだけ効く〔`*.lock`・`.claude/skills/` は除外しない。#6000。登録名のディレクトリの下は既存ファイルへの追記・新規ファイル・リネームによる移動も走査されない残る限界で、TASK-6・#6000 で追跡し人のレビューで確かめる〕。ローカルの走査（検出器と走査対象が同じ checkout）では、HEAD にコミット済みの一覧・作業ツリーの一覧・index の一覧のすべてに登録された名前（共通部分）だけを除外し、一部にしか無い名前は走査する。CI では保護された main の検出器の一覧の名前だけを使い、PR の head の一覧から名前を足さない（head の index の一覧は検証し、不正なら 2。除外は検出器の一覧と head の index の一覧の共通部分だけで、PR が登録を削除した名前は走査する）。index は走査の最初に固定し、走査中に変われば 2。`secret scan (tracked files)` ジョブが `scripts/secret-scan-ci.sh` 経由で呼ぶ〔#51〕。名前は暫定） |
| `make scan-canary` | `scripts/secret-scan-canary.sh` | `make secret-scan` の陰性対照（ダミーで検出器が 1 を返し、`--summary` の集計行が期待と完全に一致し、ダミー値が出力に無いことを確かめる。何も変更しない。名前は暫定） |
| `make test-hooks` | `scripts/hooks/test-hooks.sh`（入口。本体は `test-hooks-N.sh`、共有部は `test-hooks-core.sh`・`test-hooks-lib.sh`・`test-hooks-sc-lib.sh`） | フックスクリプト自体の回帰テスト（一時 git リポジトリで検出・許可ケースを検証。bash + git が基本。part 7〔crate-deps。python3 の tomllib も要る〕・part 12〔lib-deps。secret-deps の試験は python3 も要る〕・part 22〔db-deps〕・part 36〔sign-deps〕・part 38〔plugin-sdk〕・part 21〔non-exhaustive。clippy も要る〕だけ cargo、part 41〔provider-api〕は python3 の tomllib が要る〔前提の扱いは同じ〕。part 13〔ci-timing〕と part 15〔pr-base-check と、main が赤いときの知らせの issue に担当者を付ける main-red-assign〕と part 37〔scheduled-liveness〕と part 40〔ci-test-group〕だけ jq が要り、無ければローカルは TAP の `# SKIP`、CI では失敗。作業場所は repo の `target/` の下。part は並列に流し、並列数は CPU の数〔上限 8〕で決め、`TEST_HOOKS_JOBS`〔1〜16。1 は順に 1 本ずつ〕で変えられる） |
| `make crypto-scan` | `scripts/check-crypto-primitives.sh` | 暗号の基本処理を自前で実装した箇所を発見的に走査する（`LIB-21`・`DPOL-4`・`DPOL-47`・`TASK-715` 3/4。`make check` からも呼ばれる＝4/4）。対象は `crates/` の追跡ファイルと未追跡の無視されていないファイル。合否は本番メンバー（core・secret・db-tests・client・plugin-oidc・backend）の C1〜C5（暗号定数・インラインアセンブリ・ネイティブのソース・暗号 trait の自前実装・rotate と wrapping の併存）で、試験専用メンバーと N1・N2 は参考の警告。分類が表に無いメンバーは検査不能（2）。限界は記録 `docs/records/task-715-crypto-deps.md` を参照。名前は暫定 |
| `make ci-needs` | `scripts/check-ci-complete.sh` | `ci.yml` の `ci-complete` の `needs` が全ジョブと一致し、`if: always()` と skipped の許容の対が保たれているかの検査。`ci-complete` のジョブ全体と、`check` の `outputs:`・`id: changes` のステップ（`outputs.macos` の定義）と、同じディレクトリの `pr-title.yml` のファイル全体を script の正規形と照合し、一致しなければ終了コード 2（検査不能。`ci-complete` 以外の全ジョブのステップ単位の `continue-on-error`・`shell`・`defaults`・`working-directory`、ジョブ単位・最上位の `defaults`、許可リストにないステップの `if:`・`env:` のキー名、ジョブ単位の `uses:`、許可リスト（`名前@sha` の完全一致）に無いステップの `uses:`、許可リストに無い step のキー名・ジョブ単位のキー名、`runs-on:` の（ジョブ ID・値。許可リストに無いジョブ ID は `ubuntu-latest` だけで、値の形は `^[a-z0-9-]+$`。`secret-scan`・`ci-complete`・`pr-title` は単独の `gha-light-public` だけ（`check` は `ubuntu-latest`））・`permissions:` の値の不一致・最上位の `permissions:` が無い形、許可リストに無い（action 名:入力キー）の `with:`、steps の中のタブも 2。`ci.yml`・`pr-title.yml` が正しい UTF-8 でない形〔作業ツリーの変換で、読む中身がずれうる。`od` と `awk` で見る〕・`ci.yml`・`pr-title.yml` がシンボリックリンクの形も 2。同じディレクトリの別の workflow ファイル（`*.yml`・`*.yaml`）のジョブの check 名（`name` の値、無ければジョブ ID）が `ci-complete`・`pr-title.yml` の check 名と同じ形（ジョブ ID が `ci-complete` なら `name` の値によらず。`ci.yml` 内の同名のジョブを含む。大文字小文字・空白の連なりを畳む）、名前の式・`~`／`null` の `name`・閉じない引用符やフロー形式（深い行を含む）・`strategy`・読めない構造など照合できない形も 2（#6241 の 4 番目）。発見的な行の走査で、YAML を完全には解釈しない。解釈できない形は 2 に倒す。限界は script の冒頭に書いてある。`TASK-6` 10/10。`make check` からも呼ばれる。検査のみ。required の登録との照合はしない。名前は暫定） |
| `make html-scan` | `scripts/check-safe-html.sh` | HTML の出力が `SafeHtml` に限られることを発見的に走査する（`UISF-2`・`UISF-18`・`TASK-771` 2/8・4/8・5/8）。合否は本番メンバーの H0（定義のファイルと子 module の指紋）・H1（定義の外の `Markup` と同名マクロの持ち込み）・H2（定義の外の `__from_markup`）・H3（`SafeHtml` を通さないタグの形のリテラルと HTML の取り込み）・H4〜H9（利用者の値の挿入: 挿入の印・手書きのエスケープ・属性値への差し込み・`SafeHtml` の出口の持ち出し・名前に `html` を含む項目の型・テンプレートのファイル）・H10・H11（インラインスクリプトの `<script`・`javascript:` と `on…=` のイベント属性。`html_literal!` の中も数える）で、試験専用メンバーは参考の警告。限界（マクロ生成の識別子・ブロックコメント・表に無いタグ名など）はスクリプト冒頭に記す。`make check` への結線は #5802。発見的で人のレビュー（`TASK-83`）の代わりにならず、`UISF-2` を確定にしない。名前は暫定 |
| `make secret-impl` | `scripts/check-secret-impl.sh` | 秘密値の型の実装の数の走査（合否は S1 がちょうど 1 件で crates/secret の下・S2 が 0 件。R1・R2 は参考。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）（`SECR-15`・`SECR-31`・`TASK-511` 7/8。`make check` からも呼ばれる＝8/8。名前は暫定） |
| `make db-contract` | `scripts/check-db-contract.sh` | 契約テストの本体の DB 固有の語（W1）・契約 trait の crate の SQL・ロック・誤りコード（W2）・汎用 CRUD の trait（G1〜G3）の走査（合否は W1・W2・G1〜G3 が 0 件。X1〜X3 は参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）（`AUDB-1`・`AUDB-3`・`AUDB-81`・`TASK-584` 6/8・7/8。W2 は `DPOL-37`・`TASK-684` 3/8。`make check` からも呼ばれる＝8/8。`AUDB-1`・`AUDB-3`・`DPOL-37` を確定にしない。名前は暫定） |
| `make audit-ids` | `scripts/check-audit-ids.sh` | 監査の記録が持つ内部の ID（本人 ID・認証イベント ID）が、公開 API の戻り値（R1）・照会・エクスポートの口（R2）・カーソル（R3）に出ないことの走査（合否は R1〜R3 が 0 件。X2・試験専用メンバーは参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）（`AAUD-42`・`AAUD-2`・`AAUD-4`・`TASK-785` 2/4。`make check` からも呼ばれる＝4/4。`AAUD-42` を確定にしない。名前は暫定） |
| `make pid-exits` | `scripts/check-principal-exits.sh` | 公開 API の戻り値・欄・関連型・定数に内部の本人 ID（`PrincipalId` と、それを包む型）が出る箇所（P1・P2）、`PrincipalId` が不透明でなくなる形（P3）、保存した `sub`・`sid` の値の型を返す形（S1）、本人 ID を包む型と保存値の型の表示・書き出し（P4・S2）、本人 ID と保存値がログ（L1）・値の型の書式（D1）・イベント（V1）・エラー（E1）に出る形が 0 件かを本番メンバーで走査する（TASK-791 1/4・2/4・CLM-42。保存の契約の口は境界として件数だけ出す）。git と python3 3.11 以上が要り、cargo は要らない。終了コードは 0 合格・1 違反か自己試験の失敗・2 検査不能（直接実行のとき）。型の名前による発見的な走査で、人のレビュー（TASK-83）の代わりにならず、CLM-42 を確定にしない。`make check` にも入る（TASK-791 4/4）。名前は暫定 |
| `make plugin-args` | `scripts/check-plugin-args.sh` | `ExternalLoginPlugin` の各メソッドの引数が当該の接続と流れに限られることを発見的に走査する（`PLG-20`・`TASK-737` 2/6）。合否は P1（trait の範囲の禁止の語）・P2（包む型の欄の経路）・P3（`crates/plugin-*/` の参照）。trait が repo に無い間は P0 で検査不能（終了コード 2）。限界はスクリプト冒頭に記す。`make check`・CI へは結線しない。発見的で人のレビュー（`TASK-83`）の代わりにならず、`PLG-20` を確定にしない。名前は暫定 |
| `make method-add` | `scripts/check-method-addition.sh` | 方式（`ExternalAuthMethod`）を足す変更に、検査表の行と契約テストの組が同時にそろうことを発見的に走査する（`PLG-37`・`PLG-41`〜`PLG-43`・`TASK-717` の追記）。合否は M1（表の行）・M2（組）・M3（`_ =>` の腕）・M4（`non_exhaustive`）。検査表か組の目印が無ければ検査不能（終了コード 2）。実行のたびに自己試験を先に流す。限界はスクリプト冒頭に記す。`make check`・CI へは結線しない。発見的で人のレビュー（`TASK-83`）の代わりにならず、`PLG-41` 等を確定にしない。名前は暫定 |

## 外部ログイン Plugin の信頼の範囲

- Plugin は本体と同じプロセスで動く信頼済みのコードとして扱います
- 型・trait で渡すものを絞るのは誤りを防ぐためで、悪意のあるコードからの隔離にはなりません（`PLG-22`）
- 採用する Plugin は本体と同じ依存監査・レビューの対象にし、外向きの通信は本体の口を通します（`PLG-22`・`HOST-9`）
- 契約テストに合格していない Plugin を本番に登録しないのは、組込み先の責務です
- OAuth 2.0 は ID トークンが無いため、コードの交換は成功させて別の流れの本人を返す Plugin を、本体の判定では防げません。Plugin のレビューで確かめてください
- 別プロセスで動かす場合の隔離は別の設計で、ここでは扱いません（`PLG-35`）
- 契約テストの入口（`fandhe_auth_db_tests::suite::plugin_report`）はありますが、SAML の組は 0 件で、残りの作業（`TASK-745`）があります。crates.io に未公開のため、まだ取得できません。使い方は [t718-usage.md](./docs/records/t718-usage.md) にあります
- 依存監査の設定・結線（`TASK-668`・`TASK-680`）は、まだ提供していません

## 開発・検証用 DB

契約テストを流す参照実装向けの PostgreSQL を Docker で起動する構成です（`TASK-5`）。本番の DB の所有・接続・migration は
組込み先の担当で、ここでは扱いません。起動・初期化・停止・起動の確かめの手順は
[dev/postgres/README.md](./dev/postgres/README.md) にまとめています。接続設定の雛形は `.env.example` です（パスワードは置かず、実行時に生成します）。

## Git hooks

`make setup` 後、以下が自動実行されます。

- **pre-commit**
  - 簡易シークレット検知（`.env` 系ファイルの追加、トークン形式・秘密鍵・認証情報入り URL・ハードコード値）。
    保守的なヒューリスティックであり、網羅的なスキャナの代替ではありません
  - staged ファイルの editorconfig-checker
  - staged の `*.sh` に対する shellcheck
- **commit-msg**: [Conventional Commits](https://www.conventionalcommits.org/ja/) 形式の検証
  （`<type>[(<scope>)][!]: <要約>`、type は `feat` `fix` `docs` `style` `refactor` `perf` `test` `build` `ci` `chore` `revert`）

hooks に引っかかった場合は原因を修正してから再コミットしてください。`--no-verify` によるバイパスは行いません。

開発速度を落とさないため、hooks には staged ファイル限定で一瞬で終わる検査と、コミット単位でしか意味がない検査
（シークレット検知・コミットメッセージ）だけを置きます。テスト・ビルド・全体 lint など重い処理や CI と重複する検査は
CI（`.github/workflows/ci.yml`）で行います。時間予算（pre-commit 合計 1 秒未満）と判断手順は `.claude/rules/git-hooks.md` に定義しています。

フックスクリプト（`scripts/hooks/*.sh`）自体のテストもフックには置かず、CI の `test-hooks` ジョブ（`make test-hooks`）で
Linux について実行し、macOS（標準の bash 3.2 を含む）は `main` への push でだけ実行します（PR では macOS を走らせません）。`scripts/hooks/` を変更したらローカルでも `make test-hooks` を実行してください。
入口は `test-hooks.sh` で、試験の本体は `test-hooks-N.sh`（part）、共有部は `test-hooks-core.sh`・`test-hooks-lib.sh`・`test-hooks-sc-lib.sh` に置きます。足す試験は該当する part に書きます。
part は並列に流し、出力は part の番号の順に出します。並列数は CPU の数（上限 8）で決め、`TEST_HOOKS_JOBS`（1〜16。1 は順に 1 本ずつ）で変えられます。時間や中断を見る part は、入口の `solo_parts` に書いて単独で流します。

## CI

| ワークフロー | 内容 |
|---|---|
| `ci.yml` | `check`: ローカル・hooks と同じ `make check` を実行する（暗号の自作の走査・秘密値の実装数の走査・監査の記録の内部 ID の走査を含む。editorconfig-checker / shellcheck はバージョン固定 + SHA256 検証で導入）。`test-hooks`: フックスクリプト自体の回帰テスト（`make test-hooks`。ubuntu-latest）。`test-hooks-macos`: macOS（Homebrew の bash）での同じ回帰テスト。`test-hooks-bash32`: macOS 標準の bash 3.2 での同じ回帰テスト（別ジョブ）。macOS の 2 ジョブは PR では起動せず、`main` への push でだけ起動する（2026-12-08 の利用者の決定。落ちれば `main-red-notify.yml` が Issue にする）。`build-test`: `make build`・`make test-ci-1`・`make scan-report`（ビルドと試験の組 1。ubuntu-latest）。`build-test-2`: `make test-ci-2`（試験の組 2。ubuntu-latest）。`lint`: `make lint`（rustfmt の差分検査 + clippy `-D warnings` + crate 間の依存の向き + vendored の検査 + JWT の feature の検査ほか。続けて cargo-deny を版固定 + SHA256 検証で導入し `make rsa-absent`。TASK-669 4/4。ubuntu-latest）。`it-db-ci`: `make it-db-ci`（DB を使う結合試験の枠と関数の実行権限の点検。Docker はハーネスが起動する。ubuntu-latest）。`api-diff`: `API_DIFF_SEMVER_ONLY=1 make api-diff`（公開 API の差分のうち `cargo-semver-checks` だけ。版を固定し SHA256 を検証して導入。TASK-717 3/8。ubuntu-latest）。`deps-audit`: cargo-deny・cargo-audit の版を固定し、SHA256 を検証して導入し、監査の対象の commit（PR の head・push の commit）を取得して sha をログに出し、`make audit-fetch`・`make audit-run` で 5 つの検査を 2 つの lockfile に流す（TASK-680 2/6。緑は DPOL-34 の確定ではない）。`scheduled-liveness`: `scripts/check-scheduled-liveness.sh`（`main` への push だけで起動し、`scheduled.yml` の定期の実行の最後の成功が 48 時間を超えたら、またはその監査のジョブが success でなければ失敗する。#7724。ubuntu-latest）。`ci-complete`: 全ジョブ結果の集約。`secret-scan`・`ci-complete` は軽量の job として org の軽量 runner の public 用（`gha-light-public`。例外 3）、ほかは上に記した runner（`check` は shellcheck が軽量 runner のメモリ上限で落ちるため `ubuntu-latest`） |
| `pr-title.yml` | `pr-title`: PR タイトルを commit-msg フックと同じスクリプトで検証する（squash merge でコミット件名になるため。軽量の job として `gha-light-public`。例外 3）。`edited` で走らせ直すため `ci.yml` の外に置き（`ci.yml` は `edited` を持たない）、`ci-complete` の `needs` には入れず required status checks に個別に登録する。base を付け替えた `edited` では失敗し、毎回の実行で `scripts/pr-base-check.sh` が timeline の最新の付け替えの後に head で `ci.yml` が走ったかを確かめ（走っていなければ失敗。API の取得の失敗も失敗）、push し直す（空のコミットでもよい）か close → reopen で CI を走らせ直すよう案内する（`.claude/rules/github-actions.md` の「PR タイトルの検査（`pr-title.yml`）」の節） |
| `ai-review.yml` | Fandhe-AI/actions の `ai-review-multi.yml`（`@latest`）による PR 自動レビュー（codex・antigravity ほか）。review ジョブは provider ごとの self-hosted の専用 runner で実行し（preflight・post_feedback・gate は既定 `ubuntu-latest`。wrapper で `gha-light-public` を指定してよい〔承認済み 2026-12-09。`.claude/rules/github-actions.md` の例外 3〕）、集約ジョブ `ai-review / ai-review-gate` が codex・antigravity の結果を `needs` で束ね、local LLM の結果は gate のステップが完走した分を読んで P0/P1 のときだけ落とす（時間切れ・接続不可・未完了・失敗・取り消し・skipped などは未実施として通す）。資格情報は各 runner 上にあり、Actions variable・secret の設定は要らない |
| `scheduled.yml` | 依存の監査の定期の実行（毎日 20:23 UTC と手動起動 `workflow_dispatch`。`pull_request`・`push` は持たない。TASK-681）。`audit`: `ci.yml` の `deps-audit` と同じ道具・スクリプト・`deny.toml` で、起動した ref の先端（毎日の実行では `main`）を監査し、advisory DB の取得日を job summary とログに残す。`notify`: 合格しなければ issue で知らせ、同じ状態が続く間は増やさない。advisory の扱いは人が決める。PR の検査ではなく、`ci-complete` の `needs` にも required status checks にも入れない（利用者の決定。`D-2026-12-22-10` の (3)(q)。期限 2027-06-12。赤でもマージは止まらない）。緑は DPOL-35 の確定ではない。どちらも `ubuntu-latest`。設計・限界・確かめの手順は `docs/records/task-681-scheduled-audit.md` |
| `update-external.yml` | エージェントスキル（`skills-lock.json`）と submodule（`.gitmodules`）の日次自動追従 PR。secrets は org の `SUBMODULE_PAT` を使う（`SKILLS_PAT` 未登録時は共通側が `SUBMODULE_PAT` へフォールバック）。作成する PR には `dependencies` / `automated` ラベルが付く |
| `main-red-notify.yml` | `ci.yml` の main への push の最新の run が success 以外なら Issue（ラベル `main-red:<workflow_id>`）で知らせ、success に戻れば close する（`workflow_run`。Fandhe-AI/actions の `main-red-issue` を `@latest` で呼ぶ）。PR の検査ではなく、`ci-complete` の `needs` にも required status checks にも入れない（`.claude/rules/github-actions.md` の「main の赤の通知」の節）。軽量の job として `gha-light-public`（例外 3） |

- ruleset の required status checks には `ci-complete`・ai-review の集約ジョブ `ai-review / ai-review-gate` 1 本（provider ごとの `ai-review / codex|antigravity|local-llm / *` は登録しない）・`ci.yml` の PR の検査のジョブ・`pr-title.yml` の `PR title (Conventional Commits)` を個別に登録する（規則と例外は `.claude/rules/github-actions.md` の「必須チェックと集約ジョブ」の節）。
  ruleset・マージ設定の導入は `setup-repo-guards` スキルの手順に従う
- `ci.yml` に PR の検査のジョブを追加したら `ci-complete` の `needs` と required status checks の両方に加える（`pr-title.yml` は別の workflow のため required だけ。`scheduled.yml` の定期ジョブの扱いは `.claude/rules/github-actions.md` の「PR ごとの実行と定期の実行の振り分け」の節を参照。例外は `.claude/rules/github-actions.md` の「必須チェックと集約ジョブ」の節）
- runner 方針（public は GitHub ホステッド。例外は別枠で 2 つ: ai-review の review ジョブ〔codex・antigravity ほか〕の provider 専用 self-hosted と、`gha-light-public`〔ai-review の preflight・post_feedback・gate の wrapper の値と、軽量の job の `runs-on`〕）・発火条件・
  ジョブ追加時のチェックリスト・キャッシュ方針は `.claude/rules/github-actions.md` に定義している

## MCP サーバー

`.mcp.json` はベースとして空（`"mcpServers": {}`）にしてある。派生リポジトリで必要なサーバーを追加する。
API キー等は値を直接書かず `"${EXAMPLE_API_KEY:-}"` のように環境変数参照とし、実値は `.env`（direnv 経由）に置く。

## 環境変数

- 雛形は `.env.example`（キー名と空値・ダミー値のみ）、実値は `.env`（git 管理外）に置きます
- direnv を導入している場合、`.envrc` が `.env` をシェルへ読み込みます
- 個人用の追加設定は `.envrc.local`（git 管理外）に置けます

## 派生リポジトリでの拡張

1. **言語固有のコマンド**: `scripts/` に処理（例: `scripts/verify.sh`）を追加し、`Makefile` に 1 行で呼ぶターゲットと `## ` コメントを足し、`scripts/help.sh` の一覧も更新する（中身の無いターゲット `@true` 等は置かない。手順と規約は `.claude/rules/makefile.md`）
2. **`make check` の拡張**: `scripts/check.sh` に fmt チェック・lint 等を追記する（自動修正は別ターゲットに分ける）
3. **hooks の追加**: `.claude/rules/git-hooks.md` の時間予算と判断手順に従う。staged 限定で 1 秒未満の検査のみ `lefthook.yml` に job を追加し（実体が長くなる場合は `scripts/hooks/` へ切り出す）、テスト・ビルド等は `ci.yml` にジョブを追加して `ci-complete` の `needs` と required status checks にも加える（例外は `.claude/rules/github-actions.md` の「必須チェックと集約ジョブ」の節）
4. **EditorConfig**: 言語ごとのセクション（例: `[*.rs] indent_size = 4`）を `.editorconfig` に追加する
5. **`.gitignore`**: ビルド成果物（`/target`・`/dist`・`node_modules/` 等）を追加する
6. **Rust の導入**: `.claude/rules/rust-build-profile.md` に従い、ルートの `Cargo.toml` に依存クレートの debuginfo を行番号のみにする dev プロファイルを入れ、README のセットアップ節に `cargo sweep` による `target/` の掃除手順を書く。ビルド設定（`[profile]`・`RUSTFLAGS`・`CARGO_PROFILE_*` 等）を変えるときは CI キャッシュのキーへの影響を確認する（`.claude/rules/github-actions.md` の「キャッシュ方針」）
