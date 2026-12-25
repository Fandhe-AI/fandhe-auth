# `ops-impl` の契約

`.claude/rules/makefile.md` の「ターゲットの契約」の表の索引先。名前・範囲・語の一覧は〔提案〕で、決めるのは人（`ACPT-7`）。

本体の repo に運用の実装が入っていないことを走査する（TASK-719 4/6・`LIB-18`）。検査のみ。git と python3 3.11 以上が要り、cargo は使わない。
引数・環境変数・個別の除外の口は無い（`DPOL-30`〜`DPOL-32`）。毎回、先に自己試験を流す。`make check`・CI には結線していない（違反を CI は止めない）。

## 範囲

対象は git が追跡するファイルと、追跡外で ignore されていないファイル。合否に入らない分は「参考の件数」として必ず出す。
継いだ次の環境変数は最初に外す: `GIT_DIR`・`GIT_WORK_TREE`・`GIT_INDEX_FILE`・`GIT_COMMON_DIR`・`GIT_OBJECT_DIRECTORY`・`GIT_ALTERNATE_OBJECT_DIRECTORIES`・`GIT_NAMESPACE`・`GIT_CONFIG_COUNT`・`GIT_CONFIG_PARAMETERS`・`GIT_CONFIG_GLOBAL`・`GIT_CONFIG_SYSTEM`。

| 場所 | 扱い |
| --- | --- |
| `crates/` の本番メンバー（`core`・`secret`・`db-tests`・`client`・`plugin-oidc`・`backend`） | F・R・D が合否。R は `cfg(test)` と `tests/`・`benches/`・`examples/` を見ない |
| `crates/` の試験専用メンバー | F は合否、R・D は参考の件数（`publish = false`。DB への接続や待ち受けは試験の道具） |
| `.github/` の `*.yml`・`*.yaml`（workflow・composite action）・`Makefile`・`lefthook.yml` | F・W が合否。下の「入口の検査不能」も掛かる |
| `.github/` のほか・`scripts/`・`docs/`・ルート直下のファイル | F だけ合否。コマンド語の照合は、既存の検査の表に誤って当たるため行わない |
| `dev/front-proxy`・`dev/ledger-store`・`dev/postgres` | F を参考の件数（開発・検証用） |
| `docs/approver-procedures/` と名前に `runbook` を含む `docs/` の文書 | 件数とパスを参考に出す（文書は実装に数えない。F の合否は `docs/` と同じ） |
| `.agents/`・`.claude/`・`docs/spec` | 対象外（外部取得物・開発支援・submodule） |

表に無い最上位のディレクトリ、`dev/` の下の知らない場所、分類の無い workspace member は検査不能。
member の分類は `scripts/check-crypto-primitives.sh` の表と同じ値にし、違えば検査不能。
中身を読むファイル（入口・`Cargo.toml`・`crates/` の `*.rs`）が読めない・UTF-8 でない場合は、場所によらず検査不能（2）。
参考の件数（`reference cannot-inspect`。終了コードに効かない）になるのは、読めたが字句・構造を解けなかった試験専用メンバーの分だけ。
試験専用の扱いは表の分類によるもので、各 `Cargo.toml` の `publish = false` は script が確かめていない。

次も中身を見られないため検査不能（対象外の場所を除く）。

- submodule（mode 160000）、追跡外の入れ子の git repo、ディレクトリとして出るパス
- ルートの `Cargo.toml` の `[package]`・`[[bin]]`・`[lib]`、本番メンバーの下の入れ子の `Cargo.toml`
- パスの制御文字・書式文字（Unicode の Cc・Cf）

## 入口の検査不能

- `uses:` は script の定数 `USES_OK`（この repo がいま使う action と再利用 workflow。分類は提案）と照合し、無いもの（ローカルの `./…` を含む）と読めない形（フロー形式・次の行の値など）は検査不能。版（`@sha`）は `scripts/check-ci-complete.sh` の担当で見ない
- `GNUmakefile`・`makefile`・`*.mk`・ルート以外の `Makefile`、ルートの `lefthook.yml` 以外の lefthook の設定の名前（`.lefthook.yml`・`lefthook-local.yml`・`lefthook.yaml` など）があれば検査不能
- `Makefile` の `include`・`-include`・`sinclude`、`lefthook.yml` のコメントだけの行を除く行の `extends:`・`remotes:` のキー（字下げ・フロー形式・引用符つき・`?` の複合キーを問わない。多めに当たる側）は検査不能
- 入口のファイルに、直後が LF でない CR、U+0085・U+2028・U+2029 があれば検査不能

## 規則

| ID | 見るもの | 運用の区分 |
| --- | --- | --- |
| F1 | `Dockerfile*`・`*.Dockerfile`・`Containerfile*`・`compose*.y(a)ml`・`docker-compose*.y(a)ml`・`Chart.yaml`・`kustomization.y(a)ml`・`*.tf`・`*.tfvars`・`*.service`・`*.timer`・`*.socket`・`*.conf`・`Procfile`・`fly.toml`、`deploy/`・`k8s/`・`helm/`・`terraform/`・`ansible/` の下（名前とディレクトリは大文字小文字を区別しない。F2 も同じ） | 配備・可用性 |
| F2 | `prometheus*.y(a)ml`・`alertmanager*.y(a)ml`、`monitoring/`・`grafana/`・`prometheus/` の下 | 監視 |
| F3 | `*.sql`、`migrations/`・`migration/` の下 | 本番の DB |
| R1 | `src/main.rs`・`src/bin/`・`[[bin]]` | 配備 |
| R2 | `TcpListener`・`UdpSocket`・`UnixListener`・`UnixDatagram`・`signal_hook`・`ctrl_c`、`process::Command`、`thread::{spawn,sleep,Builder}`、`process`・`thread` の glob の `use`。同じファイルの中の `use` の別名は推移的に解く（先頭の `self`・`crate`・`super` を外した候補も見る。候補が多すぎれば検査不能） | 可用性・監視 |
| R3 | 文字列の中の表・索引・role・database・schema の作成・変更・削除と、`postgres://`・`postgresql://` | 本番の DB |
| D1 | `Cargo.toml` の通常・build の依存（`optional`・`target.*`・`package =` の別名を含む。dev は除く）の `prometheus*`・`metrics*`・`opentelemetry*`・`tracing-subscriber`・`sentry*`・`lettre`・`signal-hook*`・`refinery*` | 監視・本番の DB |
| W1 | コメントだけの行を除く行の `kubectl`・`helm`・`terraform`・`tofu`・`ansible`・`ansible-playbook`・`flyctl`・`gcloud`・`aws`・`az`・`ssh`・`scp`・`rsync`・`systemctl`（語の直後は空白か行末）、`docker` の `push`・`login`・`stack`・`service`・`swarm` と、`build`・`buildx`・`image`・`compose` などの下の `push`・`--push`（全体のオプションは飛ばし、論理行の後ろ全体を見るので多めに当たる）。`docker` の直後がオプションなら、後ろ全体で同じ語を探す。`Makefile` は行頭の空白と `@`・`+`・`-` を外した形も見る。引用符は外した形でも見て、`\` の継続行はつないで見る（行番号は始まりの行）。`.github/` の `environment:` キー | 配備 |

crates.io への公開は本体のライブラリの配布で、認証の運用の配備ではないため W1 に入れない。

## 既存の検査との分担

次は重ねて見ない。

- `core` の時刻・ファイル・ネットワークの直接の呼び出し: `scripts/check-core-calls.sh`
- `core`・`secret`・`db-tests`・`client` の 4 crate の DB ドライバー・HTTP・ランタイムなどの依存: `scripts/check-lib-deps.sh`。`plugin-oidc`・`backend` はその対象外で、この走査の D1 もこれらの依存の区分は見ない
- 設定の再読み込みの待ち受け: `crates/core/tests/no_config_reload_scan.rs`

## 出力と終了コード

出力は規則 ID・相対パス:行・件数と、検査不能の理由だけ（行の中身・絶対パス・traceback は出さない）。想定外の例外は固定の文言と 2。0 合格 / 1 違反か自己試験の失敗 / 2 検査不能
（読めない・UTF-8 でない〔試験専用メンバーを含め場所によらない〕・symlink・未分類・上の検査不能の項・python3 3.11 未満・`git ls-files` の失敗）。違反と検査不能が両方あれば 2。
1・2 の区別は直接実行のとき。

## 限界

- 名前・語による発見的な走査で、人のレビュー（`TASK-83`）の代わりにならない。合格は「この規則とこの範囲で 0 件」までで、`LIB-18` を満たした・確定したことを示さない。
- マクロの展開、実行時に組み立てる文字列やコマンド、依存の中、`scripts/` の中の配備のコマンド、別の名前のファイルは見えない。
- R2 は `std::thread::scope` の中の `spawn` のようなメソッド呼び出しを見ない。ファイルをまたぐ再公開（`pub use`）の別名は追わない。
- R3 は `create user`・`grant` などを見ない（語を足すかは人が決める）。
- W1 はフロー形式の `environment:`、変数での組み立て（`${DOCKER} push` など）、YAML の折り返し（`>`）で分かれたコマンド、配列の形の引数を見ない。`lefthook.yml` の `extends`・`remotes` は、エスケープした引用キー、タグやアンカーの付いた `?` のキー、`?` とキーが別の行の形、キーと `:` が別の行の形を見ない。
- `uses:` は、エスケープした引用キーや `?` の複合キーの形を見ない。ignore されたファイル（利用者の手元の別名の設定など）は対象外。
- 手順書は件数とパスを出すだけで、内容が運用の実装に当たるかは判定しない。
- 専用の回帰テスト（`scripts/hooks/` の part）は無い。検出の対照は script の自己試験。
