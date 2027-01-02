# 開発用 Makefile。
#
# Make は scripts/*.sh を呼ぶだけの薄い入口であり、処理の定義は scripts/ 側にのみ置く
# （各レシピは 1 行の呼び出しに限定し、ここでチェック内容を二重定義しない）。
# Make を使わない場合の同等コマンドは scripts/help.sh を参照。
#
# GNU Make 3.81（macOS 標準）で動作確認済み。3.82+ 専用機能（.ONESHELL・.RECIPEPREFIX 等）は使わない。
#
# 使い方: `make help`（既定ターゲット）でターゲット一覧を表示する。
# 一覧は下記の `## ` コメントから生成されるため、`## ` の無いターゲットは表示されない。
# ターゲットを追加・改名・削除したら scripts/help.sh も同じ変更で更新すること。
#
# 言語固有の build / test / fmt / lint / crate-deps は本リポジトリで定義済み。他の言語固有ターゲットは派生リポジトリで追加する。
# 中身の無いターゲット（`@true` 等）は呼び出し元が終了コードを信用してしまうため置かない。
# ターゲット・scripts/ の追加・変更時は .claude/rules/makefile.md に従う。

.DEFAULT_GOAL := help

.PHONY: help scan-report jwt-accept doctor setup check test-hooks secret-scan scan-canary build test test-ci-1 test-ci-2 fmt lint crate-deps lib-deps core-deps secret-deps core-calls db-deps sign-deps plugin-sdk db-writes storage-api sql-embed secret-expose set-cookie console-iso ops-impl no-vendored ssl-roots ssl-direct test-paths jwt-backend jwt-features rsa-absent license-exceptions deny-expiry deny-settings crypto-scan ci-needs html-scan plugin-args method-add secret-impl db-contract audit-ids pid-exits audit-cfg audit-cfg-nofetch audit-fetch audit-run pg-check it-db it-db-ci e2e-chrome e2e-firefox load-trial fault-trial api-diff lib-api provider-api deprecation non-exhaustive ci-timing spec-count spec-check

help: ## このヘルプを表示する（Make 非依存の一覧: scripts/help.sh）
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[36mmake %-11s\033[0m %s\n", $$1, $$2}' $(firstword $(MAKEFILE_LIST))

doctor: ## 開発環境を診断する（読み取りのみ・何も導入しない）。直接: scripts/doctor.sh
	@scripts/doctor.sh

setup: ## Git hooks を有効化し .env を雛形から作成する（再実行可）。直接: scripts/setup.sh
	@scripts/setup.sh

check: ## editorconfig-checker + shellcheck + 暗号の自作の走査（crypto-scan）+ ci-complete の needs の検査（ci-needs）+ 秘密値の型の実装の数の走査（secret-impl）+ 契約テストの語・契約 trait の crate の SQL／ロック／誤りコード・汎用 CRUD の trait の走査（db-contract）+ 監査の記録の内部 ID の走査（audit-ids）+ 表への書き込みの走査（db-writes）+ 試験用の経路と入力の経路の走査（test-paths）+ 認証コアの直接の呼び出しの走査（core-calls）+ ブラウザ側のストレージ API の使用の走査（storage-api）+ 値の SQL への埋め込みの走査（sql-embed）+ 秘密値の取り出しの呼び出し箇所と一覧の照合（secret-expose）+ Set-Cookie を組み立てる箇所の走査（set-cookie）+ console の分離の走査（console-iso）+ 本人 ID の出口の走査（pid-exits）（ソースは変更しない）。直接: scripts/check.sh
	@scripts/check.sh

test-hooks: ## scripts/hooks/ のフックスクリプト自体の回帰テスト（bash + git が基本。part 7 の crate-deps（python3 の tomllib も要る）と part 12 の lib-deps（secret-deps の試験は python3 も要る）と part 22 の db-deps と part 36 の sign-deps と part 38 の plugin-sdk と part 21 の non-exhaustive（clippy も要る）だけ cargo、part 13 の ci-timing と part 15 の pr-base-check と part 37 の scheduled-liveness と part 40 の ci-test-group だけ jq が要り、無ければローカルは SKIP、CI では失敗。part 41 の provider-api は python3 の tomllib が要り、扱いは同じ）。直接: scripts/hooks/test-hooks.sh
	@scripts/hooks/test-hooks.sh

# secret-scan は暫定の名前（人が確定する）。scripts/secret-scan-ci.sh（--tracked --summary と scan-canary 相当）は CI の secret scan ジョブが呼ぶ（#51。TASK-6）。
secret-scan: ## 追跡ファイル全体の秘密情報の混入検査（検査のみ・値は出さず件数で判定）。直接: scripts/hooks/secret-scan.sh --tracked
	@scripts/hooks/secret-scan.sh --tracked

# scan-canary は暫定の名前（人が確定する）。検出器が常に合格する状態を CI で見逃さないための陰性対照。
scan-canary: ## secret-scan の陰性対照（ダミーで検出器が 1 を返し、集計行が期待と完全に一致し、ダミー値が出ないことを確かめる。何も変更しない）。直接: scripts/secret-scan-canary.sh
	@scripts/secret-scan-canary.sh

# build・test は暫定の名前（人が確定する）。CI は build-test が build と test-ci-1、build-test-2 が test-ci-2 を呼ぶ（TASK-6・#8313）。--all-features は付けない（DPOL-31）。
build: ## workspace 全体をビルドする（Cargo.lock の外を解決しない）。直接: cargo build --workspace --locked
	@cargo build --workspace --locked

test: ## workspace 全体の試験を流す（CI は同じ試験を test-ci-1・test-ci-2 に分けて流す）。直接: cargo test --workspace --locked
	@cargo test --workspace --locked

test-ci-1: ## CI の試験の組 1（下の組 2 以外の全部と doctest）を流し、ちょうど 1 回ずつ流れたことを確かめる。直接: scripts/ci-test-group.sh 1
	@scripts/ci-test-group.sh 1

test-ci-2: ## CI の試験の組 2（名指しの重い統合試験）を流し、ちょうど 1 回ずつ流れたことを確かめる。直接: scripts/ci-test-group.sh 2
	@scripts/ci-test-group.sh 2

fmt: ## rustfmt で整形を適用する（ソースを書き換える）。直接: cargo fmt --all
	@cargo fmt --all

# CI の lint ジョブがこれを呼ぶ（TASK-6）。clippy の警告・整形の差分は非 0 で失敗する。
lint: ## rustfmt の差分検査 + clippy -D warnings + crate 間の依存の向き + vendored 検査 + 本体の禁止の依存の検査 + DB 実装への依存の検査（db-deps）+ openssl の根・直接宣言・JWT の backend・JWT の feature の検査（ssl-roots・ssl-direct・jwt-backend・jwt-features。rsa-absent は cargo-deny が要るため CI の別 step）+ ライセンスの例外 2 件（r-efi・libfuzzer-sys）の前提の検査（license-exceptions）+ deny.toml の設定の値の検査（deny-settings）+ 認証コアの禁止の依存の検査（core-deps）+ 秘密値の型の crate の依存と参照の検査（secret-deps）+ 署名鍵の部品の HTTP の枠組みへの依存の検査（sign-deps）+ 本体と共通部品の接続先ごとの SDK への依存の検査（plugin-sdk）（ソースは変更しない）。直接: scripts/lint.sh
	@scripts/lint.sh

crate-deps: ## crate 間の依存の向きの検査（許可表との照合）。直接: scripts/check-crate-deps.sh
	@scripts/check-crate-deps.sh

# lib-deps は暫定の名前（人が確定する）。TASK-714・LIB-2。lint の末尾からも呼ぶ（#5164）。
lib-deps: ## 本体の crate の通常の依存の禁止 crate の検査（cargo tree。陰性対照つき。検査のみ）。直接: scripts/check-lib-deps.sh
	@scripts/check-lib-deps.sh

# core-deps・core-calls は暫定の名前（人が決める）。TASK-659 (4/8)・DPOL-1。core-deps は cargo が要り check には入れない。lint の末尾から呼ばれる（#1673。CI の lint ジョブ）。
core-deps: ## 認証コア（fandhe-auth-core）の依存に DPOL-1 の禁止の crate と検索・LLM の禁止（SECR-28。scripts/search-llm-deny.txt）が 0 件かの検査（cargo tree。自己試験つき。検査のみ）。直接: scripts/check-core-deps.sh
	@scripts/check-core-deps.sh

# secret-deps は暫定の名前（人が決める）。TASK-686 3/6。cargo が要り check には入れない。lint の末尾から呼ばれる。
secret-deps: ## 秘密値の型の crate（fandhe-auth-secret）の依存が許可の表の内で、core・client・db-tests が同じ crate を参照するかの検査（自己試験つき。検査のみ）。直接: scripts/check-secret-deps.sh
	@scripts/check-secret-deps.sh

# core-calls も暫定の名前。python3 3.11 以上が要る。check からも呼ばれる。
core-calls: ## 認証コアの本番ソースに時刻・乱数・ファイル・ネットワークの直接の呼び出しと検索・LLM の呼び出し（SECR-28）が 0 件かの走査（発見的。自己試験つき。検査のみ）。直接: scripts/check-core-calls.sh
	@scripts/check-core-calls.sh

# db-deps は暫定の名前（人が確定する）。TASK-663 (2/4)・DPOL-7（契約テストの本体は DPOL-37・TASK-684 4/8）。lint から呼ばれる（4/4）。
db-deps: ## RP 向け・共有型・frontend の crate と契約テストの本体（db-tests。DPOL-37）が DB 実装に依存しない（0 件）ことの検査（cargo tree。dev・全 feature を含む。陰性対照つき。検査のみ）。直接: scripts/check-db-deps.sh
	@scripts/check-db-deps.sh

# sign-deps は暫定の名前（人が決める）。TASK-792 (1/6)・SIGN-62。cargo が要り check には入れない。lint の末尾から呼ばれる。
sign-deps: ## 署名鍵の部品を持つ crate の依存に HTTP の枠組みが 0 件かの検査（cargo tree。全 feature。自己試験つき。検査のみ）。直接: scripts/check-sign-deps.sh
	@scripts/check-sign-deps.sh

# plugin-sdk は暫定の名前（人が決める）。TASK-739 (8/10)・PLG-27。cargo が要り check には入れない。lint の末尾から呼ばれる。
plugin-sdk: ## 本体と OIDC 共通部品の依存に接続先ごとの SDK が 0 件かの検査（cargo tree。全 feature・dev を含む。自己試験つき。検査のみ）。直接: scripts/check-plugin-sdk.sh
	@scripts/check-plugin-sdk.sh
# db-writes は暫定の名前（人が確定する）。TASK-663 (3/4)・DPOL-7。check から呼ばれる（4/4）。
db-writes: ## RP 向け・共有型・frontend の crate に表への書き込み（SQL の書き込み・DDL）とストレージ契約の名指しが無い（0 件）ことの走査（陰性対照つき。検査のみ）。直接: scripts/check-db-writes.sh
	@scripts/check-db-writes.sh

# storage-api は暫定の名前（人が確定する）。TASK-190 6/8・PKEY-9。check から呼ばれる。
storage-api: ## crates/ のコードとアセットにブラウザ側のストレージ API の使用が無い（0 件）ことの走査（発見的。自己試験つき。検査のみ）。直接: scripts/check-storage-api.sh
	@scripts/check-storage-api.sh

# sql-embed は暫定の名前（人が確定する）。TASK-632 1/6・AUDB-44（AUDB-43 は移管済み。参照実装の合格は組込み先の合格に数えない）。check から呼ばれる。
sql-embed: ## sqlx に依存する crate の SQL に値を文字列で埋め込める口（AssertSqlSafe・leak・QueryBuilder・生の文の API）が無い（0 件）ことの走査（発見的。自己試験つき。検査のみ）。直接: scripts/check-sql-embed.sh
	@scripts/check-sql-embed.sh

# secret-expose は暫定の名前（人が確定する）。TASK-515 3/4・SECR-16。check から呼ばれる。
secret-expose: ## 秘密値の取り出し（expose・reveal 系）の呼び出し箇所が一覧と一致するかの照合（発見的。自己試験つき。検査のみ）。直接: scripts/check-secret-expose.sh
	@scripts/check-secret-expose.sh

# set-cookie は暫定の名前（人が確定する）。TASK-214 5/8・SESS-1。check から呼ばれる。
set-cookie: ## Set-Cookie を組み立てる箇所が認証 Cookie と state の Cookie の発行と消去の部品の中だけかの走査（発見的。自己試験つき。検査のみ）。直接: scripts/check-set-cookie.sh
	@scripts/check-set-cookie.sh

# console-iso は暫定の名前（人が確定する）。TASK-239 1/4〜3/4・SESS-41・SESS-42。check から呼ばれる。
console-iso: ## console 固有の表・stub への依存と会話 session の識別子との混同が無い（0 件）ことの走査（TASK-239 1/4〜3/4・SESS-41・SESS-42。発見的。自己試験つき。検査のみ）。直接: scripts/check-console-iso.sh
	@scripts/check-console-iso.sh

# ops-impl は暫定の名前（人が確定する）。TASK-719 4/6・LIB-18。check には結線していない。
ops-impl: ## 運用の実装（配備・監視・SQL・常駐など）が本体の repo に無いことの走査（発見的。自己試験つき。検査のみ）。直接: scripts/check-ops-impl.sh
	@scripts/check-ops-impl.sh

# no-vendored は暫定の名前（人が確定する）。DPOL-13・TASK-667。lint からも呼ばれる。
no-vendored: ## openssl-sys の vendored の検査（合否は本番メンバーの normal・build 依存で、既定 feature と PROD_FEATURES で明示した feature だけ。全 feature の走査は参考（警告）。静的リンクを強いる設定の検出を含む。検査のみ）。直接: scripts/check-openssl-vendored.sh
	@scripts/check-openssl-vendored.sh

# ssl-roots は暫定の名前（人が確定する）。TASK-665 (2/6)・DPOL-10・DPOL-11。`lint` の末尾から呼ばれる（5/6）。
ssl-roots: ## openssl の逆依存の根が許可表（webauthn-rs 系の正確な名前）の中だけかの検査（直接の親の規則・openssl-sys も合否・来源は crates.io に限る・範囲は no-vendored の走査 A と同じ。許可表と読みは〔提案〕で暫定。自己試験つき。検査のみ）。直接: scripts/check-openssl-roots.sh
	@scripts/check-openssl-roots.sh
# ssl-direct は暫定の名前（人が確定する）。TASK-665 (3/6)・DPOL-10・DPOL-11。`lint` の末尾から呼ばれる（5/6）。
ssl-direct: ## openssl の直接宣言（依存の表・別名 package・workspace.dependencies・patch・replace）が本番の Cargo.toml に 0 件かの検査（tomllib で構造として読み、cargo metadata の依存名も照合。試験専用メンバー・別 workspace は参考の警告。名前・節・規則は〔提案〕で暫定。自己試験つき。検査のみ）。直接: scripts/check-openssl-direct.sh
	@scripts/check-openssl-direct.sh

test-paths: ## 試験用の経路を示す feature 定義・cfg の分岐と、環境変数・設定・引数・ヘッダの入力の経路の走査（合否は本番メンバーの F1〜F5・E1〜E6・試験専用 crate は参考の警告。述語を字句解析して閉じ括弧まで読み、mod の木で本番の領域を決める。自己試験つき。名前・規則は〔提案〕で暫定。make check からも呼ばれる。検査のみ）。直接: scripts/check-test-paths.sh
	@scripts/check-test-paths.sh

# jwt-backend は暫定の名前（人が確定する）。TASK-665 (4/6)・DPOL-10・DPOL-11。`lint` の末尾から呼ばれる（5/6）。
jwt-backend: ## JWT の署名・検証が aws-lc-rs か ring に限られることの検査（本番の木で JWT の crate 以下の推移閉包に openssl 系・別の暗号 backend が無く、aws-lc-rs か ring があること。JWT の crate の表の外・本番メンバーの直接の別 backend も違反。参考の B・C は警告。名前・規則は〔提案〕で暫定。自己試験つき。検査のみ）。直接: scripts/check-jwt-backend.sh
	@scripts/check-jwt-backend.sh

# jwt-features は暫定の名前（人が確定する）。TASK-669 (1/4)・DPOL-17。`lint` の末尾から呼ぶ（4/4）。
jwt-features: ## jsonwebtoken の暗号 backend の feature が aws_lc_rs だけの検査（本番の木で rust_crypto が無く aws_lc_rs があること。許可の表の外の feature も違反。参考の B・C・D は警告。jsonwebtoken が 0 件でも合格だが DPOL-17 を満たしたとは言わない。名前・規則は〔提案〕で暫定。RP 向け crate が走査の範囲に無ければ検査不能（2）。自己試験つき。検査のみ）。直接: scripts/check-jwt-features.sh
	@scripts/check-jwt-features.sh

# license-exceptions は暫定の名前（人が確定する）。TASK-673 (3/6)・DPOL-22・DPOL-24。`lint` の末尾と `audit-run` から呼ばれる。
license-exceptions: ## deny.toml の例外（r-efi の LGPL・libfuzzer-sys の NCSA）の前提の検査（cargo metadata と Cargo.lock で出所・版・式の一致、libfuzzer-sys が fuzz の workspace の外に無いこと、例外がこの 2 件だけであること、[licenses] の節の形と allow への追加、追跡された Cargo.toml が検査する workspace の外に無いこと。自己試験つき。検査のみ）。直接: scripts/check-license-exceptions.sh
	@scripts/check-license-exceptions.sh

# rsa-absent は暫定の名前（人が確定する）。TASK-669 (2/4)・DPOL-18。`lint` には入れず（cargo-deny が要る）、CI の lint ジョブの別 step で呼ぶ（4/4）。
rsa-absent: ## bans と `cargo tree -i rsa` の両方で本番 crate 全体に rsa が 0 件の検査（bans の banned 診断を JSON で数え、本番の木の逆引きは「一致なし」または「出力なし」だけ合格。deny.toml の rsa の項目と graph の形も検査。workspace 全体の bans の rsa 以外の error は参考の件数で、残る間は DPOL-18 を満たしたとは言わない。規則は〔提案〕で暫定。RP 向け crate が走査の範囲に無ければ検査不能（2）。RP 向け crate を根にした bans の error（全 code）が 1 件以上なら違反（DPOL-21・TASK-370 6/8）。自己試験つき。検査のみ）。直接: scripts/check-rsa-absent.sh
	@scripts/check-rsa-absent.sh

# audit-cfg は暫定の名前（人が確定する）。DPOL-34・TASK-679。cargo-audit を起動する前に必ず呼ぶ検査で、cargo-audit 自体は流さない。
audit-cfg: ## cargo-audit が読む設定が無いこと（承認済みは無し）の検査。取得の前の段（CARGO_HOME は既定のみ。cargo-audit 0.22.2 の読み込み先。検査のみ）。直接: scripts/check-audit-config.sh fetch
	@scripts/check-audit-config.sh fetch

# audit-cfg-nofetch も暫定の名前。取得なし（--no-fetch）の cargo-audit の前の段で、advisory-db が git の作業ツリーの最上位・advisory 1 件以上・変更なしであることも確かめる（CARGO_HOME は両方の段で既定のみ）。
audit-cfg-nofetch: ## audit-cfg の取得なしの段（cargo-audit --no-fetch の前。advisory-db の状態の検査を加える。検査のみ）。直接: scripts/check-audit-config.sh no-fetch
	@scripts/check-audit-config.sh no-fetch

# audit-fetch は暫定の名前（人が確定する）。DPOL-33・TASK-679 1/4。通信する。cargo-deny・cargo-audit には取得させず、git で 1 回だけ取得して 2 つの DB を同じ commit にそろえる。
audit-fetch: ## advisory DB の取得を 1 回に固定する入口（git で 1 回取得し、2 つの道具の DB を同じ commit にそろえる。変更のある DB は消さず 2 で止める。通信する）。直接: scripts/fetch-advisory-db.sh
	@scripts/fetch-advisory-db.sh

# audit-run は暫定の名前（人が確定する）。DPOL-33・TASK-679 2/4。取得しない。前に make audit-fetch を流す。
audit-run: ## 取得なしの依存の監査の実行の入口（cargo-deny 4 検査と cargo-audit を 2 つの lockfile で流す。cargo-deny は --locked --disable-fetch、cargo-audit は --no-fetch。deny.toml の例外の期限・設定の値・例外の前提の確認も含み、index を読めない実行は 2。0 全て合格・1 検出あり・2 検査不能）。直接: scripts/run-dependency-audit.sh
	@scripts/run-dependency-audit.sh

# deny-expiry は暫定の名前（人が確定する）。DPOL-20・TASK-671 2/4・4/4（承認の根拠の行の検査 A1〜A3）。audit-run からも呼ばれる。make lint へは結線しない。CI では audit-run 経由で deps-audit ジョブから走る（TASK-680 2/6）。
deny-expiry: ## deny.toml の例外の期限切れ・期限の欠け・承認の根拠の行の欠けの検査（例外ごとの `# 期限: YYYY-MM-DD` を UTC の今日と比べ、`# 承認の根拠:` の行の形を見る。自己試験つき。0 合格・1 違反・2 検査不能。検査のみ）。直接: scripts/check-deny-expiry.sh
	@scripts/check-deny-expiry.sh

# deny-settings は暫定の名前（人が確定する）。DPOL-20・#7500。`lint` と `audit-run` からも呼ばれる。
deny-settings: ## deny.toml の licenses の例外以外の設定が認めた値のままかの検査（ignore・skip の追加、値の緩和、未知のキー。自己試験つき。0 合格・1 違反・2 検査不能。検査のみ）。直接: scripts/check-deny-settings.sh
	@scripts/check-deny-settings.sh

# crypto-scan は暫定の名前（人が確定する）。check からも呼ばれる（TASK-715 4/4）。LIB-21・DPOL-4・DPOL-47・TASK-715 (3/4)。
crypto-scan: ## 自作の暗号処理の走査（合否は本番メンバーの C1〜C5。試験専用 crate と N1・N2 は参考の警告。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）。直接: scripts/check-crypto-primitives.sh
	@scripts/check-crypto-primitives.sh

# ci-needs は暫定の名前（人が確定する）。check からも呼ばれる（TASK-6 10/10）。
ci-needs: ## ci-complete の needs と ci.yml の全ジョブの一致・if: always()・skipped の許容の対の検査（ci-complete の本文と、ci.yml と同じディレクトリの pr-title.yml のファイル全体は正規形と照合し、解釈できない・不正な UTF-8・シンボリックリンクは終了コード 2。同じディレクトリの別の workflow ファイルのジョブの check 名が `ci-complete`・`pr-title.yml` の check 名と同じ形（ジョブ ID が `ci-complete` なら `name` の値によらず。`ci.yml` 内の `pr-title.yml` と同名のジョブを含む。大文字小文字・空白の連なりを畳む）と、照合できない形（名前の式・`~`／`null` の `name`・閉じない引用符やフロー形式（深い行を含む）・`strategy`・読めない構造）も終了コード 2。発見的な行の走査で YAML を完全には解釈せず、限界は script の冒頭に書いてある。make check からも呼ばれる。検査のみ）。直接: scripts/check-ci-complete.sh
	@scripts/check-ci-complete.sh

# html-scan は暫定の名前（人が決める）。make check・CI への結線は TASK-771 (8/8)（#5802）。UISF-2・UISF-18・TASK-771 (2/8)・(4/8)。
html-scan: ## HTML の出力が SafeHtml に限られることの走査（合否は本番メンバーの H0〜H11。試験専用 crate は参考の警告。発見的で人のレビューの代わりにならない。検査のみ）。直接: scripts/check-safe-html.sh
	@scripts/check-safe-html.sh

# secret-impl は暫定の名前（人が決める）。make check（CI の check ジョブ）からも呼ばれる（TASK-511 8/8）。SECR-15・SECR-31・TASK-511 (7/8)。
secret-impl: ## 秘密値の型の実装の数の走査（合否は S1 がちょうど 1 件で crates/secret の下・S2 が 0 件。R1・R2 は参考。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）。直接: scripts/check-secret-impl.sh
	@scripts/check-secret-impl.sh

# db-contract は暫定の名前（人が決める）。make check（CI の check ジョブ）からも呼ばれる（TASK-584 8/8）。AUDB-1・AUDB-3・TASK-584 (6/8・7/8)。W2 は DPOL-37・TASK-684 (3/8)。
db-contract: ## 契約テストの本体の DB 固有の語（W1）・契約 trait の crate の SQL・ロック・誤りコード（W2）・汎用 CRUD の trait（G1〜G3）の走査（合否は W1・W2・G1〜G3 が 0 件。X1〜X3 は参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）。直接: scripts/check-db-contract.sh
	@scripts/check-db-contract.sh

# audit-ids は暫定の名前（人が決める）。make check（CI の check ジョブ）からも呼ばれる（TASK-785 4/4）。AAUD-42・TASK-785 (2/4)。
audit-ids: ## 監査の記録が持つ内部の ID（本人 ID・認証イベント ID）が、公開 API の戻り値（R1）・照会・エクスポートの口（R2）・カーソル（R3）に出ないことの走査（合否は R1〜R3 が 0 件。X2・試験専用メンバーは参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）。直接: scripts/check-audit-ids.sh
	@scripts/check-audit-ids.sh

# pid-exits は暫定の名前（人が確定する）。TASK-791 1/4・2/4・CLM-42。make check（CI の check ジョブ）からも呼ばれる（TASK-791 4/4）。
pid-exits: ## 公開 API・ログ・イベント・エラーに内部の本人 ID と保存した sub・sid が出ず、それを包む型が表示・書き出しのできる形でないことの走査（TASK-791 1/4・2/4・#7845・CLM-42。発見的。自己試験つき。検査のみ。make check からも呼ばれる）。直接: scripts/check-principal-exits.sh
	@scripts/check-principal-exits.sh

# plugin-args は暫定の名前（人が決める）。make check・CI へは結線しない。PLG-20・TASK-737 (2/6)。
plugin-args: ## Plugin の引数が当該の接続と流れに限られることの走査（合否は P1〜P3。trait が repo に無い間は検査不能で終了コード 2。発見的で人のレビューの代わりにならない。検査のみ）。直接: scripts/check-plugin-args.sh
	@scripts/check-plugin-args.sh

# method-add は暫定の名前（人が決める）。make check・CI へは結線しない（結線は人が決める）。PLG-37・PLG-41〜PLG-43・TASK-717 の追記（#6331）。
method-add: ## 方式の追加に検査表の行と契約テストの組が同時にそろうことの走査（合否は M0〜M4。検査表か組の目印が無ければ検査不能で終了コード 2。発見的で人のレビューの代わりにならない。検査のみ）。直接: scripts/check-method-addition.sh
	@scripts/check-method-addition.sh

# pg-check は暫定の名前（人が確定する）。起動・停止の make ターゲットは置かない
# （make の子プロセスは生成したパスワードを呼び出し元のシェルへ export できず、保存へ流れるため。SECR-6）。
pg-check: ## 開発・検証用 PostgreSQL の起動の確かめ（起動中が対象。起動・停止はしない。CI 外）。直接: scripts/dev-pg-check.sh
	@scripts/dev-pg-check.sh

# it-db は暫定の名前（人が確定する）。Docker を使う結合試験（#[ignore]）の明示の入口。CI には載せない（TASK-6）。
it-db: ## ハーネスの DB 結合試験（Docker 必須・#[ignore] の試験を流す。CI 外）。直接: scripts/it-db.sh
	@scripts/it-db.sh

# it-db-ci は暫定の名前（人が確定する）。CI の DB ジョブ（it-db-ci）が呼ぶ入口で、枠の試験（db_job_frame）と関数の実行権限の点検（function_privilege_pg。AUDB-80・#7753）だけを流す（TASK-6。#52）。
# パスワードは試験プロセスの中で生成する（SECR-6）。ここでも CI でも起動・停止の手順は持たない。
it-db-ci: ## CI の DB ジョブの入口（Docker・Docker Compose・openssl 必須・枠の試験と関数の実行権限の点検だけを流す。どちらかが一致 0 件か、点検の必要な試験が無ければ失敗）。直接: scripts/it-db-ci.sh
	@scripts/it-db-ci.sh

# e2e-chrome は暫定の名前（人が確定する）。chromedriver を使う E2E（#[ignore]）の明示の入口。CI には載せない（TASK-6）。
e2e-chrome: ## ハーネスの Chrome の E2E（chromedriver 必須・#[ignore] の試験を流す。CI 外）。直接: scripts/e2e-chrome.sh
	@scripts/e2e-chrome.sh

# e2e-firefox は暫定の名前（人が確定する）。geckodriver を使う E2E（#[ignore]）の明示の入口。CI には載せない（TASK-6）。
e2e-firefox: ## ハーネスの Firefox の E2E（geckodriver・Firefox 必須（記録のある組み合わせは Firefox 156〜158 + geckodriver 0.37.1。詳細は scripts/e2e-firefox.sh）・#[ignore] の試験を流す。CI 外）。直接: scripts/e2e-firefox.sh
	@scripts/e2e-firefox.sh

# load-trial は暫定の名前（人が確定する）。計測・負荷のハーネスの小さな試し実行の明示の入口。CI には載せない（同じ試験は make test に入っている。TASK-12 10/10）。
load-trial: ## 計測・負荷のハーネスの小さな試し実行（Docker 不要・stub が相手・記録の本文を標準出力に出す・0 件は失敗。CI 外）。直接: scripts/load-trial.sh
	@scripts/load-trial.sh

# scan-report は暫定の名前（人が確定する）。試験の後処理の走査（検出力の対照つき）の要約だけを出す入口。CI の build-test でも流す（TASK-500 5/6）。
scan-report: ## 後処理の走査の結果の要約（固定の語彙と件数だけ・対照つき・0 件の合格は要約が揃うときだけ）。直接: scripts/scan-report.sh
	@scripts/scan-report.sh

# jwt-accept は暫定の名前（人が確定する）。下流を接続する前の受け入れ試験の明示の入口。CI には専用の step を置かない（同じ試験は make test に入っている。TASK-371 7/8）。
jwt-accept: ## 下流を接続する前の受け入れ試験（client の偽の口・core の発行経路）を流し件数だけを出す（0 件は失敗。専用の CI step なし）。直接: scripts/jwt-accept.sh
	@scripts/jwt-accept.sh

# ci-timing は暫定の名前（人が確定する）。CI の中では流さない（TASK-6 9/10。#56）。
ci-timing: ## CI のジョブごとの実行時間の記録を取る（読み取りのみ。gh の認証・jq・ネットワークが要る。CI 外）。直接: scripts/ci-timing.sh report
	@scripts/ci-timing.sh report

# fault-trial は暫定の名前（人が確定する）。障害注入のハーネスの試し実行の明示の入口。CI には載せない（同じ試験の主試験は make test に入っている。TASK-13 8/8）。
fault-trial: ## 障害注入のハーネスの試し実行（Docker 不要・基準線と注入ありの 2 つの記録の本文を標準出力に出す・0 件は失敗。CI 外）。直接: scripts/fault-trial.sh
	@scripts/fault-trial.sh

# api-diff は暫定の名前（人が確定する）。CI への結線は TASK-717 (3/8)（#5215。api-diff ジョブ）。LIB-8・TASK-717 (2/8)。
api-diff: ## 直前の版との公開 API の差分の検査（API_BASELINE_REV で基準の rev を明示。無ければ 2。cargo-semver-checks（破壊的変更で 1）と cargo-public-api（署名の変化は互換か不明のため 3 で人が確認）が要る。自己試験つき。CI の api-diff ジョブは API_DIFF_SEMVER_ONLY=1 で cargo-semver-checks だけを流す（cargo-public-api の補完と終了コード 3 はローカル専用）。検査のみ）。直接: scripts/check-api-diff.sh
	@scripts/check-api-diff.sh

# lib-api は暫定の名前（人が確定する）。CI への結線は未定。LIB-1・LIB-3・TASK-717 追記（#6330）。
lib-api: ## 公開 API の区分の分類と LIB-3 の走査（本体の 4 crate。区分の無い項目か LIB-3 の違反があれば 1。cargo-public-api が要る。自己試験つき。CI 外。検査のみ）。直接: scripts/check-lib-api.sh
	@scripts/check-lib-api.sh

# provider-api は暫定の名前（人が確定する）。CI への結線は #5772。OPRV-74・TASK-779。
provider-api: ## OIDC Provider の公開 API の走査（core。違反は 1。違反 0 件でも口が未公開なら 2。cargo-public-api が要る。自己試験つき。CI 外。検査のみ）。直接: scripts/check-provider-api.sh
	@scripts/check-provider-api.sh

# deprecation は暫定の名前（人が確定する）。make check・CI への結線は未定。LIB-9・TASK-717 (4/8)（#5216）。
deprecation: ## 破壊的変更時の deprecated の規則の検査（API_BASELINE_REV で基準の rev を明示。無ければ 2。削除された公開項目が基準で #[deprecated] を持ち、版が major に上がっていることを見る。cargo-semver-checks が要る。違反で 1・検査不能で 2。自己試験つき。CI 外。検査のみ）。直接: scripts/check-deprecation.sh
	@scripts/check-deprecation.sh

# non-exhaustive は暫定の名前（人が確定する）。make check・CI への結線は未定。LIB-22・TASK-717 (6/8)（#5218）。
non-exhaustive: ## 公開の列挙型・構造体の #[non_exhaustive] の検査（clippy の exhaustive_enums・exhaustive_structs を --force-warn で流し、付けない型は直前の doc に「non_exhaustive を付けない理由: …」の行が要る。違反で 1・検査不能で 2。自己試験つき。CI 外。検査のみ）。直接: scripts/check-non-exhaustive.sh
	@scripts/check-non-exhaustive.sh

# spec-count は暫定の名前（人が決める）。spec を読むだけで書き込まない。docs/spec 未取得なら 2。make check・CI には入れない。TASK-74 4/6・ACPT-7。
spec-count: ## spec の 04-behavior の振る舞いの行を数え、README のステータスサマリーの表と突き合わせる（一致は材料で判定ではない。読むだけ。spec 未取得なら 2。make check・CI には入れない）。直接: scripts/spec-status-count.sh
	@scripts/spec-status-count.sh

# spec-check は暫定の名前（人が決める）。spec を読むだけで書き込まない。docs/spec 未取得なら 2。make check・CI には入れない。結果は材料で判定ではない。TASK-74 5/6・ACPT-7。
spec-check: ## spec の 04-behavior の確定の根拠・仮想の合格・確定の記録を数える全行の検査（該当ありは 1・検査不能は 2。読むだけ。変更の検査は直接 scripts/spec-status-check.sh --base <base> <head>。make check・CI には入れない）。直接: scripts/spec-status-check.sh
	@scripts/spec-status-check.sh
