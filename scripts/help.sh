#!/usr/bin/env bash
# Make を介さない操作一覧。`make help` は Makefile の `## ` コメントから
# 機械的に生成されるのに対し、本ファイルは手動で保守する一覧であり、
# 両者を自動で同期する仕組みは無い。Makefile のターゲットを追加・改名・
# 削除したら同じ変更で本ファイルも更新すること。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"

cat <<'EOF'
このリポジトリの操作と、Make を使わずに直接実行する方法:

  help        scripts/help.sh                この一覧を表示する
  doctor      scripts/doctor.sh              開発環境を診断する（読み取りのみ。何も導入・修復しない）
  setup       scripts/setup.sh               Git hooks 有効化と .env 雛形の配置（再実行しても安全）
  check       scripts/check.sh               editorconfig-checker + shellcheck + 暗号の自作の走査（crypto-scan）+ ci-complete の needs の検査（ci-needs）+ 秘密値の型の実装の数の走査（secret-impl）+ 契約テストの語・契約 trait の crate の SQL／ロック／誤りコード・汎用 CRUD の trait の走査（db-contract）+ 監査の記録の内部 ID の走査（audit-ids）+ 表への書き込みの走査（db-writes）+ 試験用の経路と入力の経路の走査（test-paths）+ 認証コアの直接の呼び出しの走査（core-calls）+ ブラウザ側のストレージ API の使用の走査（storage-api）+ 値の SQL への埋め込みの走査（sql-embed）+ 秘密値の取り出しの呼び出し箇所と一覧の照合（secret-expose）+ Set-Cookie を組み立てる箇所の走査（set-cookie）+ console の分離の走査（console-iso）+ 本人 ID の出口の走査（pid-exits）（ソースは変更しない）
  test-hooks  scripts/hooks/test-hooks.sh    フックスクリプト自体の回帰テスト（bash + git が基本。part 7 の crate-deps（python3 の tomllib も要る）と part 12 の lib-deps（secret-deps の試験は python3 も要る）と part 22 の db-deps と part 36 の sign-deps と part 38 の plugin-sdk と part 21 の non-exhaustive（clippy も要る）だけ cargo、part 13 の ci-timing と part 15 の pr-base-check と part 37 の scheduled-liveness と part 40 の ci-test-group だけ jq が要り、無ければローカルは SKIP、CI では失敗。part 41 の provider-api は python3 の tomllib が要り、扱いは同じ）
  secret-scan scripts/hooks/secret-scan.sh --tracked   追跡ファイル全体の秘密情報の混入検査（検査のみ。値は出さず件数で判定）
  scan-canary scripts/secret-scan-canary.sh   secret-scan の陰性対照（ダミーで検出器が 1 を返し、集計行が期待と完全に一致し、ダミー値が出ないことを確かめる。何も変更しない）
  build       cargo build --workspace --locked   workspace 全体をビルドする（--locked。--all-features は使わない）
  test        cargo test --workspace --locked    workspace 全体の試験を流す
  test-ci-1   scripts/ci-test-group.sh 1     CI の試験の組 1（組 2 以外の全部と doctest）を流し、ちょうど 1 回ずつ流れたことを照合する（名前は暫定）
  test-ci-2   scripts/ci-test-group.sh 2     CI の試験の組 2（名指しの重い統合試験）を流し、同じく照合する（名前は暫定）
  fmt         cargo fmt --all                rustfmt で整形を適用する（ソースを書き換える）
  lint        scripts/lint.sh                rustfmt の差分検査 + clippy -D warnings + crate 間の依存の向き + vendored 検査 + 本体の禁止の依存の検査 + DB 実装への依存の検査（db-deps）+ openssl の根・直接宣言・JWT の backend・JWT の feature の検査（ssl-roots・ssl-direct・jwt-backend・jwt-features。rsa-absent は cargo-deny が要るため CI の別 step）+ ライセンスの例外 2 件（r-efi・libfuzzer-sys）の前提の検査（license-exceptions）+ deny.toml の設定の値の検査（deny-settings）+ 認証コアの禁止の依存の検査（core-deps）+ 秘密値の型の crate の依存と参照の検査（secret-deps）+ 署名鍵の部品の HTTP の枠組みへの依存の検査（sign-deps）+ 本体と共通部品の接続先ごとの SDK への依存の検査（plugin-sdk）（ソースは変更しない）
  crate-deps  scripts/check-crate-deps.sh    crate 間の依存の向きの検査（許可表との照合）
  lib-deps    scripts/check-lib-deps.sh      本体の crate の通常の依存の禁止 crate の検査（cargo tree。陰性対照つき。検査のみ）
  core-deps   scripts/check-core-deps.sh     認証コア（fandhe-auth-core）の依存に DPOL-1 の禁止の crate と検索・LLM の禁止（SECR-28。scripts/search-llm-deny.txt）が 0 件かの検査（cargo tree。自己試験つき。検査のみ）
  secret-deps scripts/check-secret-deps.sh   秘密値の型の crate（fandhe-auth-secret）の依存が許可の表の内で、core・client・db-tests が同じ crate を参照するかの検査（自己試験つき。検査のみ）
  core-calls  scripts/check-core-calls.sh    認証コアの本番ソースに時刻・乱数・ファイル・ネットワークの直接の呼び出しと検索・LLM の呼び出し（SECR-28）が 0 件かの走査（発見的。自己試験つき。検査のみ）
  db-deps     scripts/check-db-deps.sh       RP 向け・共有型・frontend の crate と契約テストの本体（db-tests。DPOL-37）が DB 実装に依存しない（0 件）ことの検査（cargo tree。dev・全 feature を含む。陰性対照つき。検査のみ）
  sign-deps   scripts/check-sign-deps.sh     署名鍵の部品を持つ crate の依存に HTTP の枠組みが 0 件かの検査（cargo tree。全 feature。自己試験つき。検査のみ）
  plugin-sdk  scripts/check-plugin-sdk.sh    本体と OIDC 共通部品の依存に接続先ごとの SDK が 0 件かの検査（cargo tree。全 feature・dev を含む。自己試験つき。検査のみ）
  db-writes   scripts/check-db-writes.sh     RP 向け・共有型・frontend の crate に表への書き込み（SQL の書き込み・DDL）とストレージ契約の名指しが無い（0 件）ことの走査（陰性対照つき。検査のみ）
  storage-api scripts/check-storage-api.sh   crates/ のコードとアセットにブラウザ側のストレージ API の使用が無い（0 件）ことの走査（発見的。自己試験つき。検査のみ）
  sql-embed   scripts/check-sql-embed.sh     sqlx に依存する crate の SQL に値を文字列で埋め込める口（AssertSqlSafe・leak・QueryBuilder・生の文の API）が無い（0 件）ことの走査（発見的。自己試験つき。検査のみ）
  secret-expose scripts/check-secret-expose.sh 秘密値の取り出し（expose・reveal 系）の呼び出し箇所が一覧と一致するかの照合（発見的。自己試験つき。検査のみ）
  set-cookie  scripts/check-set-cookie.sh    Set-Cookie を組み立てる箇所が認証 Cookie と state の Cookie の発行と消去の部品の中だけかの走査（発見的。自己試験つき。検査のみ）
  console-iso scripts/check-console-iso.sh   console 固有の表・stub への依存と会話 session の識別子との混同が無い（0 件）ことの走査（TASK-239 1/4〜3/4・SESS-41・SESS-42。発見的。自己試験つき。検査のみ）
  ops-impl    scripts/check-ops-impl.sh      運用の実装（配備・監視・SQL・常駐など）が本体の repo に無いことの走査（発見的。自己試験つき。検査のみ）
  no-vendored scripts/check-openssl-vendored.sh openssl-sys の vendored の検査（合否は本番メンバーの normal・build 依存で、既定 feature と PROD_FEATURES で明示した feature だけ。全 feature の走査は参考（警告）。静的リンクを強いる設定の検出を含む。検査のみ）
  ssl-roots   scripts/check-openssl-roots.sh openssl の逆依存の根が許可表（webauthn-rs 系の正確な名前）の中だけかの検査（直接の親の規則・openssl-sys も合否・来源は crates.io に限る・範囲は no-vendored の走査 A と同じ。許可表と読みは〔提案〕で暫定。自己試験つき。検査のみ）
  ssl-direct  scripts/check-openssl-direct.sh openssl の直接宣言（依存の表・別名 package・workspace.dependencies・patch・replace）が本番の Cargo.toml に 0 件かの検査（tomllib で構造として読み、cargo metadata の依存名も照合。試験専用メンバー・別 workspace は参考の警告。名前・節・規則は〔提案〕で暫定。自己試験つき。検査のみ）
  test-paths  scripts/check-test-paths.sh 試験用の経路を示す feature 定義・cfg の分岐と、環境変数・設定・引数・ヘッダの入力の経路の走査（合否は本番メンバーの F1〜F5・E1〜E6・試験専用 crate は参考の警告。述語を字句解析して閉じ括弧まで読み、mod の木で本番の領域を決める。自己試験つき。名前・規則は〔提案〕で暫定。make check からも呼ばれる。検査のみ）
  jwt-backend scripts/check-jwt-backend.sh JWT の署名・検証が aws-lc-rs か ring に限られることの検査（本番の木で JWT の crate 以下の推移閉包に openssl 系・別の暗号 backend が無く、aws-lc-rs か ring があること。JWT の crate の表の外・本番メンバーの直接の別 backend も違反。参考の B・C は警告。名前・規則は〔提案〕で暫定。自己試験つき。検査のみ）
  jwt-features scripts/check-jwt-features.sh jsonwebtoken の暗号 backend の feature が aws_lc_rs だけの検査（本番の木で rust_crypto が無く aws_lc_rs があること。許可の表の外の feature も違反。参考の B・C・D は警告。jsonwebtoken が 0 件でも合格だが DPOL-17 を満たしたとは言わない。名前・規則は〔提案〕で暫定。RP 向け crate が走査の範囲に無ければ検査不能（2）。自己試験つき。検査のみ）
  rsa-absent scripts/check-rsa-absent.sh bans と `cargo tree -i rsa` の両方で本番 crate 全体に rsa が 0 件の検査（bans の banned 診断を JSON で数え、本番の木の逆引きは「一致なし」または「出力なし」だけ合格。deny.toml の rsa の項目と graph の形も検査。workspace 全体の bans の rsa 以外の error は参考の件数で、残る間は DPOL-18 を満たしたとは言わない。規則は〔提案〕で暫定。RP 向け crate が走査の範囲に無ければ検査不能（2）。RP 向け crate を根にした bans の error（全 code）が 1 件以上なら違反（DPOL-21・TASK-370 6/8）。自己試験つき。検査のみ）
  license-exceptions scripts/check-license-exceptions.sh deny.toml の例外（r-efi の LGPL・libfuzzer-sys の NCSA）の前提の検査（cargo metadata と Cargo.lock で出所・版・式の一致、libfuzzer-sys が fuzz の workspace の外に無いこと、例外がこの 2 件だけであること、[licenses] の節の形と allow への追加、追跡された Cargo.toml が検査する workspace の外に無いこと。自己試験つき。検査のみ）
  deny-expiry scripts/check-deny-expiry.sh   deny.toml の例外の期限切れ・期限の欠け・承認の根拠の行の欠けの検査（例外ごとの `# 期限: YYYY-MM-DD` を UTC の今日と比べ、`# 承認の根拠:` の行の形を見る。自己試験つき。0 合格・1 違反・2 検査不能。検査のみ）
  deny-settings scripts/check-deny-settings.sh deny.toml の licenses の例外以外の設定が認めた値のままかの検査（ignore・skip の追加、値の緩和、未知のキー。自己試験つき。0 合格・1 違反・2 検査不能。検査のみ）
  crypto-scan scripts/check-crypto-primitives.sh 自作の暗号処理の走査（合否は本番メンバーの C1〜C5。試験専用 crate と N1・N2 は参考の警告。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）
  ci-needs    scripts/check-ci-complete.sh   ci-complete の needs と ci.yml の全ジョブの一致・if: always()・skipped の許容の対の検査（ci-complete の本文と、ci.yml と同じディレクトリの pr-title.yml のファイル全体は正規形と照合し、解釈できない・不正な UTF-8・シンボリックリンクは終了コード 2。同じディレクトリの別の workflow ファイルのジョブの check 名が `ci-complete`・`pr-title.yml` の check 名と同じ形（ジョブ ID が `ci-complete` なら `name` の値によらず。`ci.yml` 内の `pr-title.yml` と同名のジョブを含む。大文字小文字・空白の連なりを畳む）と、照合できない形（名前の式・`~`／`null` の `name`・閉じない引用符やフロー形式（深い行を含む）・`strategy`・読めない構造）も終了コード 2。発見的な行の走査で YAML を完全には解釈せず、限界は script の冒頭に書いてある。make check からも呼ばれる。検査のみ）
  html-scan   scripts/check-safe-html.sh     HTML の出力が SafeHtml に限られることの走査（合否は本番メンバーの H0〜H11。試験専用 crate は参考の警告。発見的で人のレビューの代わりにならない。検査のみ）
  secret-impl scripts/check-secret-impl.sh   秘密値の型の実装の数の走査（合否は S1 がちょうど 1 件で crates/secret の下・S2 が 0 件。R1・R2 は参考。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）
  db-contract scripts/check-db-contract.sh   契約テストの本体の DB 固有の語（W1）・契約 trait の crate の SQL・ロック・誤りコード（W2）・汎用 CRUD の trait（G1〜G3）の走査（合否は W1・W2・G1〜G3 が 0 件。X1〜X3 は参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）
  audit-ids   scripts/check-audit-ids.sh    監査の記録が持つ内部の ID（本人 ID・認証イベント ID）が、公開 API の戻り値（R1）・照会・エクスポートの口（R2）・カーソル（R3）に出ないことの走査（合否は R1〜R3 が 0 件。X2・試験専用メンバーは参考。自己試験つき。発見的で人のレビューの代わりにならない。make check からも呼ばれる。検査のみ）
  pid-exits   scripts/check-principal-exits.sh 公開 API・ログ・イベント・エラーに内部の本人 ID と保存した sub・sid が出ず、それを包む型が表示・書き出しのできる形でないことの走査（TASK-791 1/4・2/4・#7845・CLM-42。発見的。自己試験つき。検査のみ。make check からも呼ばれる）
  plugin-args scripts/check-plugin-args.sh   Plugin の引数が当該の接続と流れに限られることの走査（合否は P1〜P3。trait が repo に無い間は検査不能で終了コード 2。発見的で人のレビューの代わりにならない。検査のみ）
  method-add  scripts/check-method-addition.sh 方式の追加に検査表の行と契約テストの組が同時にそろうことの走査（合否は M0〜M4。検査表か組の目印が無ければ検査不能で終了コード 2。発見的で人のレビューの代わりにならない。検査のみ）
  audit-cfg   scripts/check-audit-config.sh fetch  cargo-audit が読む設定が無いこと（承認済みは無し）の検査。取得の前の段（CARGO_HOME は既定のみ。cargo-audit 0.22.2 の読み込み先。検査のみ）
  audit-cfg-nofetch scripts/check-audit-config.sh no-fetch  audit-cfg の取得なしの段（cargo-audit --no-fetch の前。advisory-db の状態の検査を加える。検査のみ）
  audit-fetch scripts/fetch-advisory-db.sh  advisory DB の取得を 1 回に固定する入口（git で 1 回取得し、2 つの道具の DB を同じ commit にそろえる。変更のある DB は消さず 2 で止める。通信する）
  audit-run   scripts/run-dependency-audit.sh  取得なしの依存の監査の実行の入口（cargo-deny 4 検査と cargo-audit を 2 つの lockfile で流す。cargo-deny は --locked --disable-fetch、cargo-audit は --no-fetch。deny.toml の例外の期限・設定の値・例外の前提の確認も含み、index を読めない実行は 2。0 全て合格・1 検出あり・2 検査不能）
  pg-check    scripts/dev-pg-check.sh        開発・検証用 PostgreSQL の起動の確かめ（起動中が対象。起動・停止はしない。CI 外）
  it-db       scripts/it-db.sh               ハーネスの DB 結合試験（Docker 必須・#[ignore] の試験を流す。CI 外）
  it-db-ci    scripts/it-db-ci.sh            CI の DB ジョブの入口（Docker・Docker Compose・openssl 必須・枠の試験と関数の実行権限の点検だけを流す。どちらかが一致 0 件か、点検の必要な試験が無ければ失敗）
  e2e-chrome  scripts/e2e-chrome.sh          ハーネスの Chrome の E2E（chromedriver 必須・#[ignore] の試験を流す。CI 外）
  e2e-firefox scripts/e2e-firefox.sh         ハーネスの Firefox の E2E（geckodriver・Firefox 必須（記録のある組み合わせは Firefox 156〜158 + geckodriver 0.37.1。詳細は scripts/e2e-firefox.sh）・#[ignore] の試験を流す。CI 外）
  load-trial  scripts/load-trial.sh          計測・負荷のハーネスの小さな試し実行（Docker 不要・stub が相手・記録の本文を標準出力に出す・0 件は失敗。CI 外）
  scan-report scripts/scan-report.sh         試験の後処理の走査の結果の要約（固定の語彙と件数だけ・対照つき・0 件の合格は要約が揃うときだけ）
  jwt-accept  scripts/jwt-accept.sh          下流を接続する前の受け入れ試験を流し件数だけを出す（0 件は失敗。同じ試験は make test でも流れる。SIGN-48・SIGN-51 の確定ではない）
  ci-timing   scripts/ci-timing.sh report    CI のジョブごとの実行時間の記録を取る（読み取りのみ。gh の認証・jq・ネットワークが要る。CI 外）
  spec-count  scripts/spec-status-count.sh   spec の 04-behavior の振る舞いの行を数え、README のステータスサマリーの表と突き合わせる（一致は材料で判定ではない。読むだけ。spec 未取得なら 2。make check・CI には入れない）
  spec-check  scripts/spec-status-check.sh   spec の 04-behavior の確定の根拠・仮想の合格・確定の記録を数える全行の検査（該当ありは 1・検査不能は 2。読むだけ。変更の検査は直接 scripts/spec-status-check.sh --base <base> <head>。make check・CI には入れない）
  fault-trial scripts/fault-trial.sh         障害注入のハーネスの試し実行（Docker 不要・基準線と注入ありの 2 つの記録の本文を標準出力に出す・0 件は失敗。CI 外）
  api-diff    scripts/check-api-diff.sh      直前の版との公開 API の差分の検査（API_BASELINE_REV で基準の rev を明示。無ければ 2。cargo-semver-checks（破壊的変更で 1）と cargo-public-api（署名の変化は互換か不明のため 3 で人が確認）が要る。自己試験つき。CI の api-diff ジョブは API_DIFF_SEMVER_ONLY=1 で cargo-semver-checks だけを流す（cargo-public-api の補完と終了コード 3 はローカル専用）。検査のみ）
  lib-api     scripts/check-lib-api.sh       公開 API の区分の分類と LIB-3 の走査（本体の 4 crate。区分の無い項目か LIB-3 の違反があれば 1。cargo-public-api が要る。自己試験つき。CI 外。検査のみ）
  provider-api scripts/check-provider-api.sh OIDC Provider の公開 API の走査（core。違反は 1。違反 0 件でも口が未公開なら 2。cargo-public-api が要る。自己試験つき。CI 外。検査のみ）
  deprecation scripts/check-deprecation.sh   破壊的変更時の deprecated の規則の検査（API_BASELINE_REV で基準の rev を明示。無ければ 2。削除された公開項目が基準で #[deprecated] を持ち、版が major に上がっていることを見る。cargo-semver-checks が要る。違反で 1・検査不能で 2。自己試験つき。CI 外。検査のみ）
  non-exhaustive scripts/check-non-exhaustive.sh   公開の列挙型・構造体の #[non_exhaustive] の検査（clippy の exhaustive_enums・exhaustive_structs を --force-warn で流し、付けない型は直前の doc に「non_exhaustive を付けない理由: …」の行が要る。違反で 1・検査不能で 2。自己試験つき。CI 外。検査のみ）

CI 向けに直接実行するコマンド:

  scripts/install-msrv.sh [COMPONENT...]  CI 向け。Cargo.toml の MSRV（scripts/msrv.sh が読む。終了コード 2 = 読めない）の toolchain を rustup で入れて既定にし、後続のステップへ RUSTUP_TOOLCHAIN で渡す（配布元の変数が設定済みなら 2。component は引数で渡す）
  scripts/install-api-diff-tools.sh     CI 向け（api-diff ジョブ）。cargo-semver-checks だけを版と SHA256 を検証して入れ、PATH に足す（env の宣言が要る。0 以外の失敗は全て 2）
  scripts/install-cargo-deny.sh         CI 向け（lint ジョブの make rsa-absent と install-audit-tools.sh が使う）。cargo-deny を版と SHA256 を検証して入れ、PATH に足す（env の宣言が要る。0 以外の失敗は全て 2）
  scripts/install-audit-tools.sh        CI 向け（ci.yml の deps-audit ジョブと scheduled.yml の audit ジョブ）。cargo-deny・cargo-audit を、ci.yml の env の版と SHA256 で検証して入れ、PATH に足す（0 以外の失敗は全て 2）
  scripts/scheduled-audit.sh [--drill]  CI 向け（scheduled.yml の audit ジョブ）。audit-fetch と audit-run の実体を続けて流し、advisory DB の commit と取得日時をログ・job summary・出力に写す（--drill は一時の lockfile での訓練。0 = 合格、1 = 検出あり、2 = 検査不能）
  scripts/notify-scheduled-audit.sh [--dry-run]  CI 向け（scheduled.yml の notify ジョブ）。定期の監査の状態が変わったときだけ issue で知らせる（gh が要る。入力は環境変数。--dry-run と main 以外の ref では書き込まない。0 = 済んだか不要、2 = 失敗）
  scripts/secret-scan-ci.sh [PATH]      CI 向けの入口（PATH は走査対象のリポジトリのルート）。HEAD の tree から作った一時 index を --summary（件数のみ公開）で走査し、続けて陰性対照を実行。作業中の index は読まない。終了コード 0 = 検出なし / 1 = 検出、または陰性対照の失敗（検出器の異常）/ 2 = 検査不能
  scripts/ci-changes.sh                 CI 向け（check ジョブ）。フックに関わる変更の有無を macos=true / macos=false の 1 行で出す（main 向けの PR でフックに関わるファイルが変わっていないときだけ false。判定できなければ true。2026-12-08 から出力は macOS の 2 ジョブの起動の条件に使っていない）
  scripts/assign-main-red-issue.sh      CI 向け（main-red-notify.yml）。main の赤の通知の open の issue に担当者がいなければ付ける（gh が要る。入力は環境変数。GitHub の読み書きの失敗は警告だけ。0 = 済んだか不要、2 = 入力の誤り）
  scripts/pr-base-check.sh              CI 向け（pr-title.yml）。PR の timeline の最新の base の付け替えの後に、head で ci.yml の run が作られたかを確かめる（gh・jq が要る。入力は環境変数。終了コード 0 = 付け替えなしか run あり / 1 = run なし / 2 = 検査不能）

Git hooks（lefthook.yml から呼ばれる。直接実行も可）:

  scripts/hooks/secret-scan.sh          staged 差分の秘密情報検知（--tracked は追跡ファイル全体。フックからは呼ばない）
  scripts/hooks/commit-msg-check.sh F   コミットメッセージ F の Conventional Commits 検証
  scripts/hooks/shellcheck-staged.sh F...  staged の *.sh を最大 CPU 数のバッチに分けて並列で shellcheck する（引数 0 件は何もしない。0 = 成功、1 = 指摘だけ、2 = 検査不能）

`make <target>` は上記と同じコマンドを呼ぶだけの薄い入口であり、
処理の定義は scripts/ 側にのみ存在する。
EOF
