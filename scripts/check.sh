#!/usr/bin/env bash
# 非破壊の静的チェック。ソース・設定は変更しない。
# - editorconfig-checker: .editorconfig の宣言（改行・インデント・末尾空白等）への準拠
# - shellcheck: scripts/・dev/ 配下のシェルスクリプト
# - 暗号の基本処理の自作の走査（TASK-715・LIB-21。scripts/check-crypto-primitives.sh。外す引数・環境変数は無い）
# - ci-complete の needs の検査（TASK-6 10/10。scripts/check-ci-complete.sh。外す引数・環境変数は無い）
# - 秘密値の型の実装の数の走査（TASK-511 8/8・SECR-15・SECR-31。scripts/check-secret-impl.sh。外す引数・環境変数は無い）
# - 契約テストの本体の語・契約 trait の crate の SQL／ロック／誤りコード・汎用 CRUD の trait の走査（TASK-584 8/8・AUDB-1・AUDB-3。scripts/check-db-contract.sh。外す引数・環境変数は無い）
# - 監査の記録が持つ内部 ID の外への出口の走査（TASK-785 4/4・AAUD-42。scripts/check-audit-ids.sh。外す引数・環境変数は無い）
# - 表への書き込みの走査（TASK-663 4/4・DPOL-7。scripts/check-db-writes.sh。外す引数・環境変数は無い）
# - 試験用の経路と入力の経路の走査（TASK-676 8/8・DPOL-28・DPOL-30・DPOL-32。scripts/check-test-paths.sh。外す引数・環境変数は無い。python3 3.11 以上〔tomllib〕が要り、無ければ検査不能で失敗）
# - 認証コアの直接の呼び出しの走査（TASK-659 4/8・DPOL-1。scripts/check-core-calls.sh。外す引数・環境変数は無い。python3 3.11 以上〔tomllib〕が要り、無ければ検査不能で失敗）
# - ブラウザ側のストレージ API の使用の走査（TASK-190 6/8・PKEY-9。scripts/check-storage-api.sh。外す引数・環境変数は無い）
# - 契約の実装の SQL への値の埋め込みの走査（TASK-632 1/6・AUDB-44。scripts/check-sql-embed.sh。外す引数・環境変数は無い。python3 3.11 以上〔tomllib〕が要り、無ければ検査不能で失敗）
# - 秘密値の取り出しの呼び出し箇所と一覧の照合（TASK-515 3/4・SECR-16。scripts/check-secret-expose.sh。外す引数・環境変数は無い。python3 3.11 以上が要る）
# - Set-Cookie を組み立てる箇所の走査（TASK-214 5/8・SESS-1。scripts/check-set-cookie.sh。外す引数・環境変数は無い。python3 3.11 以上が要る）
# - console 固有の表・stub への依存と会話 session の識別子との混同の走査（TASK-239 3/4・SESS-41・SESS-42。scripts/check-console-iso.sh。外す引数・環境変数は無い。python3 3.11 以上が要る）
# - 公開 API・ログ・イベント・エラーの内部の本人 ID と保存した sub・sid の出口の走査（TASK-791 4/4・CLM-42。scripts/check-principal-exits.sh。外す引数・環境変数は無い。python3 3.11 以上〔tomllib〕が要り、無ければ検査不能で失敗）
# ツールが無い場合は「未検査で成功」にせず失敗させる。
# 言語固有のチェック（fmt --check・lint・test 等）は派生リポジトリで追記する。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd editorconfig-checker
require_cmd shellcheck

cd "${ROOT_DIR}"

log "editorconfig-checker (exclusions: .editorconfig-checker.json)"
editorconfig-checker

log "shellcheck scripts/**/*.sh dev/**/*.sh"
find scripts dev -type f -name '*.sh' -print0 | xargs -0 shellcheck

log "crypto-scan (scripts/check-crypto-primitives.sh)"
"${DIR}/check-crypto-primitives.sh"

log "ci-complete needs (scripts/check-ci-complete.sh)"
"${DIR}/check-ci-complete.sh"

log "secret-impl (scripts/check-secret-impl.sh)"
"${DIR}/check-secret-impl.sh"

log "db-contract (scripts/check-db-contract.sh)"
"${DIR}/check-db-contract.sh"

log "audit-ids (scripts/check-audit-ids.sh)"
"${DIR}/check-audit-ids.sh"

log "db-writes (scripts/check-db-writes.sh)"
"${DIR}/check-db-writes.sh"

log "test-paths (scripts/check-test-paths.sh)"
"${DIR}/check-test-paths.sh"

log "core-calls (scripts/check-core-calls.sh)"
"${DIR}/check-core-calls.sh"

log "storage-api (scripts/check-storage-api.sh)"
"${DIR}/check-storage-api.sh"

log "sql-embed (scripts/check-sql-embed.sh)"
"${DIR}/check-sql-embed.sh"

log "secret-expose (scripts/check-secret-expose.sh)"
"${DIR}/check-secret-expose.sh"

log "set-cookie (scripts/check-set-cookie.sh)"
"${DIR}/check-set-cookie.sh"

log "console-iso (scripts/check-console-iso.sh)"
"${DIR}/check-console-iso.sh"

log "pid-exits (scripts/check-principal-exits.sh)"
"${DIR}/check-principal-exits.sh"
