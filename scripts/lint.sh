#!/usr/bin/env bash
# Rust の静的検査（ソースは変更しない。整形の適用は `make fmt`）。
# rustfmt の差分検査 → clippy（警告をエラーにする）→ crate 間の依存の向きの検査 → openssl の vendored の検査（DPOL-13）→
# 本体の crate の禁止の依存の検査（check-lib-deps.sh。LIB-2・DPOL-1・TASK-714・#5164）を順に流す。
# DB 実装への依存の検査（check-db-deps.sh。DPOL-7・TASK-663 4/4）も末尾で流す（`cargo tree --all-features` は解決を見るだけでビルドしない）。
# openssl の逆依存の根・直接宣言・JWT の backend の検査（check-openssl-roots.sh・check-openssl-direct.sh・check-jwt-backend.sh。DPOL-10・DPOL-11・TASK-665 5/6）も末尾で流す
# （`cargo tree`・`cargo metadata --no-deps` は解決を見るだけでビルドしない）。
# JWT の backend の feature の検査（check-jwt-features.sh。DPOL-17・TASK-669 4/4）も末尾で流す。rsa の検査（`make rsa-absent`。DPOL-18）は cargo-deny が要るため、CI の lint ジョブの別 step で流す。
# deny.toml のライセンスの例外 2 件（r-efi@=7.2.0 の LGPL・libfuzzer-sys@=0.4.13 の NCSA）の前提（crates.io の出所・版・式・置き場・例外の形・[licenses] の節の形）の検査（check-license-exceptions.sh。DPOL-22・DPOL-24・TASK-673 3/6）も末尾で流す
# （`cargo metadata` は解決を見るだけでビルドしない）。
# deny.toml の設定の値の検査（check-deny-settings.sh。DPOL-20）もその後で流す。
# 認証コアの DPOL-1 の禁止の依存の検査（check-core-deps.sh。DPOL-1・TASK-659 5/8）も末尾で流す（`cargo tree` は解決を見るだけでビルドしない）。
# 秘密値の型の crate の依存と参照の検査（check-secret-deps.sh。DPOL-41・TASK-686 3/6）も末尾で流す（全 feature の解決を読むだけでビルドしない）。
# 署名鍵の部品の HTTP の枠組みへの依存の検査（check-sign-deps.sh。SIGN-62・TASK-792 1/6）も末尾で流す（`cargo tree --all-features` は解決を見るだけでビルドしない）。
# 本体と共通部品の接続先ごとの SDK への依存の検査（check-plugin-sdk.sh。PLG-27・TASK-739 8/10）も末尾で流す（`cargo tree --all-features` は解決を見るだけでビルドしない）。
# --all-features は使わない（DPOL-31。`cargo metadata` での読み取りは除く。TASK-673 の記録 §3）。CI の lint ジョブが `make lint` 経由で呼ぶ（TASK-6）。
# 呼び出し元: `make lint`。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd cargo
require_cmd cargo-fmt
require_cmd cargo-clippy

cd "${ROOT_DIR}"

log "cargo fmt --all --check"
cargo fmt --all --check

log "cargo clippy (-D warnings)"
cargo clippy --workspace --all-targets --locked -- -D warnings

"${DIR}/check-crate-deps.sh"
"${DIR}/check-openssl-vendored.sh"
"${DIR}/check-lib-deps.sh"
"${DIR}/check-db-deps.sh"
"${DIR}/check-openssl-roots.sh"
"${DIR}/check-openssl-direct.sh"
"${DIR}/check-jwt-backend.sh"
"${DIR}/check-jwt-features.sh"
"${DIR}/check-license-exceptions.sh"
"${DIR}/check-deny-settings.sh"
"${DIR}/check-core-deps.sh"
"${DIR}/check-secret-deps.sh"
"${DIR}/check-sign-deps.sh"
"${DIR}/check-plugin-sdk.sh"
