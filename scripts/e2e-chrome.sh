#!/usr/bin/env bash
# ハーネス（crates/e2e-harness）の Chrome の仮想 authenticator の E2E（#[ignore]）を流す（TASK-11 (2/6)・(4/6)。登録と、登録の後の認証と失敗の場合。TASK-246 6/6 段階 A の招待の開始の送信の確認。TASK-330 6/8 段階 A の SSO の経路の確認。TASK-771 7/8 の JavaScript 無効の確認。TASK-247 7/8 の招待からの登録。TASK-538 の state の Cookie の SameSite の比較、2 つのタブの同時開始、loopback の http の __Host- の Cookie の測定）。手で呼ぶ。
# 呼び出し元: `make e2e-chrome`。CI では流さない（runner のブラウザは前提にしない。TASK-6）。
# chromedriver と Chrome が無ければ失敗する（黙って飛ばさない。DPOL-30〜32）。結果は〔仮想〕で実機・Safari に数えない（ACPT-7）。
# 前提: unix（Linux・macOS 等。chromedriver をプロセスグループで起動・停止するため）。
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
run_e2e "e2e-chrome" chromedriver chrome_registration chrome_authentication chrome_conformance_login chrome_invite_start chrome_invite_register chrome_sso_sub_sid chrome_csrf_attack_env chrome_nojs chrome_state_cookie_same_site chrome_state_cookie_two_tabs chrome_state_cookie_loopback
