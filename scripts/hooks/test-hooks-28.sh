#!/usr/bin/env bash
# scripts/hooks/ のフックスクリプト自体の回帰テストの part 28（TASK-74 5/6・ACPT-7・D-2026-11-21-6）。
# spec-status-check.sh を、実行時に合成した入力（起点の ACPT-8〜11 と、実在しない接頭辞 ZZA-・ZZR-・ZZX-）で流す。spec の本文・ID は写さない。
# 全行の検査（件数・終了コード）と変更の検査（記録なしの確定・段 3 の対象）を分けて確かめる。ACPT-7 を確定にしない。
# 入口は test-hooks.sh。part の間で状態は引き継がない。期待は緩めない（AUDB-6）。
set -euo pipefail
# shellcheck source=./test-hooks-core.sh
source "$(dirname "${BASH_SOURCE[0]}")/test-hooks-core.sh"

ck_tool="${HOOKS_DIR}/../spec-status-check.sh"
ck_seq=0
ck_marker="QQMARKERQQ"
ck_good='<br>**確定の記録**: 日付=2026-01-01 ; ラベル=〔実機〕 ; 環境=架空 ; 対象の版=abc1234 ; 出典=ZZA-1 ; 出力=終了コード 0 ; 件数=3/3 ; 結果=合格 ; 記入者=利用者 ; 判定者=利用者'
ck_ev='**根拠**: 〔実機〕 試験'
# ck_row <ID> <状態: 確定|検討中> <本文>
ck_row() { printf '| %s | Must | %s | %s |\n' "$1" "$2" "$3"; }
# shellcheck disable=SC2016 # 行の本文のバッククォートは文字そのもの
# ck_mk <dir> [行...]: 起点の行（s.md。集合は ZZR-1・ZZR-2・ZZR-3）と a.md（引数の行）と、件数が合う README を作る。
# 変更の検査が読む引く先（dir の 1 つ上の 01-brainstorm.md・02-poc-plan.md・03-poc/）も作る。dir ごとに別の親に置く（<親>/04-behavior）。
ck_mk() {
  local d="$1" c p q
  shift
  mkdir -p "${d}"
  q="$(dirname "${d}")"; mkdir -p "${q}/03-poc"; printf 'brainstorm\n' > "${q}/01-brainstorm.md"; printf 'plan\n' > "${q}/02-poc-plan.md"; printf 'poc\n' > "${q}/03-poc/a.md"
  {
    ck_row ACPT-8 検討中 '**時期**: 統合。**対応 ID**: `ZZR-1`・`ZZR-2`<br>**根拠**: x'
    ck_row ACPT-9 検討中 '**対応 ID**: 検討中 1（`ZZR-2`）**根拠**: x'
    ck_row ACPT-10 検討中 '**対応 ID**: `ZZR-3`'
    ck_row ACPT-11 検討中 '**対応 ID**: `ZZR-3`・確定の再確認 `ZZR-1`'
  } > "${d}/s.md"
  : > "${d}/a.md"
  if [ "$#" -gt 0 ]; then printf '%s\n' "$@" > "${d}/a.md"; fi
  c="$(grep -c '| 確定 |' "${d}/a.md" || true)"
  p="$(grep -c '| 検討中 |' "${d}/a.md" || true)"
  printf '%s\n' "## ステータスサマリー" "" "| ファイル | 確定 | 検討中 | 合計 |" "|---|---|---|---|" \
    "| \`a.md\` | ${c} | ${p} | $((c + p)) |" "| \`s.md\` | 0 | 4 | 4 |" "| **合計** | **${c}** | **$((p + 4))** | **$((c + p + 4))** |" > "${d}/README.md"
}
ck_new() { ck_seq=$((ck_seq + 1)); ck_dir="${work_dir}/ck-${ck_seq}/04-behavior"; ck_mk "${ck_dir}" "$@"; }
ck_out=""
ck_err=""
# ck_run <名前> <期待の終了コード> [引数...]
ck_run() {
  local name="$1" want="$2" rc=0
  shift 2
  "${ck_tool}" "$@" > "${work_dir}/ck.out" 2> "${work_dir}/ck.err" || rc=$?
  ck_out="$(cat "${work_dir}/ck.out")"
  ck_err="$(cat "${work_dir}/ck.err")"
  if [ "${rc}" -eq "${want}" ]; then pass "spec-status-check: ${name} exits ${want}"; else fail "spec-status-check: ${name} exits ${want}" "got ${rc}"; fi
  case "${ck_out}${ck_err}" in
    *"${ck_marker}"*) fail "spec-status-check: ${name} does not leak row text" ;;
    *) pass "spec-status-check: ${name} does not leak row text" ;;
  esac
}
# ck_cnt <名前> <区分> <値>
ck_cnt() {
  case "${ck_out}" in
    *"count: $2=$3"$'\n'* | *"count: $2=$3") pass "spec-status-check: $1: $2=$3" ;;
    *) fail "spec-status-check: $1: $2=$3" "out: $(printf '%s' "${ck_out}" | tr '\n' ' ')" ;;
  esac
}
ck_all0() { # 全行の検査の 5 区分が 0
  local k
  for k in no-evidence virtual-for-real virtual-no-scope bad-confirm-record confirm-record-on-pending; do ck_cnt "$1" "${k}" 0; done
}
ck_errhas() {
  case "${ck_err}" in *"$2"*) pass "spec-status-check: $1" ;; *) fail "spec-status-check: $1" "missing: $2" ;; esac
}

# ---- 全行の検査 ----
ck_new "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good}")" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev}")" "$(ck_row ZZR-1 確定 '**根拠**: 〔人の操作〕 x')" \
  "$(ck_row ZZR-2 確定 '**根拠**: 〔仮想〕 仮想 authenticator の範囲')" "$(ck_row ZZA-3 検討中 'x')" "| ZZX-1 | 移管 | x |"
ck_run "all good" 0 "${ck_dir}"
ck_all0 "all good"
ck_cnt "all good" summary match

ck_new "$(ck_row ZZA-1 確定 '本文だけ 〔実機〕')"; ck_run "no evidence mark" 1 "${ck_dir}"; ck_cnt "no mark" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 '**根拠**: ラベルなし')"; ck_run "no label after mark" 1 "${ck_dir}"; ck_cnt "no label" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 '〔実機〕 前提 **根拠**: ラベルなし')"; ck_run "label only before mark" 1 "${ck_dir}"; ck_cnt "label before mark" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 '根拠: 〔資料〕 x')"; ck_run "ascii colon mark" 0 "${ck_dir}"; ck_cnt "ascii colon mark" no-evidence 0
ck_new "$(ck_row ZZA-1 確定 '根拠： 〔資料〕 x')"; ck_run "fullwidth colon mark" 0 "${ck_dir}"; ck_cnt "fullwidth colon mark" no-evidence 0
ck_new "$(ck_row ZZA-1 検討中 'x')"; ck_run "pending needs no evidence" 0 "${ck_dir}"; ck_cnt "pending" no-evidence 0

ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔仮想〕 x')"; ck_run "virtual for real" 1 "${ck_dir}"
ck_cnt "virtual for real" virtual-for-real 1; ck_cnt "virtual for real" virtual-no-scope 1; ck_errhas "names the ID" "ZZR-1"
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔モック〕 x')"; ck_run "mock for real" 1 "${ck_dir}"; ck_cnt "mock for real" virtual-for-real 1; ck_cnt "mock for real" virtual-no-scope 0
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔資料〕 x')"; ck_run "document for real" 1 "${ck_dir}"; ck_cnt "document for real" virtual-for-real 1
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔仮想〕 仮想 authenticator の範囲')"; ck_run "virtual with scope" 0 "${ck_dir}"; ck_all0 "virtual with scope"
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔実機〕 〔仮想〕 x')"; ck_run "real plus virtual no scope" 1 "${ck_dir}"
ck_cnt "real plus virtual" virtual-for-real 0; ck_cnt "real plus virtual" virtual-no-scope 1
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔人の操作〕 x')"; ck_run "human operation" 0 "${ck_dir}"
ck_new "$(ck_row ZZA-5 確定 '**根拠**: 〔仮想〕 x')"; ck_run "virtual outside the set" 1 "${ck_dir}"
ck_cnt "outside set" virtual-for-real 0; ck_cnt "outside set" virtual-no-scope 1
# 範囲の語は根拠本文だけで見る（厳しい側の暫定）。記録の環境が範囲を示しても、根拠本文に無ければ止める。
ck_new "$(ck_row ZZA-1 確定 "**根拠**: 〔仮想〕 x${ck_good/ラベル=〔実機〕/ラベル=〔仮想〕}")"; sed -i.bak 's/環境=架空/環境=仮想 authenticator の範囲/' "${ck_dir}/a.md"; rm -f "${ck_dir}/a.md.bak"
ck_run "scope word only in a record env" 1 "${ck_dir}"; ck_cnt "scope word only in record env" virtual-no-scope 1; ck_cnt "scope word only in record env" bad-confirm-record 0
ck_new "$(ck_row ZZR-3 確定 '**根拠**: 〔仮想〕 仮想 authenticator の範囲 x')"; ck_run "second seed row targets are in the set" 0 "${ck_dir}"

# 根拠本文と記録は分ける。記録のラベルで根拠欄のラベルの欠けを埋めず、記録の〔実機〕で仮想の根拠を実機の根拠にしない（確定の記録・試験の記録の両方）。
ck_tr='<br>**試験の記録**: 日付=2026-01-01 ; ラベル=〔実機〕 ; 環境=架空 ; 対象の版=abc1234 ; 出典=ZZA-1 ; 出力=終了コード 0'
ck_new "$(ck_row ZZA-1 確定 "**根拠**: ラベルなし${ck_good}")"; ck_run "label only in a confirm record" 1 "${ck_dir}"; ck_cnt "label only in confirm record" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 "**根拠**: ラベルなし${ck_tr}")"; ck_run "label only in a test record" 1 "${ck_dir}"; ck_cnt "label only in test record" no-evidence 1
ck_new "$(ck_row ZZR-1 確定 "**根拠**: 〔仮想〕 x${ck_good}")"; ck_run "virtual evidence with a real-device confirm record" 1 "${ck_dir}"
ck_cnt "virtual evidence plus real record" virtual-for-real 1; ck_cnt "virtual evidence plus real record" virtual-no-scope 1
ck_new "$(ck_row ZZR-1 確定 "**根拠**: 〔仮想〕 x${ck_tr}")"; ck_run "virtual evidence with a real-device test record" 1 "${ck_dir}"
ck_cnt "virtual evidence plus real test record" virtual-for-real 1; ck_cnt "virtual evidence plus real test record" virtual-no-scope 1
ck_new "$(ck_row ZZR-1 確定 "**根拠**: 〔資料〕 x${ck_good}")"; ck_run "document evidence with a real-device record" 1 "${ck_dir}"; ck_cnt "document evidence plus real record" virtual-for-real 1
ck_new "$(ck_row ZZA-1 確定 "**根拠**: 〔実機〕 試験${ck_tr}${ck_good}")"; ck_run "real evidence followed by both records" 0 "${ck_dir}"; ck_all0 "real evidence followed by both records"

# 太字でない記録の語（「試験の記録:」「確定の記録:」）以降も根拠本文に数えない。
ck_new "$(ck_row ZZA-1 確定 '**根拠**: ラベルなし<br>試験の記録: ラベル=〔実機〕 x')"; ck_run "label only after a plain test-record word" 1 "${ck_dir}"; ck_cnt "plain test record word" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 '**根拠**: ラベルなし 確定の記録: 〔実機〕 x')"; ck_run "label only after a plain confirm-record word" 1 "${ck_dir}"; ck_cnt "plain confirm record word" no-evidence 1
ck_new "$(ck_row ZZA-1 確定 '**根拠**: 〔実機〕 x<br>試験の記録: ラベル=〔資料〕')"; ck_run "label before a plain record word" 0 "${ck_dir}"; ck_cnt "label before plain record word" no-evidence 0

# 記録の欠けを 1 つずつ（確定の行に付ける。期待は bad-confirm-record=1）
ck_bad() { # <名前> <記録の文字列>
  ck_new "$(ck_row ZZA-1 確定 "${ck_ev}$2")"
  ck_run "record: $1" 1 "${ck_dir}"
  ck_cnt "record: $1" bad-confirm-record 1
}
ck_bad "count 0/0" "${ck_good/件数=3\/3/件数=0\/0}"
ck_bad "count 2/3" "${ck_good/件数=3\/3/件数=2\/3}"
ck_bad "count 4/3" "${ck_good/件数=3\/3/件数=4\/3}"
ck_bad "count -/3" "${ck_good/件数=3\/3/件数=-\/3}"
ck_bad "result failed" "${ck_good/結果=合格/結果=不合格}"
ck_bad "env planned" "${ck_good/環境=架空/環境=予定:架空}"
ck_bad "env dash" "${ck_good/環境=架空/環境=-}"
ck_bad "env empty" "${ck_good/環境=架空/環境=}"
ck_bad "judge empty" "${ck_good/判定者=利用者/判定者=}"
ck_bad "judge is AI word" "${ck_good/判定者=利用者/判定者=Claude}"
ck_bad "judge is standalone ai" "${ck_good/判定者=利用者/判定者=an AI tool}"
ck_bad "writer empty" "${ck_good/記入者=利用者/記入者=}"
ck_bad "writer automatic" "${ck_good/記入者=利用者/記入者=自動処理}"
ck_bad "label unknown" "${ck_good/ラベル=〔実機〕/ラベル=〔未確かめ〕}"
ck_bad "version empty" "${ck_good/対象の版=abc1234/対象の版=}"
ck_bad "missing field" "${ck_good/ ; 出力=終了コード 0/}"
ck_bad "not key=value" "${ck_good} ; 補足だけ"
ck_bad "human-operation fields missing" "${ck_good/ラベル=〔実機〕/ラベル=〔人の操作〕} ; 手順=ZZA-1 ; 機材の種類=架空 ; ブラウザの版=1"
ck_bad "human-operation field empty" "${ck_good/ラベル=〔実機〕/ラベル=〔人の操作〕} ; 手順=ZZA-1 ; 機材の種類=架空 ; ブラウザの版=1 ; 実施者="
ck_bad "virtual env without scope" "${ck_good/ラベル=〔実機〕/ラベル=〔仮想〕}"
ck_bad "unparseable inline record" " 本文中の **確定の記録**: x"
ck_new "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good/ラベル=〔実機〕/ラベル=〔人の操作〕} ; 手順=ZZA-1 ; 機材の種類=架空 ; ブラウザの版=1 ; 実施者=利用者")"
ck_run "record: complete human operation" 0 "${ck_dir}"; ck_all0 "complete human operation"
ck_new "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good/ラベル=〔実機〕/ラベル=〔仮想〕}")" ; sed -i.bak 's/環境=架空/環境=仮想 authenticator の範囲/' "${ck_dir}/a.md"; rm -f "${ck_dir}/a.md.bak"
ck_run "record: virtual with scope in env" 0 "${ck_dir}"; ck_all0 "virtual with scope in env"
ck_new "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good} ; 判定の記録=ZZA-1")" "$(ck_row ZZA-2 確定 "${ck_ev}${ck_good/結果=合格/結果=不合格}")"
ck_run "good record does not offset a bad one" 1 "${ck_dir}"; ck_cnt "no offset" bad-confirm-record 1

ck_new "$(ck_row ZZA-1 確定 "${ck_ev}<br>**試験の記録**: 日付=2026-01-01 ; ラベル=〔実機〕 ; 結果=未実施 ; 件数=-/-")"
ck_run "test record is not checked" 0 "${ck_dir}"; ck_all0 "test record"
ck_new "$(ck_row ZZA-1 検討中 "x${ck_good}")"; ck_run "confirm record on pending" 1 "${ck_dir}"
ck_cnt "on pending" confirm-record-on-pending 1; ck_cnt "on pending" bad-confirm-record 0

ck_new "$(ck_row ZZA-1 確定 "${ck_ev}")"; sed -i.bak 's/| 1 | 0 | 1 |/| 0 | 1 | 1 |/' "${ck_dir}/README.md"; rm -f "${ck_dir}/README.md.bak"
ck_run "summary mismatch" 1 "${ck_dir}"; ck_cnt "summary mismatch" summary mismatch; ck_all0 "summary mismatch"

# ---- 全行の検査: 検査不能（2。該当があっても 2 が優先） ----
ck_new "$(ck_row ZZA-1 確定 'x')"; sed -i.bak '/^| ACPT-9 /d' "${ck_dir}/s.md"; rm -f "${ck_dir}/s.md.bak"; ck_run "seed row missing" 2 "${ck_dir}"
ck_new; sed -i.bak 's/\*\*対応 ID\*\*/対応/' "${ck_dir}/s.md"; rm -f "${ck_dir}/s.md.bak"; ck_run "no mark in seed rows" 2 "${ck_dir}"
ck_new; sed -i.bak 's/`//g' "${ck_dir}/s.md"; rm -f "${ck_dir}/s.md.bak"; ck_run "empty set" 2 "${ck_dir}"
ck_new "| ZZA-1 | Must | 確定済み | x |"; ck_run "bad status" 2 "${ck_dir}"
ck_new "| ZZA-1 | 統合 | 確定 | x |"; ck_run "unknown kind" 2 "${ck_dir}"
ck_new "$(ck_row ZZA-1 確定 x)" "$(ck_row ZZA-1 検討中 x)"; ck_run "duplicate ID" 2 "${ck_dir}"
ck_new "$(ck_row ZZA-1 確定 'x')"; ln -s a.md "${ck_dir}/l.md"; ck_run "symlink md with findings present" 2 "${ck_dir}"
ck_new; : > "${ck_dir}/bad name.md"; ck_run "unsafe file name" 2 "${ck_dir}"
ck_new; rm "${ck_dir}/README.md"; ck_run "missing README (summary cannot run)" 2 "${ck_dir}"
ck_run "missing directory" 2 "${work_dir}/ck-none"
ck_new; ck_run "two args" 2 "${ck_dir}" "${ck_dir}"
ck_run "unknown option" 2 --bogus
ck_run "base needs two dirs" 2 --base "${ck_dir}"
ck_run "option-like dir" 2 --base "${ck_dir}" --x

# 範囲の語の例外は〔仮想〕の根拠に限る（〔モック〕・〔資料〕だけの実機項目は virtual-for-real）。
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔モック〕 仮想 authenticator の範囲')"; ck_run "mock evidence with scope word" 1 "${ck_dir}"; ck_cnt "mock with scope" virtual-for-real 1
ck_new "$(ck_row ZZR-1 確定 '**根拠**: 〔資料〕 仮想 authenticator の範囲')"; ck_run "document evidence with scope word" 1 "${ck_dir}"; ck_cnt "document with scope" virtual-for-real 1
# 移管・置き換えの行は同じ ID の確定行を上書きしない。
ck_new "$(ck_row ZZA-1 確定 '本文だけ')" "| ZZA-1 | 一部移管 | x |"; ck_run "xfer row after a confirmed row" 1 "${ck_dir}"; ck_cnt "xfer after" no-evidence 1
ck_new "| ZZA-1 | 一部移管 | x |" "$(ck_row ZZA-1 確定 '本文だけ')"; ck_run "xfer row before a confirmed row" 1 "${ck_dir}"; ck_cnt "xfer before" no-evidence 1

# ---- 変更の検査 ----
# 変更の検査は入力の 1 つ上の 01-brainstorm.md と 03-poc/ も読む（ck_mk が <親>/04-behavior ごとに作る）。
ck_base() { ck_new "$(ck_row ZZA-1 検討中 'x')" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev}${ck_good}")" "$(ck_row ZZA-3 検討中 "x${ck_good}")" "| ZZX-1 | 移管 | x |"; ck_b="${ck_dir}"; }
# ck_head <行...>: base と同じ README の head を作る
# 移管行 ZZX-1 は ck_base の base にだけある。head の引数に無ければ（ck_head_nox が空のとき）自動で足し、他の試験が移管行の削除を拾わないようにする。
ck_head_nox=""
ck_head() {
  ck_seq=$((ck_seq + 1)); ck_h="${work_dir}/ck-${ck_seq}/04-behavior"
  if [ -z "${ck_head_nox}" ] && grep -q '^| ZZX-1 |' "${ck_b}"/*.md 2>/dev/null; then
    case "$*" in *"| ZZX-1 |"*) ;; *) set -- "$@" "| ZZX-1 | 移管 | x |" ;; esac
  fi
  ck_mk "${ck_h}" "$@"; cp "${ck_b}/README.md" "${ck_h}/README.md"
}
ck_d4() { # <名前> <cwr> <stage3> <bad> <pending>
  ck_cnt "$1" confirm-without-record "$2"; ck_cnt "$1" stage3-target "$3"; ck_cnt "$1" bad-confirm-record "$4"; ck_cnt "$1" confirm-record-on-pending "$5"
}
ck_b_a1() { ck_row ZZA-1 検討中 'x'; }
ck_b_a2() { ck_row ZZA-2 確定 "${ck_marker} ${ck_ev}${ck_good}"; }
ck_b_a3() { ck_row ZZA-3 検討中 "x${ck_good}"; }

ck_base; ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "| ZZX-1 | 移管 | x |"
ck_run "diff: no change" 0 --base "${ck_b}" "${ck_h}"; ck_d4 "no change" 0 0 0 0
ck_head "$(ck_row ZZA-1 確定 "${ck_ev}")" "$(ck_b_a2)" "$(ck_b_a3)"
ck_run "diff: confirm without record" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "confirm without record" 1 1 0 0; ck_errhas "names the ID" "ZZA-1"
ck_head "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good}")" "$(ck_b_a2)" "$(ck_b_a3)"
ck_run "diff: confirm with a new good record is still a stage-3 target" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "confirm with record" 0 1 0 0
ck_head "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good/件数=3\/3/件数=0\/0}")" "$(ck_b_a2)" "$(ck_b_a3)"
ck_run "diff: confirm with a bad record" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "confirm with bad record" 1 1 1 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_row ZZA-3 確定 "${ck_ev}${ck_good}")"
ck_run "diff: record reused from base" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "record reuse" 1 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "$(ck_row ZZA-9 確定 "${ck_ev}")"
ck_run "diff: new confirmed row without record" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "new row no record" 1 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "$(ck_row ZZA-9 確定 "${ck_ev}${ck_good}")"
ck_run "diff: new confirmed row with record" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "new row with record" 0 1 0 0
ck_head "$(ck_row ZZA-1 確定 "${ck_ev}${ck_good}")" "$(ck_b_a2)" "$(ck_b_a3)" "$(ck_row ZZA-4 確定 "${ck_ev}${ck_good/結果=合格/結果=不合格}")"
ck_run "diff: good and bad records do not offset" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "mixed" 1 2 1 0
ck_head "$(ck_b_a1)" "$(ck_row ZZA-2 検討中 "${ck_marker} x")" "$(ck_b_a3)"
ck_run "diff: confirmed back to pending" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "back to pending" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a3)"
ck_run "diff: confirmed row removed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "removed" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a3)" "| ZZA-2 | 移管 | x |"
ck_run "diff: confirmed row moved to transfer table" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "moved to transfer" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev}${ck_good} 追記")" "$(ck_b_a3)"
ck_run "diff: confirmed row body changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "body changed" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "$(ck_row ZZX-1 確定 "${ck_ev}${ck_good}")"
ck_run "diff: transferred ID revived as confirmed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "revived" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_row ZZA-3 検討中 "x${ck_good}${ck_good/日付=2026-01-01/日付=2026-02-02}")"
ck_run "diff: new record on a pending row" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "record on pending" 0 0 0 1
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)"; printf '\n追記\n' >> "${ck_h}/README.md"
ck_run "diff: README changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "README changed" 0 1 0 0; ck_errhas "names README" "README.md"
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)"; ln -s a.md "${ck_h}/z.md"
ck_run "diff: symlink in head" 2 --base "${ck_b}" "${ck_h}"
ck_run "diff: head directory missing" 2 --base "${ck_b}" "${work_dir}/ck-none"
ck_run "diff: base directory missing" 2 --base "${work_dir}/ck-none" "${ck_b}"
ck_head "$(ck_b_a1)" "| ZZA-9 | Must | 確定済み | x |"
ck_run "diff: uninterpretable status in head" 2 --base "${ck_b}" "${ck_h}"

# 優先度だけの変更・表以外の行の変更・起点の行の変更・参照先の変更は段 3 の対象。
ck_head "$(ck_b_a1)" "$(printf '| %s | Should | 確定 | %s |\n' ZZA-2 "${ck_marker} ${ck_ev}${ck_good}")" "$(ck_b_a3)"
ck_run "diff: priority only changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "priority changed" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "確定の範囲: 変更した宣言"
ck_run "diff: non-row line added" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "non-row line" 0 1 0 0
ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)"; sed 's/統合/統合x/' "${ck_h}/s.md" > "${ck_h}/s.tmp" && mv "${ck_h}/s.tmp" "${ck_h}/s.md"
ck_run "diff: seed row changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "seed row" 0 1 0 0; ck_errhas "names the seed" "ACPT-8"
ck_new "$(ck_row ZZA-1 検討中 'x')" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev} \`ZZA-1\`${ck_good}")"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 検討中 'y')" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev} \`ZZA-1\`${ck_good}")"
ck_run "diff: referenced row changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "referenced row" 0 1 0 0; ck_errhas "names the referencing row" "ZZA-2"

# バッククォートのない ID 参照の先の変更も止める。
ck_new "$(ck_row ZZA-1 検討中 'x')" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev} ZZA-1 を参照${ck_good}")"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 検討中 'y')" "$(ck_row ZZA-2 確定 "${ck_marker} ${ck_ev} ZZA-1 を参照${ck_good}")"
ck_run "diff: bare referenced row changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "bare referenced row" 0 1 0 0; ck_errhas "names the referencing row" "ZZA-2"

# 照合できない参照先・移管行の本文変更・欠番からの復活・起点の二重計上は段 3 の対象（重複しない）。
ck_new "$(ck_row ZZA-1 確定 "${ck_ev} \`ZZQ-9\`${ck_good}")"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 確定 "${ck_ev} \`ZZQ-9\`${ck_good}")"
ck_run "diff: unresolvable reference stops" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "unresolvable ref" 0 1 0 0; ck_errhas "names the row" "ZZA-1"
ck_base; ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "| ZZX-1 | 移管 | y |"
ck_run "diff: transfer row body changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "transfer body" 0 1 0 0
# 同じ ID の移管行が複数ある入力は全件を比べる（先行行の変更・削除を見落とさない）。
ck_new "$(ck_row ZZA-1 検討中 'x')" "| ZZX-1 | 移管 | x |" "| ZZX-1 | 移管 | y |"; ck_b="${ck_dir}"
ck_head "$(ck_b_a1)" "| ZZX-1 | 移管 | x |" "| ZZX-1 | 移管 | y |"
ck_run "diff: duplicate transfer rows unchanged" 0 --base "${ck_b}" "${ck_h}"; ck_d4 "dup xfer same" 0 0 0 0
ck_head "$(ck_b_a1)" "| ZZX-1 | 移管 | z |" "| ZZX-1 | 移管 | y |"
ck_run "diff: first of duplicate transfer rows changed" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "dup xfer first changed" 0 1 0 0
ck_head "$(ck_b_a1)" "| ZZX-1 | 移管 | y |"
ck_run "diff: first of duplicate transfer rows deleted" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "dup xfer first deleted" 0 1 0 0
ck_base; ck_head "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)" "$(ck_row ZZX-1 検討中 x)"
ck_run "diff: transferred ID revived as pending" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "revived pending" 0 1 0 0
ck_new "$(ck_row ZZA-1 検討中 x)" "$(ck_row ZZA-5 検討中 x)"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 検討中 x)" "$(ck_row ZZA-5 検討中 x)" "$(ck_row ZZA-3 検討中 x)"
ck_run "diff: new pending ID below the base maximum (gap revived)" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "gap revived" 0 1 0 0
ck_new "$(ck_row ACPT-7 確定 "${ck_ev}${ck_good}")"; ck_b="${ck_dir}"
ck_head "$(ck_row ACPT-7 確定 "${ck_ev}${ck_good} 追記")"
ck_run "diff: confirmed watch row changed counts once" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "watch once" 0 1 0 0


# 確定の行が引く先（段 3 の対象の 7）: 入力の 1 つ上の 01-brainstorm.md・03-poc/ を base と head で比べる（引く参照の書式は解釈しない）。
# ck_lay [行...]: base と head を別の親（b/・h/）に作る。ck_lb・ck_lh が 04-behavior。行を省くと base の既定の行。
ck_lay() {
  local r x
  ck_seq=$((ck_seq + 1)); r="${work_dir}/lay-${ck_seq}"
  for x in b h; do
    if [ "$#" -gt 0 ]; then ck_mk "${r}/${x}/04-behavior" "$@"; else ck_mk "${r}/${x}/04-behavior" "$(ck_b_a1)" "$(ck_b_a2)" "$(ck_b_a3)"; fi
  done
  ck_lb="${r}/b/04-behavior"; ck_lh="${r}/h/04-behavior"; ck_lr="${r}"
}
ck_lay; ck_run "diff: separate parents, same targets" 0 --base "${ck_lb}" "${ck_lh}"; ck_d4 "same targets" 0 0 0 0
ck_lay; printf 'D-2099-01-01-1 追記\n' >> "${ck_lr}/h/01-brainstorm.md"
ck_run "diff: 01-brainstorm.md changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "brainstorm changed" 0 1 0 0; ck_errhas "names 01-brainstorm.md" "01-brainstorm.md"
ck_lay; printf 'changed\n' > "${ck_lr}/h/03-poc/a.md"
ck_run "diff: 03-poc file changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "poc file changed" 0 1 0 0; ck_errhas "names 03-poc" "03-poc"
ck_lay; printf 'new\n' > "${ck_lr}/h/03-poc/b.md"
ck_run "diff: 03-poc file added" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "poc file added" 0 1 0 0
ck_lay; rm "${ck_lr}/h/03-poc/a.md"
ck_run "diff: 03-poc file removed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "poc file removed" 0 1 0 0
ck_lay; printf 'x\n' >> "${ck_lr}/h/01-brainstorm.md"; printf 'y\n' >> "${ck_lr}/h/03-poc/a.md"
ck_run "diff: both targets changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "both targets changed" 0 2 0 0
# 確定の行が日付つきの決定 ID・A-・03-poc の文書を引くとき: 引く先が同じなら止めず、引く先だけが変われば止める（確定の行の文字列は変わらない）。
ck_dr="$(ck_row ZZA-2 確定 "${ck_ev} \`D-2099-01-01-1\` \`A-2099-01-01-1\` 03-poc/x.md${ck_good}")"
ck_lay "$(ck_b_a1)" "${ck_dr}"; ck_run "diff: dated references, targets same" 0 --base "${ck_lb}" "${ck_lh}"; ck_d4 "dated refs same" 0 0 0 0
ck_lay "$(ck_b_a1)" "${ck_dr}"; printf 'D-2099-01-01-1 改\n' >> "${ck_lr}/h/01-brainstorm.md"
ck_run "diff: dated reference target changed only" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "dated ref target changed" 0 1 0 0
ck_lay "$(ck_b_a1)" "${ck_dr}"; printf 'poc 改\n' > "${ck_lr}/h/03-poc/a.md"
ck_run "diff: 03-poc reference target changed only" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "poc ref target changed" 0 1 0 0
# 引く先が入力に無い・通常でない形は 0 にせず検査不能（2）。
# base と head が別の入力で親が同じなら、引く先は自分自身との比較になるため検査不能（0 にしない）。同じ入力どうしは比べてよい。
ck_lay; mkdir -p "${ck_lr}/b/other"; cp -R "${ck_lh}" "${ck_lr}/b/other/04-behavior"
ck_run "diff: different inputs sharing a parent" 2 --base "${ck_lb}" "${ck_lr}/b/other/04-behavior"
ck_run "diff: same input twice" 0 --base "${ck_lb}" "${ck_lb}"
# 親が symlink: 論理パスでは親が違って見えても、解決すると同じ親（別の入力）なら検査不能。
ck_lay; cp -R "${ck_lh}" "${ck_lr}/b/04-other"; ln -s b "${ck_lr}/bl"
ck_run "diff: different inputs under a symlinked parent" 2 --base "${ck_lb}" "${ck_lr}/bl/04-other"
ck_run "diff: same input through a symlinked parent" 0 --base "${ck_lb}" "${ck_lr}/bl/04-behavior"
# 入力ディレクトリ自体が symlink（末尾の / があっても）は検査不能。
ck_lay; ln -s "${ck_lh}" "${ck_lr}/h/lnk"
ck_run "diff: head input is a symlink" 2 --base "${ck_lb}" "${ck_lr}/h/lnk"
ck_run "diff: head input is a symlink with a trailing slash" 2 --base "${ck_lb}" "${ck_lr}/h/lnk/"
ck_run "diff: base input is a symlink" 2 --base "${ck_lr}/h/lnk" "${ck_lb}"
# 引く先が両側とも空なら比べる中身が無く、0 にしない。片側だけ空なら違いとして止める。
ck_lay; : > "${ck_lr}/b/01-brainstorm.md"; : > "${ck_lr}/h/01-brainstorm.md"; ck_run "diff: 01-brainstorm.md empty on both sides" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm "${ck_lr}/b/03-poc/a.md" "${ck_lr}/h/03-poc/a.md"; ck_run "diff: 03-poc empty on both sides" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; : > "${ck_lr}/h/01-brainstorm.md"; ck_run "diff: 01-brainstorm.md emptied in head" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "brainstorm emptied" 0 1 0 0
ck_lay; rm "${ck_lr}/h/03-poc/a.md"; ck_run "diff: 03-poc emptied in head" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "poc emptied" 0 1 0 0
# 02-poc-plan.md も 01-brainstorm.md と同じ扱い（違えば止め、無い・symlink・両側が空は 2）。
ck_lay; printf 'ラベル変更\n' >> "${ck_lr}/h/02-poc-plan.md"
ck_run "diff: 02-poc-plan.md changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "plan changed" 0 1 0 0; ck_errhas "names 02-poc-plan.md" "02-poc-plan.md"
ck_lay; rm "${ck_lr}/h/02-poc-plan.md"; ck_run "diff: head 02-poc-plan.md missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm "${ck_lr}/b/02-poc-plan.md"; ck_run "diff: base 02-poc-plan.md missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm "${ck_lr}/h/02-poc-plan.md"; ln -s ../b/02-poc-plan.md "${ck_lr}/h/02-poc-plan.md"; ck_run "diff: 02-poc-plan.md is a symlink" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; : > "${ck_lr}/b/02-poc-plan.md"; : > "${ck_lr}/h/02-poc-plan.md"; ck_run "diff: 02-poc-plan.md empty on both sides" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; : > "${ck_lr}/h/02-poc-plan.md"; ck_run "diff: 02-poc-plan.md emptied in head" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "plan emptied" 0 1 0 0
ck_lay; rm "${ck_lr}/h/01-brainstorm.md"; ck_run "diff: head 01-brainstorm.md missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm "${ck_lr}/b/01-brainstorm.md"; ck_run "diff: base 01-brainstorm.md missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm -r "${ck_lr}/h/03-poc"; ck_run "diff: head 03-poc missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm -r "${ck_lr}/b/03-poc"; ck_run "diff: base 03-poc missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm "${ck_lr}/h/01-brainstorm.md"; ln -s ../b/01-brainstorm.md "${ck_lr}/h/01-brainstorm.md"; ck_run "diff: 01-brainstorm.md is a symlink" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; ln -s a.md "${ck_lr}/h/03-poc/l.md"; ck_run "diff: symlink under 03-poc" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; rm -r "${ck_lr}/h/03-poc"; ln -s ../b/03-poc "${ck_lr}/h/03-poc"; ck_run "diff: 03-poc is a symlink" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay; printf 'x\n' >> "${ck_lr}/h/01-brainstorm.md"; rm "${ck_lr}/b/01-brainstorm.md"; ck_run "diff: findings present but a target is missing" 2 --base "${ck_lb}" "${ck_lh}"

# 確定の行が本文で引く文書（*.md）は、入力の中か 1 つ上で base と head を比べる。照合できなければ検査不能。
ck_dr="$(ck_row ZZA-1 確定 "${ck_ev} 05-tasks.md を参照")"
ck_lay "${ck_dr}"; printf 't\n' > "${ck_lr}/b/05-tasks.md"; printf 't\n' > "${ck_lr}/h/05-tasks.md"
ck_run "diff: referenced document unchanged" 0 --base "${ck_lb}" "${ck_lh}"; ck_d4 "doc ref same" 0 0 0 0
ck_lay "${ck_dr}"; printf 't\n' > "${ck_lr}/b/05-tasks.md"; printf 'u\n' > "${ck_lr}/h/05-tasks.md"
ck_run "diff: referenced document changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "doc ref changed" 0 1 0 0; ck_errhas "names doc-ref" "doc-ref"
ck_lay "${ck_dr}"; ck_run "diff: referenced document missing" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay "${ck_dr}"; printf 't\n' > "${ck_lr}/b/05-tasks.md"; ck_run "diff: referenced document only on base" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay "${ck_dr}"; printf 't\n' > "${ck_lr}/h/05-tasks.md"; ck_run "diff: referenced document only on head" 2 --base "${ck_lb}" "${ck_lh}"
ck_lay "$(ck_row ZZA-1 確定 "${ck_ev} ../x.md")"; ck_run "diff: referenced path with .." 2 --base "${ck_lb}" "${ck_lh}"
ck_lay "$(ck_row ZZA-1 確定 "${ck_ev} \`migration/m.md\`")"; mkdir "${ck_lr}/b/migration" "${ck_lr}/h/migration"; printf 'a\n' > "${ck_lr}/b/migration/m.md"; printf 'b\n' > "${ck_lr}/h/migration/m.md"
ck_run "diff: referenced document in a subdirectory changed" 1 --base "${ck_lb}" "${ck_lh}"; ck_d4 "subdir doc ref changed" 0 1 0 0

# base に無い ID の追加は、新規か欠番（最大番号を含む）の復活かを履歴なしでは区別できないため、番号によらず止める。移管行の削除も止める。
ck_new "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |" "$(ck_row ZZA-4 検討中 x)"
ck_run "diff: new pending ID below a transferred maximum" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "below transfer max" 0 1 0 0
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |" "$(ck_row ZZA-6 検討中 x)"
ck_run "diff: new pending ID above the maximum (revival of a deleted max is indistinguishable)" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "above max" 0 1 0 0
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |" "$(ck_row ZZQ-1 検討中 x)"
ck_run "diff: new pending ID with a prefix absent from base" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "new prefix" 0 1 0 0
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |" "| ZZA-2 | 移管 | x |"
ck_run "diff: new transfer row below the maximum" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "new xfer below max" 0 1 0 0
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-5 | 移管 | x |" "| ZZA-9 | 移管 | x |"
ck_run "diff: new transfer row above the maximum" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "new xfer above max" 0 1 0 0
ck_head "$(ck_row ZZA-1 検討中 x)"
ck_run "diff: transfer row deleted" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "xfer row deleted" 0 1 0 0
ck_new "$(ck_row ZZA-1 検討中 x)"; ck_b="${ck_dir}"
ck_head "$(ck_row ZZA-1 検討中 x)" "| ZZA-1 | 一部移管 | x |"
ck_run "diff: transfer row added to an existing normal id" 1 --base "${ck_b}" "${ck_h}"; ck_d4 "xfer added same id" 0 1 0 0

# サブディレクトリの *.md は読まないため検査不能。空文字の引数は既定に読み替えず引数の誤り。空白・glob を含むパスも 1 語のまま扱う。
ck_new "$(ck_row ZZA-1 検討中 x)"; mkdir "${ck_dir}/sub"; : > "${ck_dir}/sub/x.md"; ck_run "md in a subdirectory (full)" 2 "${ck_dir}"
ck_new "$(ck_row ZZA-1 検討中 x)"; ck_b="${ck_dir}"; ck_head "$(ck_row ZZA-1 検討中 x)"; mkdir "${ck_h}/sub"; : > "${ck_h}/sub/x.md"
ck_run "md in a subdirectory (diff head)" 2 --base "${ck_b}" "${ck_h}"
ck_run "empty argument (full)" 2 ""
ck_run "empty head argument" 2 --base "${ck_b}" ""
ck_run "empty base argument" 2 --base "" "${ck_b}"
ck_w="${work_dir}/we ird [x]* ?/04-behavior"; ck_mk "${ck_w}" "$(ck_row ZZA-1 検討中 x)"
ck_run "path with spaces and glob characters (full)" 0 "${ck_w}"; ck_all0 "weird path"
ck_run "path with spaces and glob characters (diff)" 0 --base "${ck_w}" "${ck_w}"

finish "test-hooks-28"
