#!/usr/bin/env bash
# spec の 04-behavior/ の各ファイルの振る舞いの行を数え、README.md のステータスサマリーの表と突き合わせる（TASK-74 4/6・ACPT-7・D-2026-11-21-6）。
# 使い方: scripts/spec-status-count.sh [<04-behavior のディレクトリ>]（省くと docs/spec/04-behavior）。呼び出し元: `make spec-count`（名前は暫定）。
# spec を読むだけで書き込まない。一致は材料で判定ではなく、AI・自動処理は「確定」にしない（ACPT-7）。`make check`・CI へは結線しない（CI は spec を取得できない）。
# 数える行: 先頭のセルが ID の形（^[A-Z][A-Z0-9]*-[0-9]+$）で、2 列目が Must・Should・Could、3 列目が 確定・検討中。README.md は対象外。
#   2 列目が 移管・一部移管・置き換え の行（移管の表）は数えず、飛ばした件数だけ stderr に出す。それ以外の値・3 列目の欠けは解釈できない行。
# 出力: stdout に README と同じ形の表と優先度の内訳（参考。突き合わせない）。stderr に不一致・誤り。本文は出さず、件数・ファイル名・行番号・ID だけ。
# 終了コード: 0 = 一致 / 1 = 不一致（README の表の値と集計の差、ファイルの集合の差、README の表の内部の不整合）
#   / 2 = 検査不能（ディレクトリ・README・対象が無い、表が 0 個か 2 個以上、解釈できない行、重複 ID、道具の欠け、引数の誤り）。2 は 1 より優先する（R1）。
# 限界: 行の書式だけを数え、ステータスの変更が正しいかは判定しない。BSD awk（macOS）は未検証。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
export LC_ALL=C

if [ "$#" -gt 1 ]; then
  echo "usage: $(basename "$0") [<04-behavior directory>]" >&2
  exit 2
fi
case "${1:-}" in
  -*)
    echo "usage: $(basename "$0") [<04-behavior directory>]" >&2
    exit 2
    ;;
esac

for c in awk sort find mktemp cat sed grep rm; do
  require_cmd "${c}" || exit 2
done

SPEC_DIR="${1:-${ROOT_DIR}/docs/spec/04-behavior}"
if [ ! -d "${SPEC_DIR}" ] || [ ! -r "${SPEC_DIR}" ]; then
  echo "error: cannot read directory: ${1:-docs/spec/04-behavior}" >&2
  if [ -z "${1:-}" ]; then
    echo "error: docs/spec is not fetched (see .claude/rules/spec-reference.md for how to fetch it)" >&2
  fi
  exit 2
fi
if [ ! -f "${SPEC_DIR}/README.md" ] || [ ! -r "${SPEC_DIR}/README.md" ]; then
  echo "error: README.md not found or unreadable in the directory" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

cd "${SPEC_DIR}"
if ! find . -maxdepth 1 -type f -name '*.md' ! -name README.md | sed 's|^\./||' | sort > "${TMP_DIR}/files"; then
  echo "error: cannot list files" >&2
  exit 2
fi
if [ ! -s "${TMP_DIR}/files" ]; then
  echo "error: no target *.md files (other than README.md) in the directory" >&2
  exit 2
fi
# ファイル名は出力に出すため、安全な文字だけを許す。
if grep -q -v -E '^[A-Za-z0-9][A-Za-z0-9._-]*\.md$' "${TMP_DIR}/files"; then
  echo "error: unexpected file name in the directory" >&2
  exit 2
fi

cat > "${TMP_DIR}/count.awk" <<'AWK'
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
function bad(msg) { printf "error: %s:%d: %s\n", name, FNR, msg > "/dev/stderr"; err = 1 }
BEGIN {
  out = ENVIRON["COUNT_OUT"]
  for (i = 1; i < ARGC; i++) { conf[ARGV[i]] = 0; pend[ARGV[i]] = 0 }
}
{
  line = $0; sub(/\r$/, "", line)
  if (substr(line, 1, 1) != "|") next
  n = split(line, f, "|")
  id = trim(f[2])
  if (id !~ /^[A-Z][A-Z0-9]*-[0-9]+$/) next
  name = FILENAME
  kind = trim(f[3])
  if (kind == "移管" || kind == "一部移管" || kind == "置き換え") { skipped++; next }
  if (kind != "Must" && kind != "Should" && kind != "Could") { bad("unrecognized second cell in ID row " id); next }
  st = trim(f[4])
  if (st == "確定") { conf[name]++; sc = "conf" }
  else if (st == "検討中") { pend[name]++; sc = "pend" }
  else { bad("unrecognized status cell in ID row " id); next }
  if (id in seen) { bad("duplicate ID " id " (first at " seen[id] ")"); next }
  seen[id] = name ":" FNR
  pri["all", kind]++; pri[sc, kind]++
}
END {
  if (err) exit 2
  for (i = 1; i < ARGC; i++) printf "D\t%s\t%d\t%d\n", ARGV[i], conf[ARGV[i]], pend[ARGV[i]] > out
  split("all conf pend", sc3, " ")
  for (i = 1; i <= 3; i++) printf "Q\t%s\t%d\t%d\t%d\n", sc3[i], pri[sc3[i], "Must"], pri[sc3[i], "Should"], pri[sc3[i], "Could"] > out
  printf "S\t%d\n", skipped > out
  close(out)
}
AWK

cat > "${TMP_DIR}/readme.awk" <<'AWK'
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
function bad(msg) { printf "error: README.md:%d: %s\n", FNR, msg > "/dev/stderr"; err = 1 }
function num(s, label) {
  if (s !~ /^[0-9]+$/) { bad("non-numeric cell in " label); return -1 }
  return s + 0
}
BEGIN { out = ENVIRON["README_OUT"] }
{
  line = $0; sub(/\r$/, "", line)
  if (line ~ /^## /) { insec = (trim(line) == "## ステータスサマリー"); intab = 0; next }
  if (!insec) next
  if (substr(line, 1, 1) != "|") { intab = 0; next }
  n = split(line, f, "|")
  for (i = 2; i <= 5; i++) c[i] = trim(f[i])
  if (!intab) {
    if (c[2] == "ファイル" && c[3] == "確定" && c[4] == "検討中" && c[5] == "合計") { intab = 1; tables++ }
    next
  }
  if (c[2] ~ /^:?-+:?$/) next
  if (c[2] == "**合計**") {
    for (i = 3; i <= 5; i++) gsub(/\*/, "", c[i])
    a = num(c[3], "total row"); b = num(c[4], "total row"); d = num(c[5], "total row")
    totals++
    if (a >= 0 && b >= 0 && d >= 0) printf "T\t%d\t%d\t%d\n", a, b, d > out
    next
  }
  if (match(c[2], /^`[^`]+`/) == 0) { bad("unrecognized table row"); next }
  nm = substr(c[2], 2, RLENGTH - 2)
  note = substr(c[2], RLENGTH + 1)
  a = num(c[3], "row"); b = num(c[4], "row"); d = num(c[5], "row")
  if (a >= 0 && b >= 0 && d >= 0) printf "R\t%s\t%s\t%d\t%d\t%d\n", nm, note, a, b, d > out
}
END {
  if (tables != 1) { printf "error: expected exactly 1 summary table in README.md, found %d\n", tables > "/dev/stderr"; err = 1 }
  if (tables == 1 && totals != 1) { printf "error: expected exactly 1 total row in the summary table, found %d\n", totals > "/dev/stderr"; err = 1 }
  close(out)
  if (err) exit 2
}
AWK

cat > "${TMP_DIR}/compare.awk" <<'AWK'
function mis(msg) { print "mismatch: " msg > "/dev/stderr"; bad = 1 }
$1 == "D" { disk[$2] = 1; dc[$2] = $3; dp[$2] = $4; dn[++ndisk] = $2 }
$1 == "R" {
  if ($2 in inreadme) { mis($2 ": listed more than once in the README table"); next }
  inreadme[$2] = 1; rn[++nr] = $2; rnote[$2] = $3; rc[$2] = $4; rp[$2] = $5; rt[$2] = $6
}
$1 == "T" { hastotal = 1; tc = $2; tp = $3; tt = $4 }
END {
  sc = 0; sp = 0; st = 0; cc = 0; cp = 0
  for (i = 1; i <= nr; i++) {
    f = rn[i]
    sc += rc[f]; sp += rp[f]; st += rt[f]
    if (rc[f] + rp[f] != rt[f]) mis(f ": README row total " rt[f] " != confirmed " rc[f] " + pending " rp[f])
    if (!(f in disk)) { mis(f ": listed in README table but not found on disk"); continue }
    if (rc[f] != dc[f]) mis(f ": confirmed README=" rc[f] " counted=" dc[f])
    if (rp[f] != dp[f]) mis(f ": pending README=" rp[f] " counted=" dp[f])
    if (rt[f] != dc[f] + dp[f]) mis(f ": total README=" rt[f] " counted=" dc[f] + dp[f])
  }
  for (i = 1; i <= ndisk; i++) {
    f = dn[i]; cc += dc[f]; cp += dp[f]
    if (!(f in inreadme)) mis(f ": found on disk but not listed in README table")
  }
  if (tc != sc || tp != sp || tt != st) mis("total row README=" tc "/" tp "/" tt " != sum of README rows " sc "/" sp "/" st)
  if (tc != cc || tp != cp || tt != cc + cp) mis("total row README=" tc "/" tp "/" tt " != counted " cc "/" cp "/" cc + cp)
  if (tc + tp != tt) mis("total row README: confirmed " tc " + pending " tp " != total " tt)
  print "| ファイル | 確定 | 検討中 | 合計 |"
  print "|---|---|---|---|"
  for (i = 1; i <= nr; i++) {
    f = rn[i]
    if (f in disk) printf "| `%s`%s | %d | %d | %d |\n", f, rnote[f], dc[f], dp[f], dc[f] + dp[f]
  }
  for (i = 1; i <= ndisk; i++) {
    f = dn[i]
    if (!(f in inreadme)) printf "| `%s` | %d | %d | %d |\n", f, dc[f], dp[f], dc[f] + dp[f]
  }
  printf "| **合計** | **%d** | **%d** | **%d** |\n", cc, cp, cc + cp
  exit bad
}
AWK

# 1 回目: 振る舞いの行を数える（解釈できない行・重複 ID は 2）。
# shellcheck disable=SC2046 # ファイル名は上で安全な文字だけに限っている
if ! COUNT_OUT="${TMP_DIR}/counts" awk -f "${TMP_DIR}/count.awk" -- $(cat "${TMP_DIR}/files"); then
  echo "error: cannot interpret the behavior rows; no result" >&2
  exit 2
fi
if ! README_OUT="${TMP_DIR}/readme" awk -f "${TMP_DIR}/readme.awk" -- README.md; then
  echo "error: cannot interpret the README summary table; no result" >&2
  exit 2
fi

rc=0
cat "${TMP_DIR}/counts" "${TMP_DIR}/readme" | awk -F '\t' -f "${TMP_DIR}/compare.awk" || rc=$?
if [ "${rc}" -gt 1 ]; then
  echo "error: cannot compare the counts; no result" >&2
  exit 2
fi

echo
echo "Priority breakdown (informational; not compared with README):"
while IFS=$'\t' read -r tag a b c d; do
  case "${tag}" in
    Q) echo "- ${a}: Must=${b} Should=${c} Could=${d}" ;;
    S) echo "Transfer-table rows skipped (not counted): ${a}" >&2 ;;
  esac
done < "${TMP_DIR}/counts"

if [ "${rc}" -ne 0 ]; then
  echo "result: mismatch (material only; not a judgment)" >&2
else
  echo "result: match (material only; not a judgment)" >&2
fi
exit "${rc}"
