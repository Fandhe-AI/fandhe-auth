#!/usr/bin/env bash
# spec の 04-behavior/ の「確定」を数える検査（TASK-74 5/6・ACPT-7・D-2026-11-21-6）。仮想の合格による確定・根拠欄のない確定・記録の欠けを数え、
# 記録なしで確定にする変更を止める。呼び出し元: `make spec-check`（名前は暫定）。spec を読むだけで書き込まない。`make check`・CI へは結線しない（CI は spec を取得できない）。
# 使い方: scripts/spec-status-check.sh [<04-behavior のディレクトリ>]            全行の検査（省くと docs/spec/04-behavior）
#         scripts/spec-status-check.sh --base <base のディレクトリ> <head のディレクトリ>   変更の検査（入力はディレクトリだけで git に依存しない。各ディレクトリの 1 つ上の 01-brainstorm.md・02-poc-plan.md・03-poc/ も読む）
# 区分の決め方は厳しい側の暫定（U-4・U-11 が未決）。結果は材料で判定ではなく、AI・自動処理は「確定」にしない（ACPT-7）。
#   全行: no-evidence・virtual-for-real・virtual-no-scope・bad-confirm-record・confirm-record-on-pending と、サマリーの一致（spec-status-count.sh）。
#   変更: confirm-without-record・stage3-target・bad-confirm-record・confirm-record-on-pending。判定票との照合（R2・R3・R5）は作らず、段 3 の対象は止めて人に渡す。
#   引く先の変更（段 3 の対象の 7）: 表の行の参照は解釈できる範囲（バッククォートの ID）だけ見る。決定 ID・A-・03-poc の参照は書式を解釈せず、入力の 1 つ上の 01-brainstorm.md・02-poc-plan.md・03-poc/ の全文の違いで止める（厳しい側の暫定）。
# 出力: stdout に `count: <区分>=<n>` と `result:`。stderr に `finding: <区分>: <file>:<line>: <ID>` と誤り。行の本文は出さない。
# 終了コード: 0 = 該当 0 / 1 = 該当あり / 2 = 検査不能（読めない・解釈できない行・重複 ID・symlink・起点の欠け・変更の検査で 1 つ上の 01-brainstorm.md・02-poc-plan.md・03-poc/ の欠け・両側とも空・入力ディレクトリ自体が symlink・別の入力が（symlink を解決しても）同じ親を共有する形・比較の I/O の誤り・引数の誤り）。2 は 1 より優先する（R1）。
# 0 件は通過の証明ではなく、段 3(c) の人の確かめに代わらない。BSD awk（macOS）は未検証。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
export LC_ALL=C

# U-4（暫定）: 実機・人の操作の項目の集合を作る起点の ID。各行の「対応 ID」から実行時に集める。
SEED_IDS="ACPT-8 ACPT-9 ACPT-10 ACPT-11"

usage() {
  echo "usage: $(basename "$0") [<04-behavior directory>] | --base <base directory> <head directory>" >&2
  exit 2
}

MODE="full"
BASE_ARG=""
HEAD_ARG=""
case "${1:-}" in
  --base)
    [ "$#" -eq 3 ] || usage
    MODE="diff"
    BASE_ARG="$2"
    HEAD_ARG="$3"
    ;;
  -*) usage ;;
  *)
    [ "$#" -le 1 ] || usage
    HEAD_ARG="${1:-}"
    # 明示の空文字は既定の入力に読み替えず、引数の誤りにする（引数を省いたときだけ既定）。
    if [ "$#" -eq 1 ] && [ -z "${HEAD_ARG}" ]; then usage; fi
    ;;
esac
if [ "${MODE}" = diff ]; then
  [ -n "${BASE_ARG}" ] && [ -n "${HEAD_ARG}" ] || usage
  case "${BASE_ARG}" in -*) usage ;; esac
  case "${HEAD_ARG}" in -*) usage ;; esac
fi

for c in awk sort find mktemp cat sed grep rm cmp diff; do
  require_cmd "${c}" || exit 2
done

if [ "${MODE}" = full ] && [ -z "${HEAD_ARG}" ]; then
  HEAD_DIR="${ROOT_DIR}/docs/spec/04-behavior"
  if [ ! -d "${HEAD_DIR}" ]; then
    echo "error: docs/spec is not fetched (see .claude/rules/spec-reference.md for how to fetch it)" >&2
    exit 2
  fi
else
  HEAD_DIR="${HEAD_ARG}"
fi
BASE_DIR="${BASE_ARG}"
# 空白・glob を含むパスでも 1 語のまま渡すため、配列に積む（BASE_DIR は変更の検査のときだけある）。
in_dirs=("${HEAD_DIR}")
if [ -n "${BASE_DIR}" ]; then in_dirs+=("${BASE_DIR}"); fi
for d in "${in_dirs[@]}"; do
  if [ ! -d "${d}" ] || [ ! -r "${d}" ]; then
    echo "error: cannot read directory: ${d}" >&2
    exit 2
  fi
done
# 変更の検査では入力ディレクトリ自体が symlink の形を検査不能にする（引く先の親の比較が、別の入力を同じものとして扱うのを防ぐ）。末尾の / は外してから見る。
if [ "${MODE}" = diff ]; then
  for d in "${BASE_DIR}" "${HEAD_DIR}"; do
    while [ "${d}" != "/" ] && [ "${d}" != "${d%/}" ]; do d="${d%/}"; done
    if [ -L "${d}" ]; then
      echo "error: input directory is a symlink: ${d}" >&2
      exit 2
    fi
  done
fi
# 相対パスのまま cd するため、先に絶対パスへ直す（親の symlink は解決した物理パスにする）。
HEAD_DIR="$(cd -P "${HEAD_DIR}" && pwd -P)"
[ -z "${BASE_DIR}" ] || BASE_DIR="$(cd -P "${BASE_DIR}" && pwd -P)"

# files_differ <a> <b>: 0 = 同じ / 1 = 違う。cmp の I/O の誤り（2 以上）は「違う」に畳まず検査不能（exit 2）にする。
files_differ() {
  local frc=0
  cmp -s -- "$1" "$2" || frc=$?
  case "${frc}" in
    0) return 0 ;;
    1) return 1 ;;
    *) echo "error: cannot compare files; no result" >&2; exit 2 ;;
  esac
}

TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

cat > "${TMP_DIR}/parse.awk" <<'AWK'
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
function bad(msg) { printf "error: %s:%d: %s\n", FILENAME, FNR, msg > "/dev/stderr"; err = 1 }
BEGIN { out = ENVIRON["PARSE_OUT"]; txt = ENVIRON["TEXT_OUT"] }
{
  line = $0; sub(/\r$/, "", line)
  if (substr(line, 1, 1) != "|") { print FILENAME "\t" line > txt; next }
  n = split(line, f, "|")
  id = trim(f[2])
  if (id !~ /^[A-Z][A-Z0-9]*-[0-9]+$/) { print FILENAME "\t" line > txt; next }
  kind = trim(f[3])
  if (kind == "移管" || kind == "一部移管" || kind == "置き換え") { st = "xfer" }
  else if (kind != "Must" && kind != "Should" && kind != "Could") { bad("unrecognized second cell in ID row " id); next }
  else {
    s3 = trim(f[4])
    if (s3 == "確定") st = "conf"
    else if (s3 == "検討中") st = "pend"
    else { bad("unrecognized status cell in ID row " id); next }
    if (id in seen) { bad("duplicate ID " id " (first at " seen[id] ")"); next }
    seen[id] = FILENAME ":" FNR
  }
  # 本文は 4 つ目（移管行は 3 つ目）の区切りより後。tab は区切りに使うため空白へ直す。
  s = line
  for (k = 1; k <= (st == "xfer" ? 3 : 4); k++) { p = index(s, "|"); if (p == 0) { s = ""; break } s = substr(s, p + 1) }
  sub(/[ \t]*\|[ \t]*$/, "", s)
  gsub(/\t/, " ", s)
  printf "%s\t%s\t%s\t%d\t%s\t%s\n", id, st, FILENAME, FNR, kind, trim(s) > out
}
END { close(out); close(txt); if (err) exit 2 }
AWK

cat > "${TMP_DIR}/lib.awk" <<'AWK'
function trim(s) { gsub(/^[ \t]+/, "", s); gsub(/[ \t]+$/, "", s); return s }
function init_lab() {
  LAB[1] = "〔実機〕"; LAB[2] = "〔仮想〕"; LAB[3] = "〔モック〕"; LAB[4] = "〔資料〕"; LAB[5] = "〔人の操作〕"
  SCOPE = "仮想 authenticator の範囲"
}
function has_label(s,   i) { for (i = 1; i <= 5; i++) if (index(s, LAB[i]) > 0) return 1; return 0 }
# 根拠本文を返す: 根拠の印（**根拠**・根拠:・根拠：）から、最初の記録の語（確定の記録・試験の記録。太字でない形・「試験の記録:」の形も含む）の手前まで。印が無ければ EVF=0。
# 記録は根拠本文ではない（記録のラベルで根拠欄のラベルの欠けを埋めない・記録の〔実機〕で仮想の根拠を実機の根拠にしない）。
# 記録の見出しより後ろにしか印が無い行も EVF=0（止める側）。
function evid(body,   p, q, r, c) {
  c = body
  q = index(c, "確定の記録"); if (q > 0) c = substr(c, 1, q - 1)
  q = index(c, "試験の記録"); if (q > 0) c = substr(c, 1, q - 1)
  p = index(c, "**根拠**"); q = index(c, "根拠:"); r = index(c, "根拠：")
  if (q > 0 && (p == 0 || q < p)) p = q
  if (r > 0 && (p == 0 || r < p)) p = r
  if (p == 0) { EVF = 0; return "" }
  EVF = 1
  return substr(c, p)
}
# **確定の記録** の記録本文を R に集める。<br> で区切れない出現は UNPARSEABLE として 1 件足す（止める側）。
function records(body, R,   n, seg, i, s, k, tmp, c, M) {
  split("", R); k = 0; M = "**確定の記録**"
  n = split(body, seg, "<br>")
  for (i = 1; i <= n; i++) {
    s = trim(seg[i])
    if (index(s, M) == 1) { s = substr(s, length(M) + 1); sub(/^(:|：)/, "", s); R[++k] = trim(s) }
  }
  tmp = body; c = gsub(/\*\*確定の記録\*\*/, "", tmp)
  if (c != k) R[++k] = "UNPARSEABLE"
  return k
}
function ai_like(v,   s, t, i, w) {
  s = tolower(v)
  split("claude codex gpt copilot gemini llm bot 自動 エージェント", w, " ")
  for (i = 1; i <= 9; i++) if (index(s, w[i]) > 0) return 1
  t = s; gsub(/[^a-z0-9]+/, " ", t); t = " " t " "
  return index(t, " ai ") > 0
}
# 確定の記録 1 件が R4 の条件に当たれば 1。値の中身の正しさは判定せず、形と欠けだけを見る。
function rec_bad(t,   n, a, i, p, key, val, ok, parts, m) {
  split("", F)
  n = split(t, a, / ; /)
  for (i = 1; i <= n; i++) {
    p = index(a[i], "=")
    if (p == 0) return 1
    key = trim(substr(a[i], 1, p - 1)); val = trim(substr(a[i], p + 1))
    F[key] = val
  }
  split("日付 ラベル 環境 対象の版 出典 出力 件数 結果 記入者 判定者", parts, " ")
  for (i = 1; i <= 10; i++) if (!(parts[i] in F) || F[parts[i]] == "") return 1
  if (F["結果"] != "合格") return 1
  if (F["件数"] !~ /^[0-9]+\/[0-9]+$/) return 1
  split(F["件数"], m, "/")
  if (m[1] + 0 != m[2] + 0 || m[2] + 0 == 0) return 1
  ok = 0
  for (i = 1; i <= 5; i++) if (F["ラベル"] == LAB[i]) ok = 1
  if (!ok) return 1
  if (F["環境"] == "-" || index(F["環境"], "予定:") == 1 || index(F["環境"], "予定：") == 1) return 1
  if (ai_like(F["記入者"]) || ai_like(F["判定者"])) return 1
  if (F["ラベル"] == "〔人の操作〕") {
    split("手順 機材の種類 ブラウザの版 実施者", parts, " ")
    for (i = 1; i <= 4; i++) if (!(parts[i] in F) || F[parts[i]] == "") return 1
  }
  if (F["ラベル"] == "〔仮想〕" && index(F["環境"], SCOPE) == 0) return 1
  return 0
}
function fnd(cat, file, ln, id) {
  C[cat]++
  printf "finding: %s: %s:%s: %s\n", cat, file, ln, id > "/dev/stderr"
}
AWK

cat > "${TMP_DIR}/full.awk" <<'AWK'
BEGIN { FS = "\t"; init_lab(); nseed = split(ENVIRON["SEED_IDS"], SEED, " ") }
# xfer 行（移管・置き換え）は検査の対象外。同じ ID の確定行を上書き・二重計上させない。
$2 == "xfer" { next }
{ n++; ID[n] = $1; ST[$1] = $2; FL[$1] = $3; LN[$1] = $4; BODY[$1] = $6 }
END {
  # 集合: 起点の行の「対応 ID」から同じ cell の次の <br>（または **根拠**）までの、バッククォートで囲んだ ID。
  nset = 0
  for (i = 1; i <= nseed; i++) {
    s = SEED[i]
    if (!(s in ST) || ST[s] == "xfer") { printf "error: seed row %s not found\n", s > "/dev/stderr"; exit 2 }
    b = BODY[s]; M = "**対応 ID**"; p = index(b, M)
    if (p == 0) { printf "error: seed row %s has no 対応 ID mark\n", s > "/dev/stderr"; exit 2 }
    r = substr(b, p + length(M))
    q = index(r, "<br>"); if (q > 0) r = substr(r, 1, q - 1)
    q = index(r, "**根拠**"); if (q > 0) r = substr(r, 1, q - 1)
    while ((p = index(r, "`")) > 0) {
      r = substr(r, p + 1); q = index(r, "`")
      if (q == 0) break
      t = substr(r, 1, q - 1); r = substr(r, q + 1)
      if (t ~ /^[A-Z][A-Z0-9]*-[0-9]+$/ && !(t in SET)) { SET[t] = 1; nset++ }
    }
  }
  if (nset == 0) { print "error: the real-device ID set is empty" > "/dev/stderr"; exit 2 }
  for (i = 1; i <= n; i++) {
    id = ID[i]; st = ST[id]
    if (st == "xfer") continue
    nr = records(BODY[id], R)
    for (k = 1; k <= nr; k++) {
      if (rec_bad(R[k])) fnd("bad-confirm-record", FL[id], LN[id], id)
      if (st == "pend") fnd("confirm-record-on-pending", FL[id], LN[id], id)
    }
    if (st != "conf") continue
    ev = evid(BODY[id])
    if (!EVF || !has_label(ev)) fnd("no-evidence", FL[id], LN[id], id)
    virt = (index(ev, "〔仮想〕") > 0); scope = (index(ev, SCOPE) > 0)
    if (virt && !scope) fnd("virtual-no-scope", FL[id], LN[id], id)
    if ((id in SET) && index(ev, "〔実機〕") == 0 && index(ev, "〔人の操作〕") == 0 && !(virt && scope)) fnd("virtual-for-real", FL[id], LN[id], id)
  }
  split("no-evidence virtual-for-real virtual-no-scope bad-confirm-record confirm-record-on-pending", cats, " ")
  for (i = 1; i <= 5; i++) { printf "count: %s=%d\n", cats[i], C[cats[i]] + 0; tot += C[cats[i]] }
  exit (tot > 0) ? 1 : 0
}
AWK

cat > "${TMP_DIR}/diff.awk" <<'AWK'
BEGIN { FS = "\t"; init_lab(); nseed = split(ENVIRON["DIFF_WATCH_IDS"], WATCH, " ") }
{
  side = $1; id = $2
  if (!(id in SEEN)) { SEEN[id] = 1; IDS[++n] = id }
  if ($3 == "xfer") { XB[side, id] = (((side, id) in XF) ? XB[side, id] "\n" : "") $6 "\t" $7; XF[side, id] = 1; F_[side, id] = $4; L_[side, id] = $5; next }
  S[side, id] = $3; F_[side, id] = $4; L_[side, id] = $5; K_[side, id] = $6; B[side, id] = $7
}
# 優先度・状態・本文のどれかが base と head で違えば 1。
# 移管行は通常行の有無と独立に、base と head の有無・本文（全件）を比べる（head だけに足された移管行も変更）。
function xchg(id) {
  if ((("B", id) in XF) != (("H", id) in XF)) return 1
  if ((("B", id) in XF) && XB["B", id] != XB["H", id]) return 1
  return 0
}
function chg(id) {
  if (state("B", id) != state("H", id)) return 1
  if (xchg(id)) return 1
  if ((("B", id) in S) && (B["B", id] != B["H", id] || K_["B", id] != K_["H", id])) return 1
  return 0
}
# 本文の表の行の ID（バッククォートの有無によらず、前後が英数字・ハイフンでない `XXX-n`）の参照先のどれかが変わっていれば 1（決定 ID・A-・03-poc は本関数で解釈せず、END 側の全文の比較に任せる）。どちらの表にも無い参照は照合できないため UNRES に数えて止める（段 3 の対象）。
function ref_chg(body,   r, t, pre, post, prevc) {
  r = body; prevc = ""
  # 記録欄（確定の記録・試験の記録）の出典は参照に数えない（記録は records() で別に比べる）。
  t = index(r, "**確定の記録**"); if (t > 0) r = substr(r, 1, t - 1)
  t = index(r, "**試験の記録**"); if (t > 0) r = substr(r, 1, t - 1)
  while (match(r, /[A-Z][A-Z0-9]*-[0-9]+/)) {
    t = substr(r, RSTART, RLENGTH)
    pre = (RSTART > 1) ? substr(r, RSTART - 1, 1) : prevc
    post = substr(r, RSTART + RLENGTH, 1)
    prevc = substr(r, RSTART + RLENGTH - 1, 1)
    r = substr(r, RSTART + RLENGTH)
    if (pre ~ /[A-Za-z0-9-]/ || post ~ /[A-Za-z0-9-]/) continue
    if (!(t in SEEN)) UNRES = 1
    else if (chg(t)) return 1
  }
  return 0
}
function state(side, id) { return ((side, id) in S) ? S[side, id] : (((side, id) in XF) ? "xfer" : "none") }
END {
  for (i = 1; i <= n; i++) {
    id = IDS[i]; b = state("B", id); h = state("H", id)
    file = ((("H", id) in F_) ? F_["H", id] : ((("B", id) in F_) ? F_["B", id] : "-"))
    ln = ((("H", id) in L_) ? L_["H", id] : ((("B", id) in L_) ? L_["B", id] : "0"))
    split("", BS)
    if (b == "conf" || b == "pend") { nb = records(B["B", id], BR); for (k = 1; k <= nb; k++) BS[BR[k]] = 1 }
    newn = 0; newbad = 0
    if (h == "conf" || h == "pend") {
      nh = records(B["H", id], HR)
      for (k = 1; k <= nh; k++) if (!(HR[k] in BS)) {
        newn++
        if (rec_bad(HR[k])) { newbad++; fnd("bad-confirm-record", file, ln, id) }
        if (h == "pend") fnd("confirm-record-on-pending", file, ln, id)
      }
    }
    s3 = 0
    if (h == "conf") {
      UNRES = 0
      if (b == "conf") { if (chg(id) || ref_chg(B["H", id]) || UNRES) s3 = 1 }
      else {
        s3 = 1
        if (newn == 0 || newbad > 0) fnd("confirm-without-record", file, ln, id)
      }
    } else if (b == "conf") s3 = 1
    else if (b == "xfer" && chg(id)) s3 = 1   # 移管行の本文変更・削除（h が none の形を含む）
    else if (b == "none" && h != "none") s3 = 1   # base に無い ID の追加は、新規か欠番（最大番号を含む）の復活かを履歴なしでは区別できないため、番号によらず止める
    if (xchg(id)) s3 = 1   # 通常行と同じ ID の移管行の追加・変更・削除（状態が変わらない形を含む）
    if (s3) { fnd("stage3-target", file, ln, id); S3DONE[id] = 1 }
  }
  # 検討中の起点の行（ACPT-7〜11）の変更は、確定行の根拠の読み方を変えるため止める。
  for (i = 1; i <= nseed; i++) if (!(WATCH[i] in S3DONE) && (WATCH[i] in SEEN) && state("B", WATCH[i]) != "conf" && state("H", WATCH[i]) != "conf" && chg(WATCH[i])) {
    id = WATCH[i]; S3DONE[id] = 1
    fnd("stage3-target", ((("H", id) in F_) ? F_["H", id] : F_["B", id]), ((("H", id) in L_) ? L_["H", id] : L_["B", id]), id)
  }
  if (ENVIRON["README_DIFF"] == "1") fnd("stage3-target", "README.md", 0, "-")
  if (ENVIRON["BRAIN_DIFF"] == "1") fnd("stage3-target", "01-brainstorm.md", 0, "-")
  if (ENVIRON["PLAN_DIFF"] == "1") fnd("stage3-target", "02-poc-plan.md", 0, "-")
  if (ENVIRON["POC_DIFF"] == "1") fnd("stage3-target", "03-poc", 0, "-")
  if (ENVIRON["TEXT_DIFF"] == "1") fnd("stage3-target", "non-row-lines", 0, "-")
  if (ENVIRON["DOCREF_DIFF"] == "1") fnd("stage3-target", "doc-ref", 0, "-")
  split("confirm-without-record stage3-target bad-confirm-record confirm-record-on-pending", cats, " ")
  for (i = 1; i <= 4; i++) { printf "count: %s=%d\n", cats[i], C[cats[i]] + 0; tot += C[cats[i]] }
  exit (tot > 0) ? 1 : 0
}
AWK

# prep_dir <dir> <out>: 一覧の検査（symlink・通常でないもの・名前）と、振る舞いの行の解釈。解釈できなければ 2。
prep_dir() {
  local dir="$1" out="$2" txt="$3" files="${TMP_DIR}/files.$$.$RANDOM"
  (
    cd "${dir}" || exit 2
    if ! find . -maxdepth 1 -name '*.md' ! -type f > "${files}.bad"; then exit 2; fi
    if [ -s "${files}.bad" ]; then
      echo "error: non-regular *.md entry (symlink etc.) in the directory" >&2
      exit 2
    fi
    # サブディレクトリの *.md は読まないため、あれば検査不能にする（読み落として 0 にしない）。
    if ! find . -name '*.md' > "${files}.all"; then exit 2; fi
    if grep -q -v -E '^\./[^/]*$' "${files}.all"; then
      echo "error: *.md file in a subdirectory of the input directory (not read)" >&2
      exit 2
    fi
    if ! find . -maxdepth 1 -type f -name '*.md' ! -name README.md | sed 's|^\./||' | sort > "${files}"; then exit 2; fi
    if [ ! -s "${files}" ]; then
      echo "error: no target *.md files (other than README.md) in the directory" >&2
      exit 2
    fi
    if grep -q -v -E '^[A-Za-z0-9][A-Za-z0-9._-]*\.md$' "${files}"; then
      echo "error: unexpected file name in the directory" >&2
      exit 2
    fi
    : > "${out}"; : > "${txt}"
    # shellcheck disable=SC2046 # ファイル名は上で安全な文字だけに限っている
    if ! PARSE_OUT="${out}" TEXT_OUT="${txt}" awk -f "${TMP_DIR}/parse.awk" -- $(cat "${files}"); then
      echo "error: cannot interpret the behavior rows; no result" >&2
      exit 2
    fi
  )
}

rc=0
if [ "${MODE}" = full ]; then
  prep_dir "${HEAD_DIR}" "${TMP_DIR}/head.tsv" "${TMP_DIR}/head.txt" || exit 2
  # 同じディレクトリの README が symlink 等なら prep_dir が 2 にしている。
  arc=0
  SEED_IDS="${SEED_IDS}" awk -f "${TMP_DIR}/lib.awk" -f "${TMP_DIR}/full.awk" "${TMP_DIR}/head.tsv" || arc=$?
  [ "${arc}" -le 1 ] || { echo "error: cannot run the check; no result" >&2; exit 2; }
  rc="${arc}"
  src=0
  "${DIR}/spec-status-count.sh" "${HEAD_DIR}" > /dev/null || src=$?
  case "${src}" in
    0) echo "count: summary=match" ;;
    1) echo "count: summary=mismatch"; [ "${rc}" -ne 0 ] || rc=1 ;;
    *) echo "error: summary check could not run; no result" >&2; exit 2 ;;
  esac
else
  prep_dir "${BASE_DIR}" "${TMP_DIR}/base.tsv" "${TMP_DIR}/base.txt" || exit 2
  prep_dir "${HEAD_DIR}" "${TMP_DIR}/head.tsv" "${TMP_DIR}/head.txt" || exit 2
  # 表の行以外（冒頭の確定範囲・適用範囲の宣言と注記など）の変更は解釈せず、止める側に倒す。
  td=0
  files_differ "${TMP_DIR}/base.txt" "${TMP_DIR}/head.txt" || td=1
  rd=0
  if [ -e "${BASE_DIR}/README.md" ] && [ -e "${HEAD_DIR}/README.md" ]; then
    files_differ "${BASE_DIR}/README.md" "${HEAD_DIR}/README.md" || rd=1
  elif [ -e "${BASE_DIR}/README.md" ] || [ -e "${HEAD_DIR}/README.md" ]; then
    rd=1
  fi
  # 確定の行が引く先（段 3 の対象の 7）と確定の定義の文書（同 5 の 02-poc-plan.md）のうち入力の外にあるもの: 入力の 1 つ上の 01-brainstorm.md・02-poc-plan.md・03-poc/。
  # 引く参照を解釈せず、base と head の全文を比べて違えば止める（決定 ID・文書パスの書式に依らない粗い比較）。無い・通常のファイルでない・symlink・読めない・両側とも空は検査不能。
  bd=0
  ppd=0
  pd=0
  bp="$(dirname "${BASE_DIR}")"
  hp="$(dirname "${HEAD_DIR}")"
  if [ "${bp}" -ef "${hp}" ] && ! [ "${BASE_DIR}" -ef "${HEAD_DIR}" ]; then
    echo "error: base and head are different inputs under the same parent; the files one level above would be compared with themselves; no result" >&2
    exit 2
  fi
  for q in "${bp}" "${hp}"; do
    for f in 01-brainstorm.md 02-poc-plan.md; do
      if [ ! -f "${q}/${f}" ] || [ -L "${q}/${f}" ] || [ ! -r "${q}/${f}" ]; then
        echo "error: ${f} is missing or not a regular readable file one level above the input directory" >&2
        exit 2
      fi
    done
    if [ ! -d "${q}/03-poc" ] || [ -L "${q}/03-poc" ] || [ ! -r "${q}/03-poc" ] || [ ! -x "${q}/03-poc" ]; then
      echo "error: 03-poc/ is missing or not a regular readable directory one level above the input directory" >&2
      exit 2
    fi
    if ! find "${q}/03-poc" ! -type f ! -type d > "${TMP_DIR}/poc.bad"; then exit 2; fi
    if [ -s "${TMP_DIR}/poc.bad" ]; then
      echo "error: non-regular entry (symlink etc.) under 03-poc/" >&2
      exit 2
    fi
  done
  # 両側とも空の引く先は比べる中身が無い（0 を通過に読ませない）。片側だけ空なら違いとして止める。
  for f in 01-brainstorm.md 02-poc-plan.md; do
    if [ ! -s "${bp}/${f}" ] && [ ! -s "${hp}/${f}" ]; then
      echo "error: ${f} is empty on both sides; nothing to compare; no result" >&2
      exit 2
    fi
  done
  # find の出力が空かは -s で見る（GNU だけの打ち切りの指定は BSD の find に無いため使わない）。
  if ! find "${bp}/03-poc" -type f > "${TMP_DIR}/poc.b" || ! find "${hp}/03-poc" -type f > "${TMP_DIR}/poc.h"; then exit 2; fi
  if [ ! -s "${TMP_DIR}/poc.b" ] && [ ! -s "${TMP_DIR}/poc.h" ]; then
    echo "error: 03-poc/ has no file on both sides; nothing to compare; no result" >&2
    exit 2
  fi
  files_differ "${bp}/01-brainstorm.md" "${hp}/01-brainstorm.md" || bd=1
  files_differ "${bp}/02-poc-plan.md" "${hp}/02-poc-plan.md" || ppd=1
  prc=0
  diff -r -q -- "${bp}/03-poc" "${hp}/03-poc" > /dev/null 2>&1 || prc=$?
  case "${prc}" in 0) ;; 1) pd=1 ;; *) echo "error: cannot compare 03-poc/; no result" >&2; exit 2 ;; esac
  # 確定の行が本文で引く文書のパス（*.md）: 01-brainstorm.md・02-poc-plan.md・03-poc/ は上の全文の比較に任せ、他は入力の中か入力の 1 つ上で base と head を比べる。
  # 照合できない参照（..・絶対パス・書式の外・どちらかの側に無い・通常のファイルでない・symlink）は検査不能（2）。
  awk -F '\t' '$2 == "conf" { r = $6; while (match(r, "[A-Za-z0-9._/-]+\\.md")) { print substr(r, RSTART, RLENGTH); r = substr(r, RSTART + RLENGTH) } }' "${TMP_DIR}/base.tsv" "${TMP_DIR}/head.tsv" | sort -u > "${TMP_DIR}/docrefs.txt" || exit 2
  ddr=0
  while IFS= read -r ref; do
    [ -n "${ref}" ] || continue
    pth="${ref#docs/spec/}"
    case "${pth}" in
      /* | *..* | .*) echo "error: a document reference cannot be resolved; no result" >&2; exit 2 ;;
      01-brainstorm.md | 02-poc-plan.md | 03-poc/*) continue ;;
    esac
    pth="${pth#04-behavior/}"
    if [ -e "${BASE_DIR}/${pth}" ] || [ -e "${HEAD_DIR}/${pth}" ]; then ba="${BASE_DIR}/${pth}"; ha="${HEAD_DIR}/${pth}"; else ba="${bp}/${pth}"; ha="${hp}/${pth}"; fi
    if [ -e "${ba}" ] && [ -e "${ha}" ]; then
      for q in "${ba}" "${ha}"; do
        if [ ! -f "${q}" ] || [ -L "${q}" ] || [ ! -r "${q}" ]; then
          echo "error: a referenced document is not a regular readable file; no result" >&2
          exit 2
        fi
      done
      files_differ "${ba}" "${ha}" || ddr=1
    else
      echo "error: a referenced document is missing on one side; no result" >&2
      exit 2
    fi
  done < "${TMP_DIR}/docrefs.txt"
  {
    awk '{ printf "B\t%s\n", $0 }' "${TMP_DIR}/base.tsv"
    awk '{ printf "H\t%s\n", $0 }' "${TMP_DIR}/head.tsv"
  } > "${TMP_DIR}/both.tsv"
  arc=0
  README_DIFF="${rd}" TEXT_DIFF="${td}" BRAIN_DIFF="${bd}" PLAN_DIFF="${ppd}" POC_DIFF="${pd}" DOCREF_DIFF="${ddr}" DIFF_WATCH_IDS="ACPT-7 ${SEED_IDS}" awk -f "${TMP_DIR}/lib.awk" -f "${TMP_DIR}/diff.awk" "${TMP_DIR}/both.tsv" || arc=$?
  [ "${arc}" -le 1 ] || { echo "error: cannot run the check; no result" >&2; exit 2; }
  rc="${arc}"
  if [ "${rc}" -ne 0 ]; then
    echo "note: stage-3 targets or record problems need a human check at stage 3(c); R2, R3, R5, version match, trailer and PR existence are not checked here" >&2
  fi
fi

if [ "${rc}" -ne 0 ]; then
  echo "result: findings (material only; not a judgment)"
else
  echo "result: none found (material only; not a judgment; 0 is not proof of pass)"
fi
exit "${rc}"
