#!/usr/bin/env bash
# 定期の依存の監査の結果を issue で知らせる（TASK-681・DPOL-35）。呼び出し元: .github/workflows/scheduled.yml の notify ジョブ（Make のターゲットは無い）。
# 既存の action を使わない理由: main-red-issue は workflow_run の push の run だけを受け、idempotent-issue は無いラベルを作り（ラベルの定義を変える）、
#   open の issue がある間に出た別の advisory を知らせない。
# 重複を防ぐ方法: open の issue を 1 件だけ持ち、「状態のキー」（結果の種別と、合格しなかった検査・件数・advisory の ID のハッシュ）を、
#   本文とコメントの 1 行目の目印に入れる。最後の目印とキーが同じなら何も書かない。違えば同じ issue に 1 件コメントする。
#   対象は github-actions[bot] が作り、1 行目が目印と完全に一致するものだけ。ラベル・検索は使わない。
#   合格に戻ったときも 1 件コメントするだけで、close は人が行う。advisory の扱い（依存の更新・例外の追加など）はここでは決めない。
# 担当者: 知らせを人に届けるため、新しく作る issue（訓練を含む）に担当者 Fandhe-Nancy を付ける（利用者の決定 2026-12-24。#7724。到達の確かめは利用者）。
#   対象の open の issue に担当者が 1 人もいないときも付ける（コメントする回は、コメントの前。何も書かない回も付け直す。人が別の担当者にした issue は変えない）。
#   issue の作成と割り当ては別の呼び出しにし、割り当てに失敗しても知らせは続けて、固定の警告をログに残す（終了コードは変えない）。
# 入力（環境変数）: AUDIT_RESULT（needs.<job>.result）・AUDIT_STATUS・AUDIT_STAGE・AUDIT_TARGET・AUDIT_DB_COMMIT・AUDIT_FETCHED_AT・AUDIT_CHECKS・
#   AUDIT_DRILL（true なら訓練。題名と目印を分ける）・RUN_ID・RUN_ATTEMPT・REPOSITORY・REF・GH_TOKEN。監査のジョブの出力は信頼せず、
#   ここで形を検査し直す。形が合わない・監査のジョブが success でないのに合格・その逆は、値を捨てて「検査不能」として知らせる（fail-closed）。
# --dry-run と、REF が main でないとき: 書き込みをせず、書くはずだった題名・本文・担当者を標準出力に出す（読み取りは行う）。
# 終了コード: 0 知らせた・知らせる必要が無い（担当者を付けられなかったときを含む） / 2 誤用・入力の誤り・GitHub の読み書きの失敗（割り当てを除く）。
set -euo pipefail
# 終了コードは final_rc だけで決める。最後まで終えたときだけ 0 にし、途中で予期せず止まったとき（set -e の 1 など）は 2 にする。
final_rc=2
tmp_dir=""
ASSIGNEE="Fandhe-Nancy"
# shellcheck disable=SC2329 # trap から呼ばれる
on_exit() {
  if [ -n "${tmp_dir}" ]; then
    rm -f "${tmp_dir}/issues" "${tmp_dir}/comments" "${tmp_dir}/state.json" "${tmp_dir}/payload.json" "${tmp_dir}/err" "${tmp_dir}/assign.json" \
      "${tmp_dir}/unassigned" || true
    rmdir "${tmp_dir}" 2> /dev/null || true
  fi
  exit "${final_rc}"
}
trap on_exit EXIT
unset CDPATH
for required_cmd in python3 gh mktemp cat rm rmdir basename; do
  if ! command -v "${required_cmd}" > /dev/null 2>&1; then
    echo "error: required command not found on PATH: ${required_cmd}" >&2
    exit 2
  fi
done

dry_run=0
if [ "$#" -eq 1 ] && [ "$1" = "--dry-run" ]; then
  dry_run=1
elif [ "$#" -ne 0 ]; then
  echo "usage: $(basename "$0") [--dry-run]" >&2
  exit 2
fi
[[ "${REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "error: invalid REPOSITORY" >&2; exit 2; }
[[ "${RUN_ID:-}" =~ ^[1-9][0-9]{0,14}$ ]] || { echo "error: invalid RUN_ID" >&2; exit 2; }
[[ "${RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,5}$ ]] || { echo "error: invalid RUN_ATTEMPT" >&2; exit 2; }
if [ "${REF:-}" != "refs/heads/main" ]; then
  dry_run=1
  echo "notify-scheduled-audit: the ref is not main; nothing is written to GitHub"
fi

tmp_dir="$(mktemp -d)" || exit 2

# compose <段> : 段 = select（issue の一覧から対象を選ぶ）・decide（コメントを見て書く内容を決める）。
# select は「番号」か「-」を、decide は「none」「create」「comment」を標準出力へ出し、payload.json に API の本文を書く。
compose() {
  python3 -I - "$1" "${tmp_dir}" "${REPOSITORY}" "${RUN_ID}" "${RUN_ATTEMPT}" "${AUDIT_RESULT:-}" "${AUDIT_STATUS:-}" \
    "${AUDIT_STAGE:-}" "${AUDIT_TARGET:-}" "${AUDIT_DB_COMMIT:-}" "${AUDIT_FETCHED_AT:-}" "${AUDIT_CHECKS:-}" "${AUDIT_DRILL:-}" << 'PY'
import hashlib, json, os, re, sys

(step, tmp, repo, run_id, attempt, job, status, stage, target, db, fetched, checks, drill) = sys.argv[1:]
ID = r"(?:RUSTSEC-[0-9]{4}-[0-9]{4}|OTHER)"
NAME = r"(?:(?:root|fuzz)/(?:advisories|bans|licenses|sources|cargo-audit)|advisories-ignore|config|expiry|settings|basis|invariant|drill)"
TOKEN = re.compile(r"(%s):(findings|error):([0-9]{1,6}):(-|%s(?:,%s)*)" % (NAME, ID, ID))
mode = "drill" if drill == "true" else "normal"

ok_shape = (
    status in ("ok", "findings", "error") and stage in ("fetch", "audit")
    and re.fullmatch(r"([0-9a-f]{40})?", target) and re.fullmatch(r"([0-9a-f]{40})?", db)
    and re.fullmatch(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?", fetched)
)
rows = []
for tok in checks.split(" ") if checks else []:
    m = TOKEN.fullmatch(tok)
    if not m:
        ok_shape = False
        break
    rows.append((m.group(1), m.group(2), int(m.group(3)), sorted(set(m.group(4).split(","))) if m.group(4) != "-" else []))
# ジョブの結果との食い違い（合格なのに success でない・合格でないのに success）は信じない
if ok_shape and status == "ok":
    ok_shape = job == "success" and stage == "audit" and not rows and bool(target and db and fetched)
elif ok_shape:
    ok_shape = job != "success" and (status == "error" or bool(rows))
if not ok_shape:
    status, stage, target, db, fetched, rows = "error", "unknown", "", "", "", []

rows.sort()
key = status + "-" + hashlib.sha256(json.dumps([status, stage, rows]).encode()).hexdigest()[:32]
MARK = re.compile(r"<!-- scheduled-audit:v1 mode=(normal|drill) state=((?:ok|findings|error)-[0-9a-f]{32}) -->")


def mark_of(item):
    """github-actions[bot] が書いた、1 行目が目印だけのものの状態のキー。無ければ None。"""
    if item["login"] != "github-actions[bot]" or item["type"] != "Bot":
        return None
    m = MARK.fullmatch((item["body"] or "").split("\n")[0].rstrip("\r"))
    return m.group(2) if m and m.group(1) == mode else None


def load(name):
    with open(os.path.join(tmp, name), encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


if step == "select":
    found = sorted((i["number"], mark_of(i)) for i in load("issues") if not i["pr"] and mark_of(i))
    with open(os.path.join(tmp, "state.json"), "w", encoding="utf-8") as f:
        json.dump(found[0] if found else None, f)
    # 対象に担当者が 1 人もいなければ、印のファイルを置く（割り当てはシェルの側で行う）
    if found and any(i["number"] == found[0][0] and i.get("assignees") == 0 for i in load("issues")):
        open(os.path.join(tmp, "unassigned"), "w", encoding="utf-8").close()
    print(int(found[0][0]) if found else "-")
    sys.exit(0)

with open(os.path.join(tmp, "state.json"), encoding="utf-8") as f:
    current = json.load(f)
last = current[1] if current else None
if current:
    for c in load("comments"):
        last = mark_of(c) or last
if (current and last == key) or (not current and status == "ok"):
    print("none")
    sys.exit(0)

head = "[訓練] " if mode == "drill" else ""
label = {"ok": "合格", "findings": "検出あり", "error": "検査不能"}[status]
where = {"fetch": "advisory DB の取得", "audit": "5 つの検査", "unknown": "不明（監査の準備か途中で止まった、または出力の形が合わない）"}[stage]
code = lambda v: "`%s`" % v if v else "未記録"
out = ["<!-- scheduled-audit:v1 mode=%s state=%s -->" % (mode, key)]
if mode == "drill":
    out += ["**これは訓練である。** 試験用の lockfile を監査した結果で、この repo の依存の検出ではない（`TASK-681` 4/4）。確かめたら人が close する。", ""]
if status == "ok":
    out += ["定期の依存の監査が合格に戻った。close するかは人が決める。", ""]
else:
    out += ["定期の依存の監査（`scheduled.yml`。`TASK-681`・`DPOL-35`）が合格しなかった。", ""]
out += [
    "| 項目 | 値 |", "| --- | --- |",
    "| 結果 | %s（`%s`） |" % (label, status),
    "| 段 | %s |" % where,
    "| 監査の対象の commit | %s |" % code(target),
    "| advisory DB の commit | %s |" % code(db),
    "| advisory DB の取得日時（UTC） | %s |" % code(fetched),
    "| run | https://github.com/%s/actions/runs/%s （%s 回目） |" % (repo, run_id, attempt),
]
if rows:
    out += ["", "| 合格しなかった検査 | 種別 | 件数 | advisory の ID |", "| --- | --- | --- | --- |"]
    for name, kind, count, ids in rows:
        shown = ", ".join("`%s`" % i if i != "OTHER" else "ID の形が合わないもの" for i in ids[:50]) or "なし"
        if len(ids) > 50:
            shown += "（ほか %d 件。run のログを見る）" % (len(ids) - 50)
        out.append("| `%s` | %s | %s | %s |" % (name, {"findings": "検出", "error": "検査不能"}[kind], count or "-", shown))
closing = "合格に戻る前に close すると、次の実行で新しい issue ができる。"
if mode == "drill":
    closing = "訓練の issue は、確かめたらいつ close してもよい（毎日の実行は訓練の issue を見ない）。"
if status != "ok":
    out += [
        "", "## 扱い", "",
        "- **advisory の扱い（依存の更新・例外の追加など）は人が決める。** AI・自動処理は決めない（`DPOL-35`・`DPOL-20`）。",
        "- 検査不能は、run のログで止まった step を見る。取得の一時の失敗なら、手で新しく起動する（`gh workflow run scheduled.yml --ref main`）か、次の日の実行を待つ。",
        "- 修正の後の確かめは、run の再実行（Re-run）ではなく、新しく起動する。再実行は、元の run と同じ commit を監査する。",
        "- 同じ状態が続く間は、新しい issue もコメントも増えない。状態が変わると、この issue にコメントが付く。",
        "- close は人が行う。" + closing,
    ]
payload = {"body": "\n".join(out) + "\n"}
if not current:
    payload["title"] = head + "定期の依存の監査が合格しなかった（scheduled.yml）"
with open(os.path.join(tmp, "payload.json"), "w", encoding="utf-8") as f:
    json.dump(payload, f, ensure_ascii=False)
print("comment" if current else "create")
PY
}

# gh_read <出力の名前> <API のパス> : 全ページを読み、1 件 1 行の JSON にする。応答の本文・エラーはログに出さない。
gh_read() {
  gh api --paginate "$2" \
    --jq '.[] | {number: (.number // 0), pr: (.pull_request != null), login: .user.login, type: .user.type, body: .body, assignees: ((.assignees // []) | length)} | tojson' \
    > "${tmp_dir}/$1" 2> "${tmp_dir}/err" || {
    echo "error: cannot read from the GitHub API ($1)" >&2
    exit 2
  }
}
gh_write() {
  gh api -X POST "$1" --input "${tmp_dir}/payload.json" --jq "$2" 2> "${tmp_dir}/err" || {
    echo "error: cannot write to the GitHub API" >&2
    exit 2
  }
}
# assign <issue の番号> : 担当者を付ける。失敗しても知らせは止めない（固定の警告だけ。応答の本文・エラーはログに出さない）。
# この API は、割り当てられない login を黙って無視して成功を返すことがあるため、応答の担当者の一覧に入ったことまで確かめる。
assign() {
  local result="" target="the issue"
  # 警告に出すのは、形を確かめた番号だけ。
  [[ "$1" =~ ^[1-9][0-9]*$ ]] && target="issue #$1"
  if [[ "$1" =~ ^[1-9][0-9]*$ ]] &&
    printf '{"assignees":["%s"]}\n' "${ASSIGNEE}" > "${tmp_dir}/assign.json" &&
    result="$(gh api -X POST "repos/${REPOSITORY}/issues/$1/assignees" --input "${tmp_dir}/assign.json" \
      --jq "any(.assignees[]?; .login == \"${ASSIGNEE}\")" 2> "${tmp_dir}/err")" &&
    [ "${result}" = "true" ]; then
    echo "notify-scheduled-audit: assigned ${ASSIGNEE}"
  else
    echo "::warning::notify-scheduled-audit: could not assign ${ASSIGNEE} to ${target}; the notification may not reach anyone"
  fi
}

gh_read issues "repos/${REPOSITORY}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100"
number="$(compose select)" || { echo "error: cannot read the issue list" >&2; exit 2; }
: > "${tmp_dir}/comments"
if [ "${number}" != "-" ]; then
  [[ "${number}" =~ ^[1-9][0-9]*$ ]] || { echo "error: unexpected issue number" >&2; exit 2; }
  gh_read comments "repos/${REPOSITORY}/issues/${number}/comments?per_page=100"
fi
action="$(compose decide)" || { echo "error: cannot compose the notification" >&2; exit 2; }
# 担当者のいない対象の issue には、書く内容の有無によらず付ける（コメントの通知が届くように、コメントより前）。
if [ -e "${tmp_dir}/unassigned" ]; then
  if [ "${dry_run}" -eq 1 ]; then
    echo "notify-scheduled-audit: dry-run: assign ${ASSIGNEE} (issue: ${number})"
  else
    assign "${number}"
  fi
fi

case "${action}" in
  none) echo "notify-scheduled-audit: nothing to notify (issue: ${number})" ;;
  create | comment)
    if [ "${dry_run}" -eq 1 ]; then
      echo "notify-scheduled-audit: dry-run: ${action} (issue: ${number})"
      python3 -I -c '
import json, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))
if "title" in p:
    print("title: " + p["title"])
    print("assignee: " + sys.argv[2])
print(p["body"], end="")
' "${tmp_dir}/payload.json" "${ASSIGNEE}"
    elif [ "${action}" = "create" ]; then
      created="$(gh_write "repos/${REPOSITORY}/issues" '"\(.number) \(.html_url)"')"
      printf '%s\n' "${created#* }"
      echo "notify-scheduled-audit: created"
      assign "${created%% *}"
    else
      gh_write "repos/${REPOSITORY}/issues/${number}/comments" '.html_url'
      echo "notify-scheduled-audit: commented (issue: ${number})"
    fi
    ;;
  *)
    echo "error: unexpected action" >&2
    exit 2
    ;;
esac
final_rc=0
