#!/usr/bin/env bash
# deny.toml の例外の期限切れ・期限の欠けを検査する（TASK-671 2/4・DPOL-20）。呼び出し元: `make deny-expiry`・scripts/run-dependency-audit.sh。
# 例外 1 件ごとの直前のコメントの塊の `# 期限: YYYY-MM-DD`（UTC の日。docs/dependency-audit/exception-form.md）を、UTC の今日と比べる。
# 日付・対象を差し替える引数・環境変数は作らない（DPOL-30〜32）。検査のみで、ソースは変えない。DPOL-20 を確定にしない（ACPT-7）。
# 規則（〔提案〕・暫定。決めるのは人）: X1 期限切れ（当日は合格） / X2 期限の見出しが無い / X3 見出しが 2 つ以上・値の形の誤り・ありえない日付 /
#   X4 どの例外の塊にも属さない見出し / X5 cargo-deny が読む別の例外のファイルがある。例外の行の形を読めないときは 2（fail-closed）。
# 承認の根拠の行（TASK-671 4/4。〔提案〕・暫定）: A1 塊に `# 承認の根拠:` の行が無い / A2 見出しが 2 つ以上・値の形の誤り（役割は 2 値の許可リスト・ありえる日・未来でない日・決定 ID・項）/
#   A3 どの例外の塊にも属さない承認の根拠の行。形だけを見る。人の承認であること・決定 ID の実在は確かめられない（人が決める）。
# 毎回、先に固定の見本で自己試験を流す。出力は規則名・区分と通し番号・固定の名前だけ（crate 名・パス・本文は出さない。SECR-23）。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（1 より優先）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd python3 || exit 2
require_cmd date || exit 2

today="$(date -u +%Y-%m-%d)" || {
  echo "error: cannot read the date" >&2
  exit 2
}
case "${today}" in
  [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;;
  *)
    echo "error: unexpected date output" >&2
    exit 2
    ;;
esac

rc=0
python3 -I - "${ROOT_DIR}" "${today}" <<'PY' || rc=$?
import datetime, os, re, sys

NAMES = ["deny.exceptions.toml", ".deny.exceptions.toml", ".cargo/deny.exceptions.toml"]
DIRS = [".", "crates", "crates/trial-deps", "crates/trial-deps/fuzz"]
KEYS = ["advisories.ignore", "bans.skip", "bans.skip-tree", "licenses.exceptions"]
ARR = {"ignore": ("advisories", "advisories.ignore"), "skip": ("bans", "bans.skip"), "skip-tree": ("bans", "bans.skip-tree")}
HEAD = re.compile(r"^\s*#\s*期限:(.*)$")
APPR = re.compile(r"^\s*#\s*承認の根拠:(.*)$")
APPR_VAL = re.compile(r"^(利用者|利用者が指名した人)の決定（([0-9]{4}-[0-9]{2}-[0-9]{2})。D-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]+ の (\S.*)）。?$")


class Unreadable(Exception):
    pass


def counts(d):
    out = {}
    for key in KEYS:
        cur = d
        for part in key.split("."):
            if not isinstance(cur, dict):
                raise Unreadable()
            cur = cur.get(part)
            if cur is None:
                break
        if cur is None:
            out[key] = 0
        elif isinstance(cur, list):
            out[key] = len(cur)
        else:
            raise Unreadable()
    return out


def anchors(lines):
    res = {k: [] for k in KEYS}
    sec = ""
    arr = None
    for i, line in enumerate(lines):
        if arr is not None:
            if re.match(r"^\s*\]", line):
                arr = None
            elif re.match(r"^\s*[{\"]", line):
                res[arr].append(i)
            continue
        if re.match(r"^\s*\[\[\s*licenses\.exceptions\s*\]\]\s*(#.*)?$", line):
            res["licenses.exceptions"].append(i)
            sec = "licenses.exceptions"
            continue
        m = re.match(r"^\s*\[\[?\s*([A-Za-z0-9_.-]+)\s*\]\]?\s*(#.*)?$", line)
        if m:
            sec = m.group(1)
            continue
        m = re.match(r"^\s*(ignore|skip|skip-tree)\s*=\s*\[(.*)$", line)
        if m and ARR[m.group(1)][0] == sec:
            key = ARR[m.group(1)][1]
            rest = m.group(2).strip()
            if rest.startswith("]"):
                continue
            if rest == "" or rest.startswith("#"):
                arr = key
            elif "]" in rest:
                res[key].append(i)
            else:
                res[key].append(i)
                arr = key
    return res


def appr_ok(val, today):
    m = APPR_VAL.match(val)
    if not m:
        return False
    try:
        d = datetime.date.fromisoformat(m.group(2))
    except ValueError:
        return False
    return d <= datetime.date.fromisoformat(today)


def judge(text, today, extras=()):
    try:
        import tomllib
    except Exception:
        raise Unreadable()
    # 複数行文字列の中の偽の見出し・例外行で件数を合わせられるため、行ベースの走査では解釈せず拒否する（fail-closed）。
    if '"""' in text or "'''" in text:
        raise Unreadable()
    try:
        d = tomllib.loads(text)
        cnt = counts(d)
        datetime.date.fromisoformat(today)
    except Exception:
        raise Unreadable()
    lines = re.split(r"\r?\n", text)
    anc = anchors(lines)
    for key in KEYS:
        if len(anc[key]) != cnt[key]:
            raise Unreadable()
    viols = []
    used = set()
    used_a = set()
    for key in KEYS:
        for n, a in enumerate(anc[key], 1):
            label = "%s#%d" % (key, n)
            j = a - 1
            heads = []
            apprs = []
            while j >= 0 and re.match(r"^\s*#", lines[j]):
                m = HEAD.match(lines[j])
                if m:
                    heads.append(m.group(1).strip())
                    used.add(j)
                m = APPR.match(lines[j])
                if m:
                    apprs.append(m.group(1).strip())
                    used_a.add(j)
                j -= 1
            if not apprs:
                viols.append("A1 " + label)
            elif len(apprs) > 1 or not appr_ok(apprs[0], today):
                viols.append("A2 " + label)
            if not heads:
                viols.append("X2 " + label)
                continue
            if len(heads) > 1:
                viols.append("X3 " + label)
                continue
            m = re.match(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\s.*)?$", heads[0])
            try:
                dl = datetime.date.fromisoformat(m.group(1)) if m else None
            except ValueError:
                dl = None
            if dl is None:
                viols.append("X3 " + label)
            elif datetime.date.fromisoformat(today) > dl:
                viols.append("X1 " + label)
    for i, line in enumerate(lines):
        if HEAD.match(line) and i not in used:
            viols.append("X4 line#%d" % (i + 1))
    for i, line in enumerate(lines):
        if APPR.match(line) and i not in used_a:
            viols.append("A3 line#%d" % (i + 1))
    for e in extras:
        viols.append("X5 " + e)
    return viols, sum(cnt.values())


def selftest():
    ap = "# 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)(a)）。"

    def lic(*head):
        return "# stray\n[licenses]\nallow = []\n" + "".join(h + "\n" for h in head + (ap,)) + '[[licenses.exceptions]]\ncrate = "a@=1.0.0"\nallow = ["MIT"]\n'
    ok = "# 期限: 2027-06-12 見直し"
    multi = '[advisories]\nignore = [\n  # 期限: 2027-06-12\n  # 承認の根拠: 利用者の決定（2026-12-19。D-2099-01-01-1 の (3)）\n  "RUSTSEC-2099-0001",\n  # 期限: 2027-01-01\n  # 承認の根拠: 利用者が指名した人の決定（2026-12-19。D-2099-01-01-1 の (3)）\n  { id = "RUSTSEC-2099-0002" },\n]\n'
    cases = [
        ("pass", lic("# 理由: x", ok), "2027-06-12", (), []),
        ("pass-end", lic(ok + " "), "2027-06-12", (), []),
        ("x1", lic(ok), "2027-06-13", (), ["X1 licenses.exceptions#1"]),
        ("x2-empty", lic(), "2027-01-01", (), ["X2 licenses.exceptions#1"]),
        ("x2-other", lic("# 理由: x"), "2027-01-01", (), ["X2 licenses.exceptions#1"]),
        ("x3-punct", lic("# 期限: 2027-06-12。"), "2027-01-01", (), ["X3 licenses.exceptions#1"]),
        ("x3-cal", lic("# 期限: 2027-02-30 x"), "2027-01-01", (), ["X3 licenses.exceptions#1"]),
        ("x3-two", lic(ok, ok), "2027-01-01", (), ["X3 licenses.exceptions#1"]),
        ("x4", lic(ok).replace("# stray", "# 期限: 2027-06-12"), "2027-01-01", (), ["X4 line#1"]),
        ("a1", lic(ok).replace(ap + "\n", ""), "2027-01-01", (), ["A1 licenses.exceptions#1"]),
        ("a2-ai", lic(ok).replace("利用者の決定", "AIの決定"), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-claude", lic(ok).replace("利用者の決定", "Claudeの決定"), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-no-id", lic(ok).replace("D-2099-01-01-1", ""), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-no-item", lic(ok).replace(" の (3)(a)", ""), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-empty", lic(ok).replace(ap, "# 承認の根拠:"), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-future", lic(ok), "2026-12-18", (), ["A2 licenses.exceptions#1"]),
        ("a2-cal", lic(ok).replace("2026-12-19", "2026-02-30"), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a2-two", lic(ok, ap), "2027-01-01", (), ["A2 licenses.exceptions#1"]),
        ("a-no-period", lic(ok).replace("）。", "）"), "2027-01-01", (), []),
        ("a3", lic(ok).replace("# stray", ap), "2027-01-01", (), ["A3 line#1"]),
        ("x5", lic(ok), "2027-01-01", ("deny.exceptions.toml",), ["X5 deny.exceptions.toml"]),
        ("zero", "[advisories]\nignore = []\n", "2099-01-01", (), []),
        ("array-pass", multi, "2027-01-01", (), []),
        ("array-x1", multi, "2027-01-02", (), ["X1 advisories.ignore#2"]),
        ("array-x1-both", multi, "2027-06-13", (), ["X1 advisories.ignore#1", "X1 advisories.ignore#2"]),
    ]
    for name, text, today, extras, want in cases:
        try:
            got, _ = judge(text, today, extras)
        except Unreadable:
            got = ["unreadable"]
        if got != want:
            print("error: selftest failed (%s)" % name, file=sys.stderr)
            return False
    bad = ['[advisories]\nignore = [ { id = "A" }, { id = "B" } ]\n', "[licenses]\nexceptions = [ { crate = \"a\", allow = [\"MIT\"] } ]\n", "[advisories\n"]
    bad.append('[licenses]\nallow = []\n[[licenses.exceptions]]\ncrate = "a@=1.0.0"\nallow = ["MIT"]\nreason = \'\'\'\n# 期限: 2099-01-01\n[[licenses.exceptions]]\n\'\'\'\n')
    for k, text in enumerate(bad):
        try:
            judge(text, "2027-01-01")
            print("error: selftest failed (unreadable-%d)" % k, file=sys.stderr)
            return False
        except Unreadable:
            pass
    return True


root, today = sys.argv[1], sys.argv[2]
# tomllib が無い環境は自己試験の失敗（1）ではなく検査不能（2）にする
try:
    import tomllib  # noqa: F401
except Exception:
    print("error: tomllib is not available", file=sys.stderr)
    sys.exit(2)
if not selftest():
    sys.exit(1)
path = os.path.join(root, "deny.toml")
if os.path.islink(path) or not os.path.isfile(path):
    print("error: deny.toml is missing or not a regular file", file=sys.stderr)
    sys.exit(2)
try:
    with open(path, "rb") as f:
        text = f.read().decode("utf-8")
except Exception:
    print("error: deny.toml cannot be read", file=sys.stderr)
    sys.exit(2)
extras = []
for dd in DIRS:
    for nm in NAMES:
        if os.path.lexists(os.path.join(root, dd, nm)):
            extras.append(nm if dd == "." else dd + "/" + nm)
try:
    viols, total = judge(text, today, extras)
except Unreadable:
    print("error: deny.toml exceptions cannot be read in the expected form", file=sys.stderr)
    sys.exit(2)
for v in viols:
    print("deny-expiry: violation: " + v)
if viols:
    sys.exit(1)
print("deny-expiry: ok (%d exceptions checked)" % total, file=sys.stderr)
PY
exit "${rc}"
