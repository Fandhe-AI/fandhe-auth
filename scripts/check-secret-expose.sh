#!/usr/bin/env bash
# 秘密値の取り出しメソッドの呼び出し箇所の一覧を作り、コミット済みの scripts/secret-expose-list.txt と照合する（TASK-515 3/4・SECR-16）。
# 呼び出し: 識別子 expose・expose_*・reveal・reveal_* で直前が `fn` でないもの（関数参照・macro_rules! の中も 1 件）。
# 合否の範囲: workspace の全 member の src/（lib.rs から mod をたどり cfg(test) の外）と build.rs。試験の範囲は件数だけの参考。
# 範囲・定義・欄の形は〔提案〕（決めるのは人。ACPT-7）。引数・環境変数・除外の口・自動更新は作らない（DPOL-30〜32）。
# 限界: 発見的な走査で、外部マクロの展開・別の名前の取り出し・件数が同じ差し替えは見えず、一覧と script の同時の書き換えも防げない。
# 人のレビュー（TASK-83）の代わりにならず、SECR-16 を確定にしない。出力は相対パス・項目名・メソッド名・件数だけ。
# 字句の部品は check-core-calls.sh の judge.py を借りる。呼び出し元: make secret-expose・scripts/check.sh。
# 終了コード: 0 一致 / 1 一覧との不一致か自己試験の失敗 / 2 検査不能（読めない・たどれない・形の崩れ・番兵の欠け・python3 3.11 未満）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・WORK・cleanup・write_judge を借りる（source したときは本体が走らない）。
# shellcheck source=./check-core-calls.sh
source "${DIR}/check-core-calls.sh"

write_expose() {
  cat >"${WORK}/expose.py" <<'PY'
import os, re, sys, tomllib
from collections import Counter

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge
from judge import Insp, isid, isp

LIST_PATH = "scripts/secret-expose-list.txt"
NAME_RE = re.compile(r"(?:expose|reveal)(?:_\w*)?\Z")
TEST_DIRS = ("tests/", "benches/", "examples/")


def is_call(toks, i):
    t = toks[i]
    return t[0] == "id" and bool(NAME_RE.match(t[1])) and not isid(toks, i - 1, "fn")


def count_calls(toks):
    return sum(1 for i in range(len(toks)) if is_call(toks, i))


def header(toks):
    """impl の見出しの表示（where の前まで）。リテラルの中身は出さない。"""
    out, prev = "", None
    for t in toks:
        if t[0] == "id" and t[1] == "where" and len(t) == 3:
            break
        word = t[0] in ("id", "life", "num")
        text = {"str": '"..."', "chr": "'.'"}.get(t[0], t[1])
        if prev is not None and (prev[1] == "," or ((word or text == "$") and prev[0]) or (word and prev[1] == ">")):
            out += " "
        out += text
        prev = (word, text)
    return out


def sites(toks):
    """([(囲む項目, メソッド名)], 定義した名前の並び)。囲む項目を決められない形は Insp。"""
    calls, defs = [], []
    stack = []  # 開いた括弧ごとの項目名（項目の本体でなければ None）
    pend = None  # 本体待ちの項目: [名前（impl は None）, 深さ, 開始位置, 山括弧の深さ]
    for i, t in enumerate(toks):
        kind, v = t[0], t[1]
        if kind == "id":
            if NAME_RE.match(v):
                if isid(toks, i - 1, "fn"):
                    defs.append(v)
                else:
                    calls.append((" / ".join(x for x in stack if x) or "(file)", v))
            if pend is not None or len(t) != 3:
                continue
            if v in ("fn", "mod", "trait") and isid(toks, i + 1):
                pend = ["%s %s" % (v, toks[i + 1][1]), len(stack), i, 0]
            elif v == "macro_rules" and isp(toks, i + 1, "!") and isid(toks, i + 2):
                pend = ["macro_rules! %s" % toks[i + 2][1], len(stack), i, 0]
            elif v == "impl" and (i == 0 or (toks[i - 1][0] == "p" and toks[i - 1][1] in ";{}]")
                                  or isid(toks, i - 1, "unsafe") or isid(toks, i - 1, "default")):
                pend = [None, len(stack), i, 0]
        elif kind == "p":
            here = pend is not None and len(stack) == pend[1]
            if v in "([{":
                label = None
                if here:
                    if (pend[0] or "").startswith("macro_rules! ") or (v == "{" and pend[3] == 0):
                        label = pend[0] or header(toks[pend[2]:i])
                        pend = None
                stack.append(label)
            elif v in ")]}":
                if not stack:
                    raise Insp("unbalanced-bracket")
                stack.pop()
                if pend is not None and len(stack) < pend[1]:
                    pend = None
            elif v == ";" and here:
                pend = None
            elif v == "<" and here:
                pend[3] += 1
            elif v == ">" and here and not (isp(toks, i - 1, "-") or isp(toks, i - 1, "=")):
                pend[3] -= 1
                if pend[3] < 0:
                    raise Insp("item-header")
    if stack:
        raise Insp("unclosed-bracket")
    return calls, defs


def scan_member(member, files, manifest):
    """files: member 内の相対パス -> 本文（*.rs の全部）。calls のキーは (相対パス, 囲む項目, メソッド名)。"""
    res = {"calls": Counter(), "defs": set(), "ndef": 0, "ref": 0, "tinsp": 0, "errors": []}
    err = res["errors"]
    try:
        doc = tomllib.loads(manifest)
    except tomllib.TOMLDecodeError:
        err.append("Cargo.toml: toml")
        return res
    lib = doc.get("lib")
    if isinstance(lib, dict) and "path" in lib:
        err.append("Cargo.toml: lib-path")
    if "bin" in doc:
        err.append("Cargo.toml: bin-target")
    if isinstance((doc.get("package") or {}).get("build"), str):
        err.append("Cargo.toml: build-path")
    if "src/lib.rs" not in files:
        err.append("src/lib.rs: missing")
    src, other = {}, {}
    for f, text in files.items():
        if f == "src/main.rs" or f.startswith("src/bin/"):
            err.append("%s: binary-target" % f)
        elif f.startswith("src/"):
            src[f] = text
        elif f == "build.rs":
            pass
        elif f.startswith(TEST_DIRS) or (member == "crates/trial-deps" and f.startswith("fuzz/")):
            other[f] = text
        else:
            err.append("%s: unknown-location" % f)
    if err:
        return res
    lexed, prodtok, remtok = {}, {}, {}
    scanned = dict(src)
    if "build.rs" in files:
        scanned["build.rs"] = files["build.rs"]
    for f, text in sorted(scanned.items()):
        try:
            lexed[f] = judge.lex(text)
            prodtok[f], remtok[f] = judge.split_tokens(lexed[f])
            bad = judge.forbidden_forms(lexed[f])
            if not bad and f == "build.rs" and judge.find_mods(lexed[f]):
                bad = "mod-in-build-script"
            if bad:
                err.append("%s: %s" % (f, bad))
        except Insp as e:
            err.append("%s: %s" % (f, e))
    if err:
        return res
    srclex = {f: lexed[f] for f in src}
    prod, e1 = judge.reach(src, srclex, lambda t: judge.split_tokens(t)[0])
    full, e2 = judge.reach(src, srclex, lambda t: t)
    err.extend(sorted(set(e1 + e2)))
    err.extend("%s: unreachable" % f for f in sorted(src) if f not in full and f not in prod)
    if err:
        return res
    for f in sorted(scanned):
        if f not in prod and f != "build.rs":
            res["ref"] += count_calls(lexed[f])
            continue
        res["ref"] += count_calls(remtok[f])
        try:
            calls, defs = sites(prodtok[f])
        except Insp as e:
            err.append("%s: %s" % (f, e))
            continue
        res["ndef"] += len(defs)
        res["defs"].update((f, d) for d in defs)
        res["calls"].update((f, label, name) for label, name in calls)
    for f, text in sorted(other.items()):
        try:
            res["ref"] += count_calls(judge.lex(text))
        except Insp:
            res["tinsp"] += 1
    return res


def entry_line(key, n):
    return "\t".join(key + (str(n),))


def parse_list(text):
    """一覧の本文 -> {(パス, 囲む項目, メソッド名): 件数}。形・整列・重複の崩れは Insp。"""
    out, prev = {}, None
    for no, ln in enumerate(text.split("\n"), 1):
        if ln == "" or ln.startswith("#"):
            continue
        p = ln.split("\t")
        if (len(p) != 4 or not p[0].startswith("crates/") or not p[1] or not NAME_RE.match(p[2])
                or not re.fullmatch(r"[1-9][0-9]*", p[3])):
            raise Insp("list-malformed line %d" % no)
        key = tuple(x.encode("utf-8") for x in p[:3])
        if prev is not None and key <= prev:
            raise Insp("list-unsorted-or-duplicate line %d" % no)
        prev = key
        out[tuple(p[:3])] = int(p[3])
    return out


def compare(actual, listed):
    out = []
    for key in sorted(set(actual) | set(listed)):
        a, b = actual.get(key, 0), listed.get(key, 0)
        if a == b:
            continue
        if a:
            out.append("unlisted: " + entry_line(key, a))
        if b:
            out.append("stale: " + entry_line(key, b))
    return out


def scan_tree(members, texts):
    """members: workspace.members。texts: リポジトリ相対パス -> 本文（*.rs と Cargo.toml）。"""
    total, errors, rows = Counter(), [], []
    if (not isinstance(members, list) or not members
            or not all(isinstance(m, str) and re.fullmatch(r"crates/[A-Za-z0-9_-]+", m) for m in members)):
        return total, ["workspace-members-unreadable"], rows, 0, 0, set()
    direct = {f[:-len("/Cargo.toml")] for f in texts if re.fullmatch(r"crates/[^/]+/Cargo\.toml", f)}
    errors.extend("%s: not-a-workspace-member" % d for d in sorted(direct - set(members)))
    errors.extend("%s: Cargo.toml missing" % m for m in sorted(set(members) - direct))
    for f in sorted(texts):
        if f.endswith(".rs") and not any(f.startswith(m + "/") for m in members):
            errors.append("%s: outside-members" % f)
    ndef, tinsp, defs = 0, 0, set()
    for m in sorted(set(members) & direct):
        pre = m + "/"
        files = {f[len(pre):]: t for f, t in texts.items() if f.startswith(pre) and f.endswith(".rs")}
        res = scan_member(m, files, texts[pre + "Cargo.toml"])
        errors.extend(pre + e for e in res["errors"])
        for (f, label, name), n in res["calls"].items():
            total[(pre + f, label, name)] += n
        ndef += res["ndef"]
        tinsp += res["tinsp"]
        defs.update((pre + f, d) for f, d in res["defs"])
        rows.append((m, sum(res["calls"].values()), res["ref"]))
    return total, errors, rows, ndef, tinsp, defs


def sentinel_errors(total, defs):
    out = []
    if ("crates/secret/src/lib.rs", "expose") not in defs:
        out.append("sentinel: crates/secret/src/lib.rs lacks fn expose")
    if not total:
        out.append("sentinel: no call site found")
    return out


def selftest():
    bad = []
    mf = "[package]\nname = \"x\"\n"

    def run(files, manifest=mf):
        return scan_member("crates/x", files, manifest)

    def calls(src):
        r = run({"src/lib.rs": src})
        return dict(r["calls"]) if not r["errors"] else r["errors"]

    def k(label, name="expose"):
        return ("src/lib.rs", label, name)

    pos = {
        "method": ("fn f(s: S) { s.expose(); }", {k("fn f"): 1}),
        "newline": ("fn f(s: S) { s\n.expose\n(); }", {k("fn f"): 1}),
        "fn-ref": ("fn f(v: V) { v.map(SecretString::expose); }", {k("fn f"): 1}),
        "suffix": ("fn f(s: S) { s.expose_compact(); s.reveal_all(); }",
                    {k("fn f", "expose_compact"): 1, k("fn f", "reveal_all"): 1}),
        "macro": ("macro_rules! m { ($n:ident) => { impl $n { fn g(&self) { self.0.expose() } } }; }",
                  {k("macro_rules! m / impl $n / fn g"): 1}),
        "twice": ("fn f(s: S) { s.expose(); s.expose(); }", {k("fn f"): 2}),
        "impl": ("impl<T> From<T> for K<T> where T: X, { fn a(x: [u8; 2]) -> impl Y { x.expose() } }",
                  {k("impl<T> From<T> for K<T> / fn a"): 1}),
        "mod-trait": ("mod m { trait T { fn d(&self); fn e(&self) { self.expose(); } } }",
                      {k("mod m / trait T / fn e"): 1}),
    }
    for name, (src, want) in pos.items():
        if calls(src) != want:
            bad.append("positive " + name)
    neg = {
        "comment": "// s.expose()\n/* s.expose() */ fn f() {}",
        "string": "fn f() { let _ = \"s.expose()\"; let _ = r#\"s.expose()\"#; }",
        "definition": "impl S { pub fn expose(&self) -> &str { \"\" } }",
        "cfg-test": "#[cfg(test)]\nmod t { fn f(s: S) { s.expose(); } }",
    }
    for name, src in neg.items():
        if calls(src) != {}:
            bad.append("negative " + name)
    one = {("p", "fn f", "expose"): 1}
    two = {("p", "fn f", "expose"): 2}
    cmp = (compare(one, one) == [], len(compare(one, {})) == 1, len(compare({}, one)) == 1,
            len(compare(two, one)) == 2, len(compare(one, two)) == 2)
    if not all(cmp):
        bad.append("compare")
    row = "crates/x/src/lib.rs\tfn f\texpose\t1"
    try:
        if parse_list("# c\n\n" + row + "\n") != {("crates/x/src/lib.rs", "fn f", "expose"): 1}:
            bad.append("list")
    except Insp:
        bad.append("list")
    for text in (row + "\textra", row[:-1] + "0", row + "\n" + row, row + "\ncrates/a/src/lib.rs\tfn f\texpose\t1",
                  row.replace("\t", " "), row + "\r"):
        try:
            parse_list(text)
            bad.append("list-malformed accepted")
        except Insp:
            pass
    for name, files, manifest in (
        ("unreachable", {"src/lib.rs": "", "src/a.rs": ""}, mf),
        ("path", {"src/lib.rs": "#[path = \"a.rs\"]\nmod a;", "src/a.rs": ""}, mf),
        ("include", {"src/lib.rs": "include!(\"a\");"}, mf),
        ("main", {"src/lib.rs": "", "src/main.rs": ""}, mf),
        ("bin", {"src/lib.rs": "", "src/bin/a.rs": ""}, mf),
        ("lib-path", {"src/lib.rs": ""}, mf + "[lib]\npath = \"a.rs\"\n"),
        ("bin-table", {"src/lib.rs": ""}, mf + "[[bin]]\nname = \"a\"\n"),
        ("location", {"src/lib.rs": "", "gen/a.rs": ""}, mf),
        ("build-mod", {"src/lib.rs": "", "build.rs": "mod a;"}, mf),
    ):
        if not run(files, manifest)["errors"]:
            bad.append("cannot-inspect " + name)
    if not sentinel_errors({}, set()):
        bad.append("sentinel")
    return bad


def read_text(root, rel):
    full = os.path.join(root, rel)
    if os.path.islink(full):
        raise Insp("symlink")
    try:
        with open(full, "rb") as fh:
            return fh.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise Insp("unreadable")


def main():
    if sys.argv[1] == "selftest":
        b = selftest()
        for x in b:
            print("selftest failed: %s" % x)
        sys.exit(1 if b else 0)
    root = sys.argv[2]
    with open(sys.argv[3], "rb") as fh:
        raw = fh.read().split(b"\0")
    try:
        paths = sorted({x.decode("utf-8") for x in raw if x})
    except UnicodeDecodeError:
        print("error: non-UTF-8 path")
        sys.exit(2)
    errors, texts = [], {}
    if any(ord(c) < 32 or ord(c) == 127 for p in paths for c in p):
        print("error: control character in path")
        sys.exit(2)
    for p in paths:
        if p.endswith(".rs") or p == "Cargo.toml" or p.endswith("/Cargo.toml"):
            try:
                texts[p] = read_text(root, p)
            except Insp as e:
                errors.append("%s: %s" % (p, e))
    listed = {}
    try:
        if LIST_PATH not in paths:
            raise Insp("list-missing")
        listed = parse_list(read_text(root, LIST_PATH))
    except Insp as e:
        errors.append("%s: %s" % (LIST_PATH, e))
    try:
        members = (tomllib.loads(texts.get("Cargo.toml", "")).get("workspace") or {}).get("members")
    except tomllib.TOMLDecodeError:
        members = None
    total, serr, rows, ndef, tinsp, defs = scan_tree(members, texts)
    errors.extend(serr)
    if not errors:
        errors.extend(sentinel_errors(total, defs))
    if errors:
        for e in errors:
            print("error: %s" % e)
        sys.exit(2)
    diff = compare(total, listed)
    for line in diff:
        print(line)
    for m, n, ref in rows:
        print("%s: calls=%d test-range(informational)=%d" % (m, n, ref))
    print("total calls=%d" % sum(total.values()))
    print("test-range calls (informational)=%d" % sum(r[2] for r in rows))
    print("definitions (informational)=%d" % ndef)
    print("test-range cannot-inspect (informational)=%d" % tinsp)
    sys.exit(1 if diff else 0)


if __name__ == "__main__":
    main()
PY
}

# 関数名は借りた check-core-calls.sh の main と分ける。
expose_main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in git mktemp python3 rm; do
    require_cmd "${c}" || exit 2
  done
  cd "${ROOT_DIR}" 2>/dev/null || {
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  }
  if ! WORK="$(mktemp -d 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT
  if ! python3 -I -c 'import sys, tomllib; sys.exit(0)' 2>/dev/null; then
    log "error: python3 with tomllib (3.11+) is required; cannot inspect"
    exit 2
  fi
  write_judge
  write_expose
  local rc=0 line out
  out="$(python3 -I "${WORK}/expose.py" selftest)" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${out}" | while IFS= read -r line; do log "${line}"; done
    log "error: selftest failed"
    exit 1
  fi
  log "selftest ok"
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- 'crates/*.rs' 'crates/*Cargo.toml' Cargo.toml scripts/secret-expose-list.txt >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  rc=0
  out="$(python3 -I "${WORK}/expose.py" scan "${ROOT_DIR}" "${WORK}/files.lst")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do if [ -n "${line}" ]; then log "${line}"; fi; done
  case "${rc}" in
    0) log "ok: secret expose call sites match scripts/secret-expose-list.txt (heuristic; SECR-16)" ;;
    1) log "FAIL: call sites differ from scripts/secret-expose-list.txt; edit the list to match the unlisted:/stale: lines (SECR-16)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  expose_main "$@"
fi
