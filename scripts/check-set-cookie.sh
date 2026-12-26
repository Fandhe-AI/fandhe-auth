#!/usr/bin/env bash
# `Set-Cookie` を組み立てる・付ける箇所が、認証 Cookie（core）と `state` の Cookie（client）の発行と消去の部品の中だけかを走査する
# （TASK-214 5/8・SESS-1、TASK-321 2/6・CSRF-49）。
# 規則 H1 ヘッダ名（本番の全域で 0 件）/ A1 Cookie の形の文字列 / C1 値の型（SetCookieValue・StateSetCookieValue）の構築 / C2 assemble の参照 / N1 SameSite の None / R1 ATTRIBUTES・R2 attributes の参照。
# A1・C1・C2・R1・R2 は境界の 3 ファイルで件数がちょうど一致し、ほかは 0 件（C2 は値の型と client の部品、R1 は属性のファイルと client の部品、R2 は属性のファイルで、子 module を含む）。N1 は境界の中も 0 件。
# 合否の範囲: 本番メンバー（PROD_DIRS）の src/（lib.rs から mod をたどり cfg(test) の外）と build.rs。試験の範囲は件数だけの参考。
# 別の Cookie（__Host-reg など）を本番に足すと A1 か H1 で止まる。その PR で境界の表と件数を足し、人のレビューで確かめる。
# 範囲・規則 ID・名前は〔提案〕（決めるのは人。ACPT-7）。引数・環境変数・除外の口は作らない（DPOL-30〜32）。
# 限界: concat!・実行時の連結で作る名前、エスケープを含むバイト文字列、外部マクロの展開、依存の中、組込み先の実装、
# Self 以外の別名や関数参照による構築、use の別名などで書く SameSite の None、属性の語を含まない name=value だけの文字列は
# 見えない。.set_cookie(..) のようなメソッド名だけで付ける形も見えない。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、SESS-1 を確定にしない。
# 出力は規則 ID・相対パス:行・件数だけ（ソースの行の中身・絶対パスは出さない）。毎回、先に自己試験を流す。
# 字句の部品は check-core-calls.sh の judge.py を借りる。呼び出し元: make set-cookie・scripts/check.sh。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（読めない・たどれない・未分類の member・番兵の欠け・python3 3.11 未満）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・WORK・cleanup・write_judge を借りる（source したときは本体が走らない）。
# shellcheck source=./check-core-calls.sh
source "${DIR}/check-core-calls.sh"

# member の分類。check-crypto-primitives.sh の表と同じにする（test-hooks-34.sh が照合する）。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg third-party-host minimal-host)

write_cookie() {
  cat >"${WORK}/cookie.py" <<'PY'
import os, re, sys, tomllib
from collections import Counter

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge
from judge import Insp, isid, isp

ATTR_FILE = "crates/core/src/session_cookie.rs"
VALUE_FILE = "crates/core/src/session_cookie/set_cookie_value.rs"
# 値の型の欄と assemble は子 module からも見えるので、配下にも Self( と assemble の規則を当てる（件数は 0）。
VALUE_DIR = VALUE_FILE[:-len(".rs")] + "/"
# 共有の属性は private だが子 module から使えるので、属性のファイルの配下の全部で参照を数える。
ATTR_DIR = ATTR_FILE[:-len(".rs")] + "/"
SHARED_IDS = {"ATTRIBUTES": "R1", "attributes": "R2"}
# RP の `state` の Cookie の部品（属性・構築・組み立てが 1 ファイル）。子 module からも欄と assemble が見える。
RP_FILE = "crates/client/src/authorization_start/state_cookie/set_cookie.rs"
RP_DIR = RP_FILE[:-len(".rs")] + "/"
VALUE_TYPES = ("SetCookieValue", "StateSetCookieValue")
# format! の引数の取り込み（{ATTRIBUTES}）は識別子の語にならない。
CAPTURE_RE = re.compile(r"\{ATTRIBUTES[\s:}]")
# 境界の (規則, ファイル) -> ちょうどの件数。載っていない組は 0 件。
BOUNDARY = {("A1", ATTR_FILE): 1, ("A1", VALUE_FILE): 1, ("C1", VALUE_FILE): 1, ("C2", VALUE_FILE): 2,
            ("R1", ATTR_FILE): 2, ("R2", ATTR_FILE): 1, ("R2", VALUE_FILE): 1,
            ("A1", RP_FILE): 1, ("C1", RP_FILE): 1, ("C2", RP_FILE): 2, ("R1", RP_FILE): 2}
# 部品の定義。改名・移動で走査が空振りしないための番兵。
SENTINELS = {VALUE_FILE: (("fn", "build"), ("fn", "clear"), ("fn", "assemble"), ("struct", "SetCookieValue")),
              RP_FILE: (("fn", "issue"), ("fn", "clear"), ("fn", "assemble"), ("struct", "StateSetCookieValue"))}
HEADER_RE = re.compile(r"set-cookie", re.I)
HEADER_IDS = ("SET_COOKIE", "SetCookie")
ATTR_RE = re.compile(
    r"httponly|samesite|;\s*(?:secure|partitioned)\b|;\s*(?:path|domain|max-age|expires)=|__(?:host|secure)-[^\s;=]*=",
    re.I)
NONE_RE = re.compile(r"samesite\s*=\s*none", re.I)
TEST_DIRS = ("tests/", "benches/", "examples/")


def hits(toks, rel):
    """[(規則, 行)]。C2 と Self の構築は値の型と RP の部品、R1 は属性のファイルと RP の部品、R2 は属性のファイル（各配下を含む）。"""
    out = []
    in_value = rel == VALUE_FILE or rel.startswith(VALUE_DIR)
    in_attr = rel == ATTR_FILE or rel.startswith(ATTR_DIR)
    in_rp = rel == RP_FILE or rel.startswith(RP_DIR)
    for i, t in enumerate(toks):
        kind, v, line = t[0], t[1], t[2]
        if kind == "str":
            if HEADER_RE.search(v):
                out.append(("H1", line))
            if ATTR_RE.search(v):
                out.append(("A1", line))
            if NONE_RE.search(v):
                out.append(("N1", line))
            if (in_attr or in_rp) and CAPTURE_RE.search(v):
                out.append(("R1", line))
        elif kind == "id":
            if (in_attr and v in SHARED_IDS) or (in_rp and v == "ATTRIBUTES"):
                out.append((SHARED_IDS[v], line))
            if v in HEADER_IDS:
                out.append(("H1", line))
            if v in VALUE_TYPES or (v == "Self" and (in_value or in_rp)):
                # 構築は `名前(..)` と `名前 { 0: .. }` の 2 形。
                call = isp(toks, i + 1, "(") and not isid(toks, i - 1, "struct")
                zero = i + 2 < len(toks) and toks[i + 2][:2] == ("num", "0")
                brace = isp(toks, i + 1, "{") and zero and isp(toks, i + 3, ":")
                if call or brace:
                    out.append(("C1", line))
            if v == "assemble" and (in_value or in_rp) and not isid(toks, i - 1, "fn"):
                out.append(("C2", line))
            if (v == "SameSite" and isp(toks, i + 1, ":") and isp(toks, i + 2, ":")
                    and isid(toks, i + 3, "None")):
                out.append(("N1", line))
    return out


def scan_member(member, files, manifest):
    """files: member 内の相対パス -> 本文（*.rs の全部）。戻り値は (本番の語, 試験の範囲の語, 誤り, 参考の検査不能)。"""
    prod_out, ref_out, err = {}, [], []
    try:
        doc = tomllib.loads(manifest)
    except tomllib.TOMLDecodeError:
        return prod_out, ref_out, ["Cargo.toml: toml"], 0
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
        elif f.startswith(TEST_DIRS):
            other[f] = text
        else:
            err.append("%s: unknown-location" % f)
    if err:
        return prod_out, ref_out, err, 0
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
        return prod_out, ref_out, err, 0
    srclex = {f: lexed[f] for f in src}
    prod, e1 = judge.reach(src, srclex, lambda t: judge.split_tokens(t)[0])
    full, e2 = judge.reach(src, srclex, lambda t: t)
    err.extend(sorted(set(e1 + e2)))
    err.extend("%s: unreachable" % f for f in sorted(src) if f not in full and f not in prod)
    if err:
        return prod_out, ref_out, err, 0
    for f in sorted(scanned):
        if f in prod or f == "build.rs":
            prod_out[f] = prodtok[f]
            ref_out.append((f, remtok[f]))
        else:
            ref_out.append((f, lexed[f]))
    tinsp = 0
    for f, text in sorted(other.items()):
        try:
            ref_out.append((f, judge.lex(text)))
        except Insp:
            tinsp += 1
    return prod_out, ref_out, err, tinsp


def scan_tree(members, texts, prod_dirs, test_dirs):
    """texts: リポジトリ相対パス -> 本文（*.rs と Cargo.toml）。戻り値は (違反, 検査不能, 参考件数, 参考の検査不能)。"""
    viol, err, ref, tinsp = [], [], Counter(), 0
    if (not isinstance(members, list) or not members
            or not all(isinstance(m, str) and re.fullmatch(r"crates/[A-Za-z0-9_-]+", m) for m in members)):
        return viol, ["workspace-members-unreadable"], ref, tinsp
    direct = {f[:-len("/Cargo.toml")] for f in texts if re.fullmatch(r"crates/[^/]+/Cargo\.toml", f)}
    err.extend("%s: not-a-workspace-member" % d for d in sorted(direct - set(members)))
    err.extend("%s: Cargo.toml missing" % m for m in sorted(set(members) - direct))
    for f in sorted(texts):
        if f.endswith(".rs") and not any(f.startswith(m + "/") for m in members):
            err.append("%s: outside-members" % f)
    count, lines, defs, seen = Counter(), {}, set(), set()
    for m in sorted(set(members)):
        name = m[len("crates/"):]
        if (name in prod_dirs) == (name in test_dirs):
            err.append("%s: member not classified (PROD_DIRS or TEST_ONLY_DIRS)" % m)
            continue
        if m not in direct:
            continue
        pre = m + "/"
        files = {f[len(pre):]: t for f, t in texts.items() if f.startswith(pre) and f.endswith(".rs")}
        if name in test_dirs:
            for f, text in sorted(files.items()):
                try:
                    ref.update(r for r, _ in hits(judge.lex(text), pre + f))
                except Insp:
                    tinsp += 1
            continue
        prod, rest, e, ti = scan_member(m, files, texts[pre + "Cargo.toml"])
        err.extend(pre + x for x in e)
        tinsp += ti
        for f, toks in rest:
            ref.update(r for r, _ in hits(toks, pre + f))
        for f, toks in prod.items():
            rel = pre + f
            seen.add(rel)
            for rule, line in hits(toks, rel):
                count[(rule, rel)] += 1
                lines.setdefault((rule, rel), []).append(line)
            if rel in SENTINELS:
                defs.update((rel, toks[i][1], toks[i + 1][1]) for i in range(len(toks) - 1)
                            if isid(toks, i) and isid(toks, i + 1))
    for p in (ATTR_FILE, VALUE_FILE, RP_FILE):
        if p not in seen:
            err.append("sentinel: %s is not in the production range" % p)
    for p, wanted in sorted(SENTINELS.items()):
        if p in seen:
            err.extend("sentinel: %s lacks %s %s" % (p, k, n) for k, n in wanted if (p, k, n) not in defs)
    for key, want in sorted(BOUNDARY.items()):
        if key[1] in seen and count[key] < want:
            err.append("sentinel: %s %s count %d is below the expected %d" % (key[0], key[1], count[key], want))
    for key in sorted(count):
        want = BOUNDARY.get(key, 0)
        if count[key] > want:
            viol.extend("%s %s:%d (count %d, expected %d)" % (key[0], key[1], n, count[key], want)
                        for n in lines[key])
    return viol, err, ref, tinsp


GOOD_ATTR = 'const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Lax";\nfn attributes() -> &str { ATTRIBUTES }\nmod set_cookie_value;\n'
GOOD_VALUE = """const CLEAR_SUFFIX: &str = "; Max-Age=0";
pub(crate) struct SetCookieValue(SecretString);
impl S {
    fn build(&self) -> SetCookieValue { self.assemble("v", "") }
    fn clear(&self) -> SetCookieValue { self.assemble("", CLEAR_SUFFIX) }
    fn assemble(&self, v: &str, s: &str) -> SetCookieValue { SetCookieValue(v, self.attributes()) }
}
"""
GOOD_RP = """const ATTRIBUTES: &str = "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=";
pub(crate) struct StateSetCookieValue(SecretString);
impl StateSetCookieValue {
    fn issue(n: &N) -> Self { Self::assemble(n, "v") }
    fn clear(n: &N) -> Self { Self::assemble(n, "") }
    fn assemble(n: &N, v: &str) -> Self { Self([n, v, ATTRIBUTES].concat()) }
}
"""


def selftest():
    bad = []
    mf = "[package]\nname = \"x\"\n"

    def tree(attr=GOOD_ATTR, value=GOOD_VALUE, other="", extra=None, members=None, rp=GOOD_RP, state=""):
        start = "crates/client/src/authorization_start"
        t = {"crates/core/Cargo.toml": mf, "crates/core/src/lib.rs": "mod session_cookie;\n" + other,
              ATTR_FILE: attr, VALUE_FILE: value,
              "crates/client/Cargo.toml": mf, "crates/client/src/lib.rs": "mod authorization_start;\n",
              start + ".rs": "mod state_cookie;\n", start + "/state_cookie.rs": "mod set_cookie;\n" + state,
              RP_FILE: rp}
        # rp=None は部品が無い木。親の mod も外し、番兵のほかに検査不能を出さない。
        if rp is None:
            del t[RP_FILE]
            t[start + "/state_cookie.rs"] = state
        t.update(extra or {})
        ms = members or ["crates/core", "crates/client"]
        return scan_tree(ms, t, ("core", "client"), ("stub",))

    def rules(**kw):
        v, e, _, _ = tree(**kw)
        return sorted({x.split()[0] for x in v}) if not e else ["insp"]

    pos = {
        "tuple": ('fn f() { let _ = ("Set-Cookie", "v"); }', ["H1"]),
        "format": ('fn f() { format!("Set-Cookie: {v}"); }', ["H1"]),
        "raw": ('fn f() { let _ = r#"set-cookie"#; }', ["H1"]),
        "const": ("fn f() { h.append(header::SET_COOKIE, v); }", ["H1"]),
        "type": ("fn f() { SetCookie::new(n); }", ["H1"]),
        "httponly": ('const A: &str = "x; httponly";', ["A1"]),
        "samesite": ('const A: &str = "SameSite=Strict";', ["A1"]),
        "path": ('const A: &str = "a=b; Path=/";', ["A1"]),
        "domain": ('const A: &str = "a=b;domain=x";', ["A1"]),
        "max-age": ('const A: &str = "a=b; Max-Age=1";', ["A1"]),
        "expires": ('const A: &str = "a=b; Expires=x";', ["A1"]),
        "host-prefix": ('const A: &str = "__Host-{}={}";', ["A1"]),
        "secure-prefix": ('const A: &str = "__Secure-n=v";', ["A1"]),
        "value-type": ("fn f() { let _ = SetCookieValue(x); }", ["C1"]),
        "secure-attr": ('fn f() { format!("sid={v}; Secure"); }', ["A1"]),
        "partitioned-attr": ('const A: &str = "a=b;partitioned";', ["A1"]),
        "value-type-brace": ("fn f() { let _ = SetCookieValue { 0: x }; }", ["C1"]),
        "samesite-none": ("fn f() { let _ = SameSite::None; }", ["N1"]),
        "samesite-none-str": ('const A: &str = "samesite = none";', ["A1", "N1"]),
    }
    for name, (src, want) in pos.items():
        if rules(other=src) != want:
            bad.append("positive " + name)
    edge = {
        "extra-attr": (dict(attr=GOOD_ATTR + 'const B: &str = "HttpOnly";'), ["A1"]),
        "second-build": (dict(value=GOOD_VALUE + "fn g() { SetCookieValue(x); }"), ["C1"]),
        "self-build": (dict(value=GOOD_VALUE + "impl SetCookieValue { fn g() -> Self { Self(x) } }"), ["C1"]),
        "third-assemble": (dict(value=GOOD_VALUE + "fn g(s: S) { s.assemble(\"\", \"\"); }"), ["C2"]),
        "self-brace": (dict(value=GOOD_VALUE + "impl SetCookieValue { fn g() -> Self { Self { 0: x } } }"), ["C1"]),
        "child-assemble": (dict(value=GOOD_VALUE + "mod extra;",
                                extra={VALUE_DIR + "extra.rs": "fn f(s: S) { s.assemble(v, w); }"}), ["C2"]),
        "child-self": (dict(value=GOOD_VALUE + "mod extra;",
                            extra={VALUE_DIR + "extra.rs": "impl SetCookieValue { fn g() -> Self { Self(x) } }"}), ["C1"]),
        "boundary-none": (dict(attr=GOOD_ATTR + "fn g() { SameSite::None; }"), ["N1"]),
        "boundary-header": (dict(value=GOOD_VALUE + 'const H: &str = "Set-Cookie";'), ["H1"]),
        "attr-reuse": (dict(attr=GOOD_ATTR + "fn g() -> &str { ATTRIBUTES }"), ["R1"]),
        "attr-capture": (dict(attr=GOOD_ATTR + 'fn g() { format!("{ATTRIBUTES}"); }'), ["R1"]),
        "value-reuse": (dict(value=GOOD_VALUE + "fn g(s: S) { s.attributes(); }"), ["R2"]),
        "sibling-method": (dict(
            attr=GOOD_ATTR + "mod extra;",
            extra={ATTR_DIR + "extra.rs": 'fn f(a: &A) { format!("{}; {}", a.name(), a.attributes()); }'}), ["R2"]),
        "sibling-const": (dict(
            attr=GOOD_ATTR + "mod extra;",
            extra={ATTR_DIR + "extra.rs": 'fn f() { ["sid=x", super::ATTRIBUTES].join("; "); }'}), ["R1"]),
        "sibling-cfg-test": (dict(
            attr=GOOD_ATTR + "mod extra;",
            extra={ATTR_DIR + "extra.rs": "#[cfg(test)]\nmod t { fn f() { build().attributes(); } }"}), []),
        "rp-extra-attr": (dict(rp=GOOD_RP + 'const B: &str = "HttpOnly";'), ["A1"]),
        "rp-third-assemble": (dict(rp=GOOD_RP + "fn g(n: &N) { StateSetCookieValue::assemble(n, \"\"); }"), ["C2"]),
        "rp-second-build": (dict(rp=GOOD_RP + "fn g() { StateSetCookieValue(x); }"), ["C1"]),
        "rp-attr-reuse": (dict(rp=GOOD_RP + "fn g() -> &str { ATTRIBUTES }"), ["R1"]),
        "rp-child-self": (dict(rp=GOOD_RP + "mod extra;",
                                extra={RP_DIR + "extra.rs": "impl S { fn g() -> Self { Self(x) } }"}), ["C1"]),
        "rp-parent-hand-built": (dict(state='fn f() { format!("{n}={v}; Secure"); }'), ["A1"]),
    }
    for name, (kw, want) in edge.items():
        if rules(**kw) != want:
            bad.append("boundary " + name)
    neg = {
        "comment": '// "Set-Cookie" SameSite::None\n/* HttpOnly */',
        "cfg-test": '#[cfg(test)]\nmod t { const A: &str = "Set-Cookie"; fn f() { SameSite::None; } }',
        "type-ref": "fn f() -> SetCookieValue { g() }",
        "name-only": 'const P: &str = "__Host-";',
        "cache-control": 'const C: &str = "max-age=60";',
        "other-assemble": "fn f(s: S) { s.assemble(); }",
        "value-type-impl": "impl SetCookieValue { fn g() {} }",
        "secure-word": 'const M: &str = "a; securely";',
    }
    for name, src in neg.items():
        if rules(other=src) != []:
            bad.append("negative " + name)
    if rules() != []:
        bad.append("negative good-boundary")
    if rules(other="#[cfg(test)]\nmod t;", extra={"crates/core/src/t.rs": 'const A: &str = "Set-Cookie";'}) != []:
        bad.append("negative cfg-test-file")
    for name, kw in (
        ("no-clear", dict(value=GOOD_VALUE.replace("fn clear", "fn clean"))),
        ("no-attr", dict(attr="mod set_cookie_value;\n")),
        ("rp-no-clear", dict(rp=GOOD_RP.replace("fn clear", "fn clean"))),
        ("rp-missing", dict(rp=None)),
        ("unclassified", dict(members=["crates/core", "crates/client", "crates/web"],
                              extra={"crates/web/Cargo.toml": mf, "crates/web/src/lib.rs": ""})),
        ("unreachable", dict(extra={"crates/core/src/a.rs": ""})),
        ("unterminated", dict(other='const A: &str = "x;')),
        ("include", dict(other='include!("a");')),
    ):
        if rules(**kw) != ["insp"]:
            bad.append("cannot-inspect " + name)
    return bad


def main():
    if sys.argv[1] == "selftest":
        b = selftest()
        for x in b:
            print("selftest failed: %s" % x)
        sys.exit(1 if b else 0)
    root = sys.argv[2]
    prod_dirs, test_dirs = sys.argv[4].split(), sys.argv[5].split()
    with open(sys.argv[3], "rb") as fh:
        raw = fh.read().split(b"\0")
    try:
        paths = sorted({x.decode("utf-8") for x in raw if x})
    except UnicodeDecodeError:
        print("error: non-UTF-8 path")
        sys.exit(2)
    if any(ord(c) < 32 or ord(c) == 127 for p in paths for c in p):
        print("error: control character in path")
        sys.exit(2)
    errors, texts = [], {}
    for p in paths:
        full = os.path.join(root, p)
        if os.path.islink(full):
            errors.append("%s: symlink" % p)
        elif p.endswith(".rs") or p == "Cargo.toml" or p.endswith("/Cargo.toml"):
            try:
                with open(full, "rb") as fh:
                    texts[p] = fh.read().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                errors.append("%s: unreadable" % p)
    try:
        members = (tomllib.loads(texts.get("Cargo.toml", "")).get("workspace") or {}).get("members")
    except tomllib.TOMLDecodeError:
        members = None
    viol, err, ref, tinsp = scan_tree(members, texts, prod_dirs, test_dirs)
    errors.extend(err)
    for x in viol:
        print(x)
    for x in errors:
        print("error: %s" % x)
    print("test-range hits (informational): %s" % " ".join("%s=%d" % (r, ref[r]) for r in ("H1", "A1", "N1")))
    print("test-range cannot-inspect (informational)=%d" % tinsp)
    sys.exit(2 if errors else (1 if viol else 0))


if __name__ == "__main__":
    main()
PY
}

# 関数名は借りた check-core-calls.sh の main と分ける。
cookie_main() {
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
  write_cookie
  local rc=0 line out
  out="$(python3 -I "${WORK}/cookie.py" selftest)" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${out}" | while IFS= read -r line; do log "${line}"; done
    log "error: selftest failed"
    exit 1
  fi
  log "selftest ok"
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- crates Cargo.toml >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  rc=0
  out="$(python3 -I "${WORK}/cookie.py" scan "${ROOT_DIR}" "${WORK}/files.lst" "${PROD_DIRS[*]}" "${TEST_ONLY_DIRS[*]}")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do if [ -n "${line}" ]; then log "${line}"; fi; done
  case "${rc}" in
    0) log "ok: Set-Cookie is built only by the issue and clear paths (heuristic; SESS-1)" ;;
    1) log "FAIL: Set-Cookie may be built outside the issue and clear paths (SESS-1)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  cookie_main "$@"
fi
