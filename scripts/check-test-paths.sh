#!/usr/bin/env bash
# 試験用の経路を示す feature 定義・cfg の分岐を走査する（TASK-676 (2/8)・#362・DPOL-28・DPOL-30・DPOL-32）。
# 呼び出し元: `make test-paths`。`make check`・CI へは結線しない（8/8・#368）。検査を外す引数・環境変数・個別ファイルの除外は作らない。
# 規則 ID・語の表・既知の cfg 名の表・名前は〔提案〕で暫定（Claude の案。決めるのは人。ACPT-7）。許可リストは作らない（承認は人の記録の後）。
#   F1 feature の定義名・値・`features = [...]`・暗黙の feature の名前が語の表に当たる（V・L・S・M の語は部分一致、一般の語は `-` 区切りの完全一致）
#   F2 cfg の述語の `feature = "x"` の x が語の表に当たる
#   F3 ソースの `feature = "x"` の x が、そのメンバーの feature として未定義（RUSTFLAGS の --cfg で入れられる経路になる）
#   F4 既知の cfg 名の表に無い原子（manifest の check-cfg・target の cfg・build.rs の rustc-cfg 出力を含む）
#   F5 `any(test|doctest, 他)` の形の述語、`debug_assertions` を含む述語
# 合否は PROD_DIRS（+ ルートの Cargo.toml）。TEST_ONLY_DIRS は `T:` 接頭辞の参考で合否に入れない。範囲は表 1 つで変える（未決）。
# L の語は crates/e2e-harness/tests/prod_feature_scan.rs の LOGIN_FEATURES・prod_build_scan.rs の LOGIN_WORDS に揃える。
# 述語は字句解析して閉じ括弧まで読む（複数行の cfg_attr を数える）。文字列・コメントの中は数えない。毎回、先に自己試験を流す。
# 限界: マクロが作る属性・include!・#[path]・`target.<triple>` 形のキー（`cfg(` で始まるキーだけ読む）・RUSTFLAGS の実行時の値・解決後の feature 集合（prod_feature_scan.rs の担当）・
# 語の表に無い名前は見えない。0 件は「対象が無い」ことを表すだけ。発見的な走査で人のレビュー（TASK-83）の代わりにならず、
# DPOL-28・DPOL-30・DPOL-32 を確定にしない（CG-2・ACPT-7）。
# 番兵は crates/secret の serde feature と cfg。secret の構成を変えるときはこの script の番兵（sentinel の検査）も追従する（欠けは終了コード 2）。
# 出力は規則 ID・件数・相対パス:行・名前だけ（ソースの行の中身・絶対パスは出さない）。
# 終了コード: 0 合否の範囲が 0 件で検査不能も無い / 1 違反か自己試験の失敗 / 2 検査不能（読めない形・未知のメンバー・番兵の欠け・.cargo/config）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg minimal-host)

WORK=""
cleanup() { [ -n "${WORK}" ] && rm -rf "${WORK}" 2>/dev/null || true; }

write_judge() {
  cat >"${WORK}/judge.py" <<'PY'
import os, re, sys, tomllib

SUBSTR = ["disable", "skip_", "bypass", "no_csrf", "insecure", "allow_all", "without_gate", "no_gate", "unchecked",
            "test-login", "test_login", "testlogin", "poc6-test", "poc6_test",
            "skip_login", "login_bypass", "no_auth", "noauth", "auto_login", "fake_login", "mutation", "poc"]
WORDS = {"test", "mock", "fake", "stub", "dummy", "fault", "inject", "debug", "danger", "dev", "http", "localhost", "loopback"}
KNOWN = {"feature", "test", "doctest", "doc", "debug_assertions", "overflow_checks", "panic", "proc_macro", "unix", "windows",
            "miri", "ub_checks", "relocation_model", "sanitize", "fmt_debug", "clippy", "rustfmt"}
KNOWN_RE = re.compile(r"^target_(arch|os|family|env|endian|pointer_width|vendor|abi|feature|has_atomic|has_atomic_equal_alignment|has_atomic_load_store|thread_local)$")
DEPS = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")
RULES = ("F1", "F2", "F3", "F4", "F5")


class Insp(Exception):
    pass


def bad_name(n):
    low = n.lower()
    u = low.replace("-", "_")
    if any(w in low or w in u for w in SUBSTR):
        return True
    return any(p in WORDS for p in re.split(r"[-_/.:]", low))


# ---- 字句解析 ----
IDS = re.compile(r"[^\W\d]\w*")


ESC = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "0": "\0", "'": "'", '"': '"'}
ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F_]{1,11})\}|\r?\n[ \t\r\n]*|(.))", re.S)


def unescape(s):
    """通常の文字列リテラルの escape を復号する（DPOL-28。feature 名の照合用）。"""
    if "\\" not in s:
        return s

    def rep(m):
        try:
            if m.group(1):
                return chr(int(m.group(1), 16))
            if m.group(2):
                return chr(int(m.group(2).replace("_", ""), 16))
        except (ValueError, OverflowError):
            raise Insp("string-escape")
        if m.group(3) is None:
            return ""
        if m.group(3) in ESC:
            return ESC[m.group(3)]
        raise Insp("string-escape")

    return ESC_RE.sub(rep, s)


def lex(src):
    toks = []
    i, n, line = 0, len(src), 1

    def string_end(j, ln):
        while j < n:
            ch = src[j]
            if ch == "\\":
                if j + 1 < n and src[j + 1] == "\n":
                    ln += 1
                j += 2
                continue
            if ch == "\n":
                ln += 1
            if ch == '"':
                return j, ln
            j += 1
        raise Insp("unterminated-string")

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    raise Insp("unterminated-comment")
                if src.startswith("/*", i):
                    depth += 1
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        line += 1
                    i += 1
        elif c == '"':
            j, ln = string_end(i + 1, line)
            toks.append(("str", unescape(src[i + 1:j]), line))
            line, i = ln, j + 1
        elif c == "'":
            if i + 1 < n and src[i + 1] == "\\":
                j = i + 3
                while j < n and src[j] != "'":
                    j += 1
                if j >= n:
                    raise Insp("unterminated-char")
                toks.append(("chr", "", line))
                i = j + 1
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "'":
                toks.append(("chr", "", line))
                i += 3
            else:
                m = IDS.match(src, i + 1)
                toks.append(("life", "", line))
                i = m.end() if m else i + 1
        elif c.isdigit():
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            toks.append(("num", src[i:j], line))
            i = j
        elif c.isalpha() or c == "_":
            m = IDS.match(src, i)
            if not m:
                raise Insp("unsupported-token")
            w, j = m.group(), m.end()
            if w in ("r", "br", "cr") and j < n and src[j] in '#"':
                k = j
                while k < n and src[k] == "#":
                    k += 1
                if k < n and src[k] == '"':
                    hashes = k - j
                    end = src.find('"' + "#" * hashes, k + 1)
                    if end < 0:
                        raise Insp("unterminated-raw-string")
                    body = src[k + 1:end]
                    toks.append(("str", body, line))
                    line += body.count("\n")
                    i = end + 1 + hashes
                    continue
                if w == "r" and k == j + 1 and k < n and (src[k].isalpha() or src[k] == "_"):
                    m2 = IDS.match(src, k)
                    if not m2:
                        raise Insp("unsupported-token")
                    toks.append(("id", m2.group(), line))
                    i = m2.end()
                    continue
            if w in ("b", "c") and j < n and src[j] == '"':
                e, ln = string_end(j + 1, line)
                toks.append(("str", src[j + 1:e], line))
                line, i = ln, e + 1
                continue
            if w == "b" and j < n and src[j] == "'":
                k = j + 3 if j + 1 < n and src[j + 1] == "\\" else j + 2
                while k < n and src[k] != "'":
                    k += 1
                if k >= n:
                    raise Insp("unterminated-char")
                toks.append(("chr", "", line))
                i = k + 1
                continue
            toks.append(("id", w, line))
            i = j
        else:
            toks.append(("p", c, line))
            i += 1
    return toks


def match_map(toks):
    pairs = {")": "(", "]": "[", "}": "{"}
    st, mp = [], {}
    for idx, (k, v, _l) in enumerate(toks):
        if k != "p":
            continue
        if v in "([{":
            st.append(idx)
        elif v in pairs:
            if not st or toks[st[-1]][1] != pairs[v]:
                raise Insp("unbalanced-bracket")
            mp[st.pop()] = idx
    if st:
        raise Insp("unclosed-bracket")
    return mp


def is_p(toks, i, ch):
    return i < len(toks) and toks[i][0] == "p" and toks[i][1] == ch


def parse_pred(toks, i):
    if i >= len(toks) or toks[i][0] != "id":
        raise Insp("predicate-syntax")
    name = toks[i][1]
    i += 1
    if name in ("all", "any", "not") and is_p(toks, i, "("):
        i += 1
        kids = []
        while not is_p(toks, i, ")"):
            kid, i = parse_pred(toks, i)
            kids.append(kid)
            if is_p(toks, i, ","):
                i += 1
            elif not is_p(toks, i, ")"):
                raise Insp("predicate-syntax")
        if name == "not" and len(kids) != 1:
            raise Insp("predicate-syntax")
        return (name, kids), i + 1
    if is_p(toks, i, "="):
        if i + 1 < len(toks) and toks[i + 1][0] == "str":
            return ("atom", name, toks[i + 1][1]), i + 2
        raise Insp("predicate-syntax")
    if name in ("true", "false"):
        return ("bool", name), i
    return ("atom", name, None), i


def atoms(node):
    if node[0] == "atom":
        yield node
    elif node[0] in ("all", "any", "not"):
        for k in node[1]:
            yield from atoms(k)


def f5_nodes(node):
    if node[0] in ("all", "any", "not"):
        if node[0] == "any":
            tests = [k for k in node[1] if k[0] == "atom" and k[1] in ("test", "doctest") and k[2] is None]
            if tests and len(node[1]) > len(tests):
                yield True
        for k in node[1]:
            yield from f5_nodes(k)


def find_cfgs(src):
    """(行, 述語) の一覧。"""
    toks = lex(src)
    mp = match_map(toks)
    out = []

    def scan_attr(j, end):
        while j < end:
            k, v, ln = toks[j]
            if k == "id" and v in ("cfg", "cfg_attr") and is_p(toks, j + 1, "("):
                pred, e = parse_pred(toks, j + 2)
                out.append((ln, pred))
                if v == "cfg":
                    if is_p(toks, e, ","):
                        e += 1
                    if not is_p(toks, e, ")"):
                        raise Insp("predicate-syntax")
                    j = e + 1
                elif is_p(toks, e, ",") or is_p(toks, e, ")"):
                    j = e + 1
                else:
                    raise Insp("predicate-syntax")
            else:
                j += 1

    i = 0
    while i < len(toks):
        k, v, ln = toks[i]
        if k == "p" and v == "#":
            j = i + 1
            if is_p(toks, j, "!"):
                j += 1
            if is_p(toks, j, "["):
                scan_attr(j + 1, mp[j])
                i = mp[j] + 1
                continue
        elif k == "id" and v == "cfg" and is_p(toks, i + 1, "!") and i + 2 < len(toks) and toks[i + 2][0] == "p" and toks[i + 2][1] in "([{":
            close = {"(": ")", "[": "]", "{": "}"}[toks[i + 2][1]]
            pred, e = parse_pred(toks, i + 3)
            if is_p(toks, e, ","):
                e += 1
            if not is_p(toks, e, close):
                raise Insp("predicate-syntax")
            out.append((ln, pred))
            i = e + 1
            continue
        i += 1
    return out


def judge_pred(pred, defined, check_feat=True):
    """(規則, 名前) の一覧。"""
    hits = []
    for a in atoms(pred):
        name, val = a[1], a[2]
        if name == "feature" and val is not None:
            if bad_name(val):
                hits.append(("F2", val))
            if check_feat and val not in defined:
                hits.append(("F3", val))
        if name not in KNOWN and not KNOWN_RE.match(name):
            hits.append(("F4", name))
        if name == "debug_assertions":
            hits.append(("F5", name))
    for _ in f5_nodes(pred):
        hits.append(("F5", "any-test"))
    return hits


# ---- manifest ----
def dep_tables(doc):
    for k in DEPS:
        if isinstance(doc.get(k), dict):
            yield k, doc[k]
    tgt = doc.get("target", {})
    if not isinstance(tgt, dict):
        raise Insp("target-type")
    for cfg, body in tgt.items():
        if not isinstance(body, dict):
            raise Insp("target-type")
        for k in DEPS:
            if isinstance(body.get(k), dict):
                yield "target." + k, body[k]
    ws = doc.get("workspace", {})
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        yield "workspace.dependencies", ws["dependencies"]


def scan_manifest(text):
    """戻り値: (定義済み feature の集合, 一覧用の feature 名, 所見 [(規則, 名前)], 述語の一覧, default-features=false の数)。"""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise Insp("toml")
    feats = doc.get("features", {})
    if not isinstance(feats, dict):
        raise Insp("features-type")
    defined = set(feats)
    hits, refs, preds, dfalse = [], set(), [], 0
    for key, vals in feats.items():
        if bad_name(key):
            hits.append(("F1", key))
        if not isinstance(vals, list):
            raise Insp("features-type")
        for v in vals:
            if not isinstance(v, str):
                raise Insp("features-type")
            if v.startswith("dep:"):
                refs.add(v[4:])
                continue
            tail = v
            if "/" in v:
                _dep, tail = v.split("/", 1)
            if bad_name(tail):
                hits.append(("F1", tail))
    for _sec, tbl in dep_tables(doc):
        if not isinstance(tbl, dict):
            raise Insp("dep-table-type")
        for dname, spec in tbl.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("default-features") is False or spec.get("default_features") is False:
                dfalse += 1
            fl = spec.get("features", [])
            if not isinstance(fl, list):
                raise Insp("features-type")
            for f in fl:
                if isinstance(f, str) and bad_name(f):
                    hits.append(("F1", f))
    # 暗黙の feature は dep: で参照された依存を除く（参照は上で集め終えてから判定する）
    for _sec, tbl in dep_tables(doc):
        for dname, spec in tbl.items():
            if isinstance(spec, dict) and spec.get("optional") is True and _sec != "workspace.dependencies" and dname not in refs:
                defined.add(dname)
                if bad_name(dname):
                    hits.append(("F1", dname))
    tgt = doc.get("target", {})
    for cfg in tgt:
        if cfg.strip().startswith("cfg("):
            toks = lex(cfg.strip())
            pred, e = parse_pred(toks, 2)
            if not is_p(toks, e, ")") or e + 1 != len(toks):
                raise Insp("predicate-syntax")
            preds.append(pred)
    lint_tables = []
    for base in (doc, doc.get("workspace", {})):
        lr = base.get("lints", {}) if isinstance(base, dict) else {}
        if isinstance(lr, dict) and isinstance(lr.get("rust"), dict):
            lint_tables.append(lr["rust"])
    for rust in lint_tables:
        uc = rust.get("unexpected_cfgs")
        if isinstance(uc, dict):
            for ent in uc.get("check-cfg", []):
                m = re.match(r"\s*cfg\((.*)\)\s*$", ent, re.S) if isinstance(ent, str) else None
                if not m:
                    raise Insp("check-cfg-syntax")
                body = re.sub(r"values\(.*", "", m.group(1), flags=re.S) if "values(" in m.group(1) else m.group(1)
                names = [x.strip() for x in body.split(",") if x.strip()]
                if not names:
                    raise Insp("check-cfg-syntax")
                for nm in names:
                    if not re.fullmatch(r"[^\W\d]\w*", nm):
                        raise Insp("check-cfg-syntax")
                    if nm not in KNOWN and not KNOWN_RE.match(nm):
                        hits.append(("F4", nm))
    return defined, sorted(set(feats) | {h for h in defined - set(feats)}), hits, preds, dfalse


def build_rs_hits(src):
    hits = []
    for ln, line in enumerate(src.split("\n"), 1):
        if re.search(r"rustc-(check-)?cfg", line):
            hits.append((ln, "build-rs-cfg"))
    return hits


# ---- 自己試験 ----
def selftest():
    bad = []

    def chk(label, cond):
        if not cond:
            bad.append(label)

    def src_hits(src, defined=("serde",)):
        out = []
        for _ln, p in find_cfgs(src):
            out += judge_pred(p, set(defined))
        return out

    chk("multiline cfg_attr", src_hits('#[cfg_attr(\n    not(test),\n    expect(dead_code, reason = "x")\n)]\nfn a() {}') == [])
    chk("string/comment ignored", src_hits('// cfg(feature = "test-login")\nlet s = "#[cfg(feature = \\"test-login\\")]"; /* #[cfg(feature = "mock")] */ let r = r#"#[cfg(feature = "mock")]"#;') == [])
    chk("attr F2", ("F2", "test-login") in src_hits('#[cfg(feature = "test-login")]\nfn a() {}'))
    chk("cfg! F2", ("F2", "mock") in src_hits('fn a() { if cfg!(feature = "mock") {} }'))
    chk("inner F3", ("F3", "x") in src_hits('#![cfg(feature = "x")]'))
    chk("nested F4", ("F4", "docsrs") in src_hits('#[cfg_attr(feature = "serde", cfg_attr(docsrs, doc(cfg(feature = "serde"))))]\nfn a() {}'))
    chk("any test F5", ("F5", "any-test") in src_hits('#[cfg(any(test, feature = "serde"))]\nfn a() {}'))
    chk("all doctest ok", src_hits('#[cfg(all(doctest, feature = "serde"))]\nfn a() {}') == [])
    chk("cfg! bracket F2", ("F2", "mock") in src_hits('fn a() { if cfg![feature = "mock"] {} }'))
    chk("cfg trailing comma", ("F2", "mock") in src_hits('#[cfg(feature = "mock",)]\nfn a() {}'))
    chk("cfg! trailing comma", ("F2", "mock") in src_hits('fn a() { if cfg!(feature = "mock",) {} }'))
    chk("cfg! brace F2", ("F2", "mock") in src_hits('fn a() { if cfg!{feature = "mock"} {} }'))
    chk("escape decoded", src_hits('#[cfg(feature = "\\x73erde")]\nfn a() {}') == [] and src_hits('#[cfg(feature = "mo\\u{63}k")]\nfn a() {}') == [("F2", "mock"), ("F3", "mock")])
    chk("unicode ident ok", src_hits('fn 名前() {}\nlet π = 1;\n#[cfg(feature = "mock")]\nfn b() {}') == [("F2", "mock"), ("F3", "mock")])
    chk("fn cfg ignored", src_hits('fn cfg(x: u8) {}\nfn b() { cfg(1); }') == [])
    chk("debug_assertions F5", ("F5", "debug_assertions") in src_hits('#[cfg(debug_assertions)]\nfn a() {}'))
    chk("lifetime/char", src_hits("fn a<'a>(x: &'a str) { let c = '\"'; let d = '\\''; }\n#[cfg(feature = \"serde\")]\nfn b() {}") == [])
    chk("bad-word F2 after char lit", ("F2", "mock") in src_hits("fn a() { let c = '#'; }\n#[cfg(feature = \"mock\")]\nfn b() {}"))
    for label, text, want in (
        ("F1 feature key", '[features]\ntest-login = []\n', ("F1", "test-login")),
        ("F1 dep feature", '[features]\nx = ["dep?/fault-injection"]\n', ("F1", "fault-injection")),
        ("F1 implicit", '[dependencies]\nmock-x = { version = "1", optional = true }\n', ("F1", "mock-x")),
        ("F1 features list", '[dependencies]\ny = { version = "1", features = ["insecure"] }\n', ("F1", "insecure")),
        ("F4 target cfg", "[target.'cfg(poc_mutation)'.dependencies]\nz = \"1\"\n", None),
        ("F4 check-cfg multi", '[lints.rust.unexpected_cfgs]\ncheck-cfg = [\'cfg(unix, poc_mutation)\']\n', ("F4", "poc_mutation")),
        ("F4 check-cfg", '[lints.rust.unexpected_cfgs]\nlevel = "warn"\ncheck-cfg = [\'cfg(docsrs)\']\n', ("F4", "docsrs")),
    ):
        try:
            _d, _l, hits, preds, _x = scan_manifest(text)
            if want is None:
                got = [h for p in preds for h in judge_pred(p, set(), False)]
                chk(label, ("F4", "poc_mutation") in got)
            else:
                chk(label, want in hits)
        except Insp:
            chk(label, False)
    _d, _l, hits, _p, _x = scan_manifest('[dependencies]\nserde = { version = "1", optional = true }\n[features]\nserde = ["dep:serde"]\n')
    chk("dep: implicit excluded", hits == [])
    for label, src in (("unclosed bracket", "#[cfg(feature = \"x\"\nfn a() {}"), ("dollar", "#[cfg(feature = $x)]\nfn a() {}")):
        try:
            find_cfgs(src)
            chk(label, False)
        except Insp:
            pass
    try:
        scan_manifest("[features\n")
        chk("bad toml", False)
    except Insp:
        pass
    return bad


# ---- 走査 ----
def read_text(path):
    if os.path.islink(path):
        raise Insp("symlink")
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8")
    except UnicodeDecodeError:
        raise Insp("not-utf8")
    except OSError:
        raise Insp("unreadable")


def scan(root, files, prod, test_only):
    out, errors, agg = [], [], {}
    counts = {("G", r): 0 for r in RULES}
    counts.update({("T", r): 0 for r in RULES})
    feat_list, i2_feat, i2_kind, dfalse_by = [], {}, {"test": 0, "other": 0, "feature": 0}, {}
    # メンバーの分類（F0）
    try:
        rd = read_text(os.path.join(root, "Cargo.toml"))
        members = tomllib.loads(rd).get("workspace", {}).get("members", [])
    except (Insp, tomllib.TOMLDecodeError):
        errors.append("Cargo.toml: workspace-unreadable")
        members = []
    dirs = []
    for m in members:
        if not (isinstance(m, str) and m.startswith("crates/") and "/" not in m[7:]):
            errors.append("Cargo.toml: member-outside-crates")
        else:
            dirs.append(m[7:])
    for d in dirs:
        if d not in prod and d not in test_only:
            errors.append("Cargo.toml: unclassified-member %s" % d)
    for d in list(prod) + list(test_only):
        if d not in dirs:
            errors.append("Cargo.toml: classified-but-not-member %s" % d)
    # ファイルの割り当て
    manifests = {}
    for rel in files:
        if re.search(r"(^|/)\.cargo/config(\.toml)?$", rel):
            errors.append("%s: cargo-config-present" % rel)
        if os.path.basename(rel) == "Cargo.toml":
            manifests[os.path.dirname(rel)] = None
    info = {}
    for mdir in manifests:
        rel = (mdir + "/" if mdir else "") + "Cargo.toml"
        try:
            manifests[mdir] = scan_manifest(read_text(os.path.join(root, rel)))
        except Insp as e:
            errors.append("%s: %s" % (rel, e))

    def klass(rel):
        if rel == "Cargo.toml":
            return "G", "(root)"
        parts = rel.split("/")
        if parts[0] == "crates" and len(parts) > 2:
            d = parts[1]
            if d in prod:
                return "G", d
            if d in test_only:
                return "T", d
            errors.append("%s: unclassified-crate-dir" % rel)
        return None, None

    def owner(rel):
        d = os.path.dirname(rel)
        while True:
            if d in manifests:
                return d
            if not d:
                return None
            d = os.path.dirname(d)

    def emit(cl, rule, rel, ln, name):
        counts[(cl, rule)] += 1
        if cl == "T":
            agg[(rule, rel, name)] = agg.get((rule, rel, name), 0) + 1
            return
        out.append("%s %s %s%s %s" % ("violation:" if cl == "G" else "info:", rule, rel, (":%d" % ln) if ln else "", name))

    # package.build で build.rs 以外を指す場合も F4 の対象にする
    build_scripts = set()
    prod_build = set()
    fileset = set(files)
    for mdir in manifests:
        try:
            pb = tomllib.loads(read_text(os.path.join(root, (mdir + "/" if mdir else "") + "Cargo.toml"))).get("package", {}).get("build")
        except (Insp, tomllib.TOMLDecodeError, AttributeError):
            continue
        if isinstance(pb, str):
            bp = os.path.normpath(os.path.join(mdir, pb))
            # 列挙対象（crates・Cargo.toml・.cargo）の外を指す build は走査できない（DPOL-28）。検査不能にする
            if bp not in fileset:
                errors.append("%s: build-script-outside-scan" % (((mdir + "/") if mdir else "") + "Cargo.toml"))
                continue
            build_scripts.add(bp)
            # 参照元が本番 crate なら、置き場が試験専用でも本番区分で走査する（DPOL-28）
            if klass((mdir + "/" if mdir else "") + "Cargo.toml")[0] == "G":
                prod_build.add(bp)
    sentinel_src = 0
    for rel in sorted(files):
        base = os.path.basename(rel)
        if base != "Cargo.toml" and not rel.endswith(".rs") and rel not in build_scripts:
            continue
        cl, member = klass(rel)
        if rel in prod_build:
            cl = "G"
        if cl is None:
            continue
        try:
            text = read_text(os.path.join(root, rel))
        except Insp as e:
            errors.append("%s: %s" % (rel, e))
            continue
        if base == "Cargo.toml":
            res = manifests.get(os.path.dirname(rel))
            if res is None:
                continue
            defined, flist, hits, preds, dfalse = res
            seen = set()
            for r, n in hits + [h for p in preds for h in judge_pred(p, set(), False)]:
                if (r, n) not in seen:
                    seen.add((r, n))
                    emit(cl, r, rel, 0, n)
            if cl == "G" and member != "(root)":
                for f in flist:
                    feat_list.append((member, f))
                dfalse_by[member] = dfalse_by.get(member, 0) + dfalse
            continue
        mdir = owner(rel)
        res = manifests.get(mdir) if mdir is not None else None
        defined = res[0] if res else set()
        try:
            preds = find_cfgs(text)
        except Insp as e:
            errors.append("%s: %s" % (rel, e))
            continue
        for ln, p in preds:
            for r, n in judge_pred(p, defined):
                emit(cl, r, rel, ln, n)
            if cl == "G":
                for a in atoms(p):
                    if a[1] == "feature" and a[2] is not None:
                        i2_kind["feature"] += 1
                        i2_feat[a[2]] = i2_feat.get(a[2], 0) + 1
                    elif a[1] in ("test", "doctest"):
                        i2_kind["test"] += 1
                    else:
                        i2_kind["other"] += 1
            if rel == "crates/secret/src/lib.rs" and any(a[1] == "feature" and a[2] == "serde" for a in atoms(p)):
                sentinel_src += 1
        if base == "build.rs" or rel in build_scripts:
            for ln, n in build_rs_hits(text):
                emit(cl, "F4", rel, ln, n)
    if ("secret", "serde") not in feat_list or sentinel_src < 1:
        errors.append("sentinel: crates/secret serde feature or cfg not seen")
    for (r, rel, n), c in sorted(agg.items()):
        out.append("info: %s %s %s x%d" % (r, rel, n, c))
    for m, f in sorted(set(feat_list)):
        out.append("list I1 %s %s" % (m, f))
    for k, v in sorted(i2_feat.items()):
        out.append("list I2 feature %s %d" % (k, v))
    out.append("list I2 test-or-doctest %d" % i2_kind["test"])
    out.append("list I2 other %d" % i2_kind["other"])
    for m, v in sorted(dfalse_by.items()):
        out.append("list I3 default-features-false %s %d" % (m, v))
    for e in errors:
        out.append("error: %s" % e)
    for r in RULES:
        out.append("%s: %d" % (r, counts[("G", r)]))
    for r in RULES:
        out.append("T:%s: %d" % (r, counts[("T", r)]))
    out.append("scan errors: %d" % len(errors))
    return out, errors, sum(counts[("G", r)] for r in RULES)


def main():
    mode = sys.argv[1]
    if mode == "selftest":
        bad = selftest()
        for b in bad:
            print("selftest failed: %s" % b)
        sys.exit(1 if bad else 0)
    root = sys.argv[2]
    with open(sys.argv[3], "rb") as f:
        files = [x.decode("utf-8", "surrogateescape") for x in f.read().split(b"\0") if x]
    out, errors, gate = scan(root, files, sys.argv[4].split(), sys.argv[5].split())
    for line in out:
        print(line)
    sys.exit(2 if errors else (1 if gate else 0))


main()
PY
}

main() {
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
  local rc=0 line out
  out="$(python3 -I "${WORK}/judge.py" selftest)" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${out}" | while IFS= read -r line; do log "${line}"; done
    log "error: selftest failed"
    exit 1
  fi
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- crates Cargo.toml .cargo >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  rc=0
  out="$(python3 -I "${WORK}/judge.py" scan "${ROOT_DIR}" "${WORK}/files.lst" "${PROD_DIRS[*]}" "${TEST_ONLY_DIRS[*]}")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do [ -n "${line}" ] && log "${line}"; done
  case "${rc}" in
    0) log "ok: no test-path feature or cfg in production members (informational; DPOL-28, DPOL-30, DPOL-32)" ;;
    1) log "FAIL: test-path feature or cfg found in production members (DPOL-28)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
