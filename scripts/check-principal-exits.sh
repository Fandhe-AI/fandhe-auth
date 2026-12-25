#!/usr/bin/env bash
# 公開 API の戻り値に内部の本人 ID が出ないことを走査する（TASK-791 1/4・CLM-42。関連 CLM-5・AAUD-42）。本体と任意の別 crate の横断の走査。
# 規則: P0 番兵（欠けは 2）/ P1 公開の fn の戻り値 / P2 公開の欄・列挙子・別名・関連型・const／static / P3 PrincipalId が不透明でなくなる形 /
# S1 保存した sub・sid の値の型を返す形。X1〜X3 は参考の件数。契約の本文: docs/rules/makefile/pid-exits-contract.md。
# 境界（保存の契約の口）と型の起点・規則 ID・名前は〔提案〕（決めるのは人。ACPT-7）。引数・環境変数・除外の口は作らない（DPOL-30〜32）。
# 型の名前による発見的な走査で、人のレビュー（TASK-83）の代わりにならず、CLM-42・AAUD-42 を確定にしない。
# 出力は規則 ID・相対パス:行・識別子・件数だけ（ソースの行の中身・絶対パスは出さない）。毎回、先に自己試験を流す。
# 字句の部品は check-core-calls.sh の judge.py を借りる。呼び出し元: make pid-exits。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（読めない・項目の形を解けない・未分類の member・番兵の欠け・python3 3.11 未満）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・WORK・cleanup・write_judge を借りる（source したときは本体が走らない）。
# shellcheck source=./check-core-calls.sh
source "${DIR}/check-core-calls.sh"

# member の分類。check-crypto-primitives.sh の表と同じにする。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg third-party-host minimal-host)

write_exits() {
  cat >"${WORK}/exits.py" <<'PY'
import os, re, sys, tomllib
from collections import Counter

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge
from judge import Insp, isid, isp

PID = "PrincipalId"
VALUE_SEEDS = ("PairwiseSub", "PairwiseSid", "ObtainedSub", "ObtainedSid")
PID_FILE = "crates/core/src/db_contract/principal.rs"
VALUE_FILE = "crates/core/src/db_contract/pairwise_id.rs"
# P0 の番兵。改名・移動で走査が空振りしないためのもの。
SENTINELS = ((PID_FILE, "struct", PID),) + tuple((VALUE_FILE, "struct", n) for n in VALUE_SEEDS) + (
    (VALUE_FILE, "trait", "PairwiseIdStore"),)
# 境界（保存の契約の口）。check-audit-ids.sh の境界と同じにする。
BOUNDARY_FILES = ("crates/core/src/db_contract.rs", "crates/db-tests/src/contract.rs")
BOUNDARY_DIRS = ("crates/core/src/db_contract/", "crates/db-tests/src/contract/")
PID_DERIVES = {"Clone", "PartialEq", "Eq", "Hash"}
PID_ATTRS = {"derive", "doc", "must_use"}
PID_FNS = {"new", "as_bytes"}
TEST_DIRS = ("tests/", "benches/", "examples/")
OPEN, CLOSE = "([{", ")]}"


def in_boundary(rel):
    return rel in BOUNDARY_FILES or rel.startswith(BOUNDARY_DIRS)


# ---- 項目の抽出 ----
def close(t, i):
    """t[i] の開き括弧に対応する閉じ括弧の位置。"""
    stack = []
    for j in range(i, len(t)):
        if t[j][0] == "p":
            c = t[j][1]
            if c in OPEN:
                stack.append(CLOSE[OPEN.index(c)])
            elif c in CLOSE:
                if not stack or stack.pop() != c:
                    raise Insp("unbalanced-bracket")
                if not stack:
                    return j
    raise Insp("unclosed-bracket")


def angle(t, i):
    """t[i] の `<` に対応する `>` の位置。`->` の `>` は数えない。"""
    d, j = 0, i
    while j < len(t):
        if t[j][0] == "p":
            c = t[j][1]
            if c in OPEN:
                j = close(t, j)
            elif c in CLOSE or c == ";":
                break
            elif c == "<":
                d += 1
            elif c == ">" and not isp(t, j - 1, "-"):
                d -= 1
                if d == 0:
                    return j
        j += 1
    raise Insp("unclosed-angle")


def until(t, i, end, stops, where=False):
    """型の並びを読み、深さ 0 の stops（where=True なら `where` も）の位置を返す。無ければ end。"""
    j = i
    while j < end:
        if t[j][0] == "p":
            c = t[j][1]
            if c in stops:
                return j
            if c in OPEN:
                j = close(t, j)
            elif c == "<":
                j = angle(t, j)
            elif c in CLOSE or (c == ">" and not isp(t, j - 1, "-")):
                raise Insp("unbalanced-type")
        elif where and isid(t, j, "where"):
            return j
        j += 1
    return end


def split_commas(t, i, end):
    """[i, end) を深さ 0 の `,` で分ける。"""
    out = []
    while i < end:
        j = until(t, i, end, ",=")
        if isp(t, j, "="):
            # 列挙子の判別値（式）は型ではないので読み飛ばす。
            k = j
            while k < end and not isp(t, k, ","):
                k = close(t, k) + 1 if t[k][0] == "p" and t[k][1] in OPEN else k + 1
            out.append((i, j))
            i = k + 1
            continue
        out.append((i, j))
        i = j + 1
    return out


def attrs(t, i, end):
    """先頭の属性を飛ばし、(属性の中身の並び, 次の位置) を返す。"""
    found = []
    while i < end and isp(t, i, "#"):
        e = judge.attr_end(t, i)
        if e is None:
            raise Insp("attribute-form")
        found.append(e[1])
        i = e[0]
    return found, i


def visibility(t, i):
    if not isid(t, i, "pub"):
        return "", i
    if isp(t, i + 1, "("):
        return "restricted", close(t, i + 1) + 1
    return "pub", i + 1


def ids(t, i, end):
    return [x[1] for x in t[i:end] if x[0] == "id"]


def ret_ids(t, i, end, self_ids):
    """戻り値・欄の型の識別子。`Self`（後ろに `::` が無いもの）は impl の型に読み替える。"""
    out = []
    for j in range(i, end):
        if t[j][0] != "id":
            continue
        if t[j][1] == "Self" and self_ids is not None and not (isp(t, j + 1, ":") and isp(t, j + 2, ":")):
            out.extend(self_ids)
        else:
            out.append(t[j][1])
    return out


def generic_defaults(t, i, end):
    """t[i] の `<` から t[end] の `>` までの総称引数のうち、既定値（深さ 0 の `=` の後ろ）の識別子。"""
    out, k = [], i + 1
    while k < end:
        m = until(t, k, end, ",=")
        if isp(t, m, "="):
            n = until(t, m + 1, end, ",")
            out.extend(ids(t, m + 1, n))
            m = n
        k = m + 1
    return out


def generics(t, j, name, out):
    """t[j] が `<` なら既定値を out に足し、`>` の次の位置を返す。違えば j。"""
    if not isp(t, j, "<"):
        return j
    e = angle(t, j)
    out["defaults"].append((name, generic_defaults(t, j, e)))
    return e + 1


def fields(t, i, end, named):
    """欄の並びを [(可視性, 名前, 型の識別子, 行)] にする。"""
    out = []
    for a, b in split_commas(t, i, end):
        _, a = attrs(t, a, b)
        vis, a = visibility(t, a)
        if a >= b:
            raise Insp("field-form")
        line, name = t[a][2], str(len(out))
        if named:
            if not (isid(t, a) and isp(t, a + 1, ":")):
                raise Insp("field-form")
            name, a = t[a][1], a + 2
        out.append((vis, name, ids(t, a, b), line))
    return out


def variants(t, i, end):
    out = []
    for a, b in split_commas(t, i, end):
        _, a = attrs(t, a, b)
        if a == b:
            continue
        if not isid(t, a):
            raise Insp("variant-form")
        name, line = t[a][1], t[a][2]
        if isp(t, a + 1, "("):
            fs = fields(t, a + 2, close(t, a + 1), False)
        elif isp(t, a + 1, "{"):
            fs = fields(t, a + 2, close(t, a + 1), True)
        else:
            fs = []
        out.append(("pub", name, [x for f in fs for x in f[2]], line))
    return out


def walk(t, i, end, ctx, out):
    """[i, end) の項目を読む。ctx: kind（mod・trait・impl）, pubtrait, self_ids, self_name, trait。解けない形は Insp。"""
    while i < end:
        if isp(t, i, ";"):
            i += 1
            continue
        if isp(t, i, "#") and isp(t, i + 1, "!"):
            i = judge.attr_end(t, i)[0]
            continue
        atts, i = attrs(t, i, end)
        if i >= end:
            break
        vis, i = visibility(t, i)
        while True:
            if isid(t, i) and len(t[i]) == 3 and t[i][1] in ("async", "unsafe", "default", "safe"):
                i += 1
            elif isid(t, i, "const") and isid(t, i + 1) and t[i + 1][1] in ("fn", "unsafe", "async", "extern"):
                i += 1
            elif isid(t, i, "extern") and i + 1 < end and t[i + 1][0] == "str" and not isp(t, i + 2, "{"):
                i += 2
            else:
                break
        # `[::] a::b::名前!` はパス付きのマクロ呼び出し。`!` で終わらないパスと `impl` は動かさない。
        if not isid(t, i, "impl"):
            m = i + 2 if isp(t, i, ":") and isp(t, i + 1, ":") else i
            while isid(t, m) and isp(t, m + 1, ":") and isp(t, m + 2, ":"):
                m += 3
            if isid(t, m) and isp(t, m + 1, "!"):
                i = m
        if not isid(t, i):
            raise Insp("item-form")
        word, line = t[i][1], t[i][2]
        kind = ctx["kind"]
        if isp(t, i + 1, "!"):
            # マクロの呼び出し・定義。中身は展開しない（限界）。
            j = i + 2
            if isid(t, j):
                j += 1
            if not (j < end and t[j][0] == "p" and t[j][1] in OPEN):
                raise Insp("macro-form")
            i = close(t, j) + 1
        elif word == "fn":
            if not isid(t, i + 1):
                raise Insp("fn-form")
            name, j = t[i + 1][1], i + 2
            if isp(t, j, "<"):
                j = angle(t, j) + 1
            if not isp(t, j, "("):
                raise Insp("fn-form")
            pend = close(t, j)
            params, ret, k = ids(t, j + 1, pend), [], pend + 1
            if isp(t, k, "-") and isp(t, k + 1, ">"):
                e = until(t, k + 2, end, "{;", where=True)
                ret, k = ret_ids(t, k + 2, e, ctx["self_ids"]), e
            while k < end and not (isp(t, k, "{") or isp(t, k, ";")):
                if not isid(t, k, "where") and k == pend + 1:
                    raise Insp("fn-form")
                k = until(t, k + 1, end, "{;")
            if k >= end:
                raise Insp("fn-form")
            public = vis == "pub" or (kind == "trait" and ctx["pubtrait"]) or (kind == "impl" and ctx["trait"] is not None)
            out["fns"].append(dict(
                line=line, name=name, ret=ret, params=params, public=public, kind=kind,
                owner=ctx["self_name"], trait=ctx["trait"], vis=vis))
            i = close(t, k) + 1 if isp(t, k, "{") else k + 1
        elif word in ("struct", "enum") or (word == "union" and isid(t, i + 1)):
            if not isid(t, i + 1):
                raise Insp("type-form")
            name, j = t[i + 1][1], i + 2
            j = generics(t, j, name, out)
            fs = []
            if isid(t, j, "where"):
                j = until(t, j + 1, end, "{;")
            if isp(t, j, "("):
                if word != "struct":
                    raise Insp("type-form")
                pend = close(t, j)
                fs = fields(t, j + 1, pend, False)
                j = until(t, pend + 1, end, ";")
                i = j + 1
            elif isp(t, j, "{"):
                bend = close(t, j)
                fs = variants(t, j + 1, bend) if word == "enum" else fields(t, j + 1, bend, True)
                i = bend + 1
            elif not isp(t, j, ";"):
                raise Insp("type-form")
            else:
                i = j + 1
            out["types"].append(dict(line=line, kind=word, name=name, vis=vis, fields=fs, attrs=atts))
        elif word == "trait" or (word == "auto" and isid(t, i + 1, "trait")):
            i += 1 if word == "auto" else 0
            name = t[i + 1][1]
            j = generics(t, i + 2, name, out)
            j = until(t, j, end, "{")
            if not isp(t, j, "{"):
                raise Insp("trait-form")
            bend = close(t, j)
            out["traits"].append(name)
            walk(t, j + 1, bend, dict(kind="trait", pubtrait=vis == "pub", self_ids=None, self_name=name, trait=None), out)
            i = bend + 1
        elif word == "impl":
            j = i + 1
            if isp(t, j, "<"):
                j = angle(t, j) + 1
            head = until(t, j, end, "{", where=True)
            body = until(t, head, end, "{") if head < end and isid(t, head, "where") else head
            if not isp(t, body, "{"):
                raise Insp("impl-form")
            trait, sj = None, j
            k = j
            while k < head:
                if isp(t, k, "<"):
                    k = angle(t, k)
                elif t[k][0] == "p" and t[k][1] in OPEN:
                    k = close(t, k)
                elif isid(t, k, "for") and not isp(t, k + 1, "<"):
                    trait, sj = (ids(t, j, k) or [""]), k + 1
                    break
                k += 1
            self_ids = ids(t, sj, head)
            path = ids(t, sj, until(t, sj, head, "<"))
            self_name = path[-1] if path else "?"
            bend = close(t, body)
            inner = dict(kind="impl", pubtrait=False, self_ids=self_ids, self_name=self_name, trait=trait)
            walk(t, body + 1, bend, inner, out)
            i = bend + 1
        elif word == "type":
            if not isid(t, i + 1):
                raise Insp("alias-form")
            name, j = t[i + 1][1], i + 2
            j = generics(t, j, name, out)
            j = until(t, j, end, "=;", where=True)
            if j < end and isid(t, j, "where"):
                j = until(t, j + 1, end, "=;")
            target = []
            if isp(t, j, "="):
                e = until(t, j + 1, end, ";", where=True)
                target = ret_ids(t, j + 1, e, ctx["self_ids"])
                j = until(t, e, end, ";")
            if not isp(t, j, ";"):
                raise Insp("alias-form")
            if kind == "mod":
                out["aliases"].append((name, target))
                public = vis == "pub"
            else:
                public = ctx["pubtrait"] if kind == "trait" else ctx["trait"] is not None
            out["values"].append(dict(line=line, what="type", name=name, ids=target, public=public))
            i = j + 1
        elif word in ("const", "static"):
            j = i + 1
            if isid(t, j, "mut"):
                j += 1
            if not (isid(t, j) and isp(t, j + 1, ":")):
                raise Insp("const-form")
            name = t[j][1]
            e = until(t, j + 2, end, "=;")
            target = ret_ids(t, j + 2, e, ctx["self_ids"])
            k = e
            while k < end and not isp(t, k, ";"):
                k = close(t, k) + 1 if t[k][0] == "p" and t[k][1] in OPEN else k + 1
            if k >= end:
                raise Insp("const-form")
            public = vis == "pub" or (kind == "trait" and ctx["pubtrait"]) or (kind == "impl" and ctx["trait"] is not None)
            inherent = ctx["self_name"] if kind == "impl" and ctx["trait"] is None else None
            out["values"].append(dict(line=line, what=word, name=name, ids=target, public=public,
                                      owner=inherent, vis=vis))
            i = k + 1
        elif word == "use":
            entries, i = judge.parse_use(t, i + 1)
            out["aliases"].extend((a, [p[-1]]) for p, a, glob, _ in entries if not glob and a != p[-1])
        elif word == "mod":
            if not isid(t, i + 1):
                raise Insp("mod-form")
            if isp(t, i + 2, ";"):
                i += 3
            elif isp(t, i + 2, "{"):
                bend = close(t, i + 2)
                walk(t, i + 3, bend, ctx, out)
                i = bend + 1
            else:
                raise Insp("mod-form")
        else:
            raise Insp("item-form")


def impl_headers(t):
    """`impl … for …` の頭を位置によらず拾う（fn の本体の中の impl も効くため）。[(trait の識別子, 型の識別子, 行, trait 名)]。
    trait 名は最初の `<`・`(` より前のパスの末尾（引数の中の識別子を取り違えない）。"""
    out = []
    for i in range(len(t)):
        if not isid(t, i, "impl"):
            continue
        j = i + 1
        if isp(t, j, "<"):
            j = angle(t, j) + 1
        k, at = j, None
        while k < len(t) and not (t[k][0] == "p" and t[k][1] in "{;=)]},>") and not isid(t, k, "where"):
            if isp(t, k, "<"):
                k = angle(t, k)
            elif isp(t, k, "(") or isp(t, k, "["):
                k = close(t, k)
            elif isp(t, k, "-") and isp(t, k + 1, ">"):
                k += 1
            elif at is None and isid(t, k, "for") and not isp(t, k + 1, "<"):
                at = k
            k += 1
        if at is not None:
            path = ids(t, j, until(t, j, at, "<("))
            out.append((ids(t, j, at), ids(t, at + 1, k), t[i][2], path[-1] if path else "?"))
    return out


def parse_file(toks):
    out = dict(fns=[], types=[], aliases=[], values=[], traits=[], impls=[], defaults=[])
    walk(toks, 0, len(toks), dict(kind="mod", pubtrait=False, self_ids=None, self_name=None, trait=None), out)
    out["impls"] = impl_headers(toks)
    return out


# ---- 型の集合と規則 ----
def closure(seeds, parsed):
    """seeds の名前を欄・別名の先・総称引数の既定値に含む型を、増えなくなるまで足す。"""
    found = set(seeds)
    while True:
        add = set()
        for items in parsed.values():
            add.update(d["name"] for d in items["types"] if any(found.intersection(f[2]) for f in d["fields"]))
            add.update(n for n, target in items["aliases"] + items["defaults"] if found.intersection(target))
        if add <= found:
            return found
        found |= add


def pid_aliases(parsed):
    names = {PID}
    path_words = ("crate", "super", "self", "db_contract", "principal", "fandhe_auth_core")
    while True:
        add = {
            n for items in parsed.values() for n, target in items["aliases"]
            if target and target[-1] in names and all(x in path_words or x in names for x in target)
        }
        if add <= names:
            return names
        names |= add


def first(hit_ids, names):
    for x in hit_ids:
        if x in names:
            return x
    return None


def exposed(items):
    """P1・P2 の対象になる (行, 識別子, 型の識別子, 規則) を返す。"""
    for f in items["fns"]:
        if f["public"]:
            label = "%s::%s" % (f["owner"], f["name"]) if f["owner"] else f["name"]
            yield f["line"], label, f["ret"], "P1"
    for d in items["types"]:
        if d["vis"] == "pub":
            for vis, name, type_ids, line in d["fields"]:
                if vis == "pub" or d["kind"] == "enum":
                    yield line, "%s.%s" % (d["name"], name), type_ids, "P2"
    for v in items["values"]:
        if v["public"]:
            yield v["line"], "%s %s" % (v["what"], v["name"]), v["ids"], "P2"


def judge_rules(parsed, pid_set, val_set, aliases):
    """parsed: 本番の範囲の相対パス -> 抽出した項目。戻り値は (違反, 参考 X1（ファイル -> 件数）, 参考 X2)。"""
    viol, x1, x2 = [], Counter(), 0
    for rel, items in sorted(parsed.items()):
        inside = in_boundary(rel)
        for line, label, type_ids, rule in exposed(items):
            if inside:
                if first(type_ids, aliases):
                    x1[rel] += 1
                continue
            hit = first(type_ids, pid_set)
            if hit:
                viol.append("%s %s:%d %s (%s)" % (rule, rel, line, label, hit))
            hit = first(type_ids, val_set)
            if hit:
                viol.append("S1 %s:%d %s (%s)" % (rel, line, label, hit))
        if not inside:
            x2 += sum(1 for f in items["fns"]
                      if f["kind"] == "trait" and f["public"] and first(f["params"], pid_set))
        # P3 は境界の内外を問わない。
        for d in items["types"]:
            if d["name"] != PID:
                continue
            where = "%s:%d" % (rel, d["line"])
            viol.extend("P3 %s pub-field %s.%s" % (where, PID, f[1]) for f in d["fields"] if f[0])
            for vals in d["attrs"]:
                head = vals[0] if vals else "?"
                if head not in PID_ATTRS:
                    viol.append("P3 %s attribute %s" % (where, head))
                elif head == "derive":
                    viol.extend("P3 %s derive %s" % (where, x) for x in vals[1:]
                                if re.fullmatch(r"\w+", x) and x not in PID_DERIVES)
        for trait, self_ids, line, trait_name in items["impls"]:
            name = next((x for x in trait if x in ("From", "TryFrom")), None)
            if name and aliases.intersection(trait[trait.index(name) + 1:]):
                viol.append("P3 %s:%d %s<%s>" % (rel, line, name, PID))
            elif aliases.intersection(self_ids) and trait_name != "Debug":
                viol.append("P3 %s:%d impl %s for %s" % (rel, line, trait_name, PID))
        viol.extend("P3 %s:%d pub-fn %s::%s" % (rel, f["line"], PID, f["name"]) for f in items["fns"]
                    if f["kind"] == "impl" and f["trait"] is None and f["owner"] in aliases
                    and f["vis"] == "pub" and f["name"] not in PID_FNS)
        viol.extend("P3 %s:%d pub-%s %s::%s" % (rel, v["line"], v["what"], PID, v["name"]) for v in items["values"]
                    if v.get("owner") in aliases and v["vis"] == "pub")
    return viol, x1, x2


# ---- 範囲の確定 ----
def scan_member(files, manifest):
    """files: member 内の相対パス -> 本文。戻り値は (本番の src の相対パス -> 本番の語, 誤り)。"""
    try:
        doc = tomllib.loads(manifest)
    except tomllib.TOMLDecodeError:
        return {}, ["Cargo.toml: toml"]
    err = []
    lib = doc.get("lib")
    if isinstance(lib, dict) and "path" in lib:
        err.append("Cargo.toml: lib-path")
    if "bin" in doc:
        err.append("Cargo.toml: bin-target")
    if "src/lib.rs" not in files:
        err.append("src/lib.rs: missing")
    src = {}
    for f, text in files.items():
        if f == "src/main.rs" or f.startswith("src/bin/"):
            err.append("%s: binary-target" % f)
        elif f.startswith("src/"):
            src[f] = text
        elif not (f == "build.rs" or f.startswith(TEST_DIRS)):
            err.append("%s: unknown-location" % f)
    if err:
        return {}, err
    lexed, prodtok = {}, {}
    for f, text in sorted(src.items()):
        try:
            lexed[f] = judge.lex(text)
            prodtok[f] = judge.split_tokens(lexed[f])[0]
            bad = judge.forbidden_forms(lexed[f])
            if bad:
                err.append("%s: %s" % (f, bad))
        except Insp as e:
            err.append("%s: %s" % (f, e))
    if err:
        return {}, err
    prod, e1 = judge.reach(src, lexed, lambda t: judge.split_tokens(t)[0])
    full, e2 = judge.reach(src, lexed, lambda t: t)
    err.extend(sorted(set(e1 + e2)))
    err.extend("%s: unreachable" % f for f in sorted(src) if f not in full and f not in prod)
    if err:
        return {}, err
    return {f: prodtok[f] for f in prod}, err


def parse_into(dest, rel, toks, err):
    try:
        dest[rel] = parse_file(toks)
    except Insp as e:
        err.append("%s: %s" % (rel, e))
    except (IndexError, TypeError, RecursionError):
        err.append("%s: item-form" % rel)


def scan_tree(members, texts, prod_dirs, test_dirs):
    """texts: リポジトリ相対パス -> 本文（*.rs と Cargo.toml）。戻り値は結果の辞書。"""
    res = dict(viol=[], err=[], x1=Counter(), x2=0, x3=Counter(), x3_unread=0, pid=set(), val=set(), files=0)
    err = res["err"]
    if (not isinstance(members, list) or not members
            or not all(isinstance(m, str) and re.fullmatch(r"crates/[A-Za-z0-9_-]+", m) for m in members)):
        err.append("workspace-members-unreadable")
        return res
    direct = {f[:-len("/Cargo.toml")] for f in texts if re.fullmatch(r"crates/[^/]+/Cargo\.toml", f)}
    err.extend("%s: not-a-workspace-member" % d for d in sorted(direct - set(members)))
    err.extend("%s: Cargo.toml missing" % m for m in sorted(set(members) - direct))
    for f in sorted(texts):
        if f.endswith(".rs") and not any(f.startswith(m + "/") for m in members):
            err.append("%s: outside-members" % f)
    parsed, tests = {}, {}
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
                unread = []
                try:
                    parse_into(tests, pre + f, judge.lex(text), unread)
                except Insp:
                    unread.append(f)
                res["x3_unread"] += len(unread)
            continue
        prod, e = scan_member(files, texts[pre + "Cargo.toml"])
        err.extend(pre + x for x in e)
        for f, toks in sorted(prod.items()):
            parse_into(parsed, pre + f, toks, err)
    res["files"] = len(parsed)
    for path, kind, name in SENTINELS:
        items = parsed.get(path)
        have = items is not None and (name in items["traits"] if kind == "trait"
                                      else any(d["name"] == name and d["kind"] == kind for d in items["types"]))
        if not have:
            err.append("P0 sentinel: %s lacks %s %s in the production range" % (path, kind, name))
    res["pid"], res["val"] = closure([PID], parsed), closure(VALUE_SEEDS, parsed)
    res["viol"], res["x1"], res["x2"] = judge_rules(parsed, res["pid"], res["val"], pid_aliases(parsed))
    if tests:
        both = dict(parsed, **tests)
        pid_set, val_set = closure([PID], both), closure(VALUE_SEEDS, both)
        for items in tests.values():
            for _, _, type_ids, rule in exposed(items):
                if first(type_ids, pid_set):
                    res["x3"][rule] += 1
                if first(type_ids, val_set):
                    res["x3"]["S1"] += 1
    return res


# ---- 自己試験 ----
GOOD_PID = """#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PrincipalId(Vec<u8>);
impl PrincipalId {
    pub fn new(b: Vec<u8>) -> Option<Self> { Some(Self(b)) }
    pub fn as_bytes(&self) -> &[u8] { &self.0 }
}
impl fmt::Debug for PrincipalId { fn fmt(&self, f: &mut F) -> fmt::Result { f.write_str("x") } }
pub struct Held { principal: PrincipalId }
impl Held { pub fn principal(&self) -> &PrincipalId { &self.principal } }
"""
GOOD_VALUE = """pub struct PairwiseSub(String);
pub struct PairwiseSid(String);
pub struct ObtainedSub { sub: PairwiseSub }
pub struct ObtainedSid { sid: PairwiseSid }
pub trait PairwiseIdStore { fn get(&self, p: &PrincipalId) -> impl Future<Output = Result<ObtainedSub, E>> + Send; }
"""
MF = "[package]\nname = \"x\"\n"


def selftest():
    bad = []

    def tree(other="", pid=GOOD_PID, value=GOOD_VALUE, extra=None, members=None, contract_extra=""):
        t = {
            "crates/core/Cargo.toml": MF, "crates/core/src/lib.rs": "mod db_contract;\n" + other,
            "crates/core/src/db_contract.rs": "mod principal;\nmod pairwise_id;\n" + contract_extra,
            PID_FILE: pid, VALUE_FILE: value,
        }
        t.update(extra or {})
        return scan_tree(members or ["crates/core"], t, ("core",), ("stub",))

    def rules(**kw):
        r = tree(**kw)
        return ["insp"] if r["err"] else sorted({x.split()[0] for x in r["viol"]})

    wrap = "pub struct W { p: PrincipalId }\n"
    pos = {
        "direct": ("pub fn f() -> PrincipalId { g() }", ["P1"]),
        "option": ("pub fn f() -> Option<&'static PrincipalId> { None }", ["P1"]),
        "result": ("pub async fn f() -> Result<Vec<(u8, PrincipalId)>, E> { g() }", ["P1"]),
        "future": ("pub fn f() -> impl Future<Output = Option<PrincipalId>> + Send { g() }", ["P1"]),
        "self": ("pub struct W { p: PrincipalId }\nimpl W { pub const fn f() -> Self { g() } }", ["P1"]),
        "wrapped": (wrap + "pub fn f() -> W { g() }", ["P1"]),
        "wrapped-twice": (wrap + "pub enum V { A(W) }\npub fn f() -> Box<V> { g() }", ["P1", "P2"]),
        "alias": ("type A = PrincipalId;\npub fn f() -> A { g() }", ["P1"]),
        "use-as": ("use crate::db_contract::PrincipalId as Who;\npub fn f() -> Who { g() }", ["P1"]),
        "trait": ("pub trait T { fn f(&self) -> PrincipalId; }", ["P1"]),
        "trait-impl": ("impl T for U { fn f(&self) -> PrincipalId { g() } }", ["P1"]),
        "where": ("pub fn f<G>(g: G) -> PrincipalId where G: Fn() -> u8 { h() }", ["P1"]),
        "private-mod": ("mod inner { pub fn f() -> super::PrincipalId { g() } }", ["P1"]),
        "pub-field": ("pub struct W { pub p: PrincipalId }", ["P2"]),
        "tuple-field": ("pub struct W(pub Option<PrincipalId>);", ["P2"]),
        "variant": ("pub enum V { A { p: PrincipalId }, B = 1 }", ["P2"]),
        "pub-type": ("pub type A = Vec<PrincipalId>;", ["P2"]),
        "assoc-type": ("impl Iterator for U { type Item = PrincipalId; }", ["P2"]),
        "const": ("pub const C: Option<PrincipalId> = None;", ["P2"]),
        "static": ("pub static C: [Option<PrincipalId>; 1] = [None];", ["P2"]),
        "display": ("impl fmt::Display for PrincipalId { fn fmt(&self) -> u8 { 0 } }", ["P3"]),
        "serialize": ("impl serde::Serialize for db_contract::PrincipalId {}", ["P3"]),
        "deref": ("impl Deref for PrincipalId { type Target = [u8]; }", ["P3"]),
        "as-ref": ("impl<'a> AsRef<[u8]> for &'a PrincipalId {}", ["P3"]),
        "from": ("impl From<PrincipalId> for String { fn from(p: PrincipalId) -> Self { g() } }", ["P3"]),
        "debug-in-dyn": ("impl AsRef<dyn fmt::Debug> for PrincipalId {}", ["P3"]),
        "debug-in-path-arg": ("impl PartialEq<x::Debug> for PrincipalId {}", ["P3"]),
        "debug-as-arg": ("impl Borrow<Debug> for PrincipalId {}", ["P3"]),
        "debug-in-parens": ("impl Fn(Debug) for PrincipalId {}", ["P3"]),
        "debug-as-return": ("impl FnOnce() -> Debug for PrincipalId {}", ["P3"]),
        "nested-impl": ("fn f() { impl fmt::Display for PrincipalId {} }", ["P3"]),
        "new-pub-fn": ("impl PrincipalId { pub fn to_text(&self) -> String { g() } }", ["P3"]),
        "default-struct": ("pub struct W<T = PrincipalId> { pub t: T }\npub fn f() -> W { g() }", ["P1"]),
        "default-enum": ("pub enum V<T = Option<PrincipalId>> { A(T) }\npub struct H { pub v: V }", ["P2"]),
        "default-union": ("pub union W<T: Copy = PrincipalId> { t: T }\npub fn f() -> W { g() }", ["P1"]),
        "default-alias": ("type A<T = PrincipalId> = Vec<T>;\npub fn f() -> A { g() }", ["P1"]),
        "default-trait": ("pub trait T<U = PrincipalId> {}\npub fn f() -> Box<dyn T> { g() }", ["P1"]),
        "default-later": ("pub struct W<'a, A: Iterator<Item = u8> = X, const N: usize = 1, T: Fn() -> u8 = PrincipalId>"
                          "(&'a T, A);\npub fn f() -> W<'static> { g() }", ["P1"]),
        "default-wrapped": (wrap + "pub struct V<T = W>(T);\npub fn f() -> V { g() }", ["P1"]),
        "assoc-default": ("pub trait T { type Out = PrincipalId; }", ["P2"]),
        "inherent-static": ("impl PrincipalId { pub static X: u8 = 0; }", ["P3"]),
        "value-wrapped": ("pub struct W { s: PairwiseSub }\npub fn f() -> Option<W> { None }", ["S1"]),
        "value-direct": ("pub fn f() -> ObtainedSid { g() }", ["S1"]),
    }
    for name, (src, want) in pos.items():
        if rules(other=src) != want:
            bad.append("positive " + name)
    for name, pid in (
        ("inherent-const", GOOD_PID + "impl PrincipalId { pub const RAW: fn(&PrincipalId) -> &[u8] = |p| &p.0; }"),
        ("crate-field", GOOD_PID.replace("PrincipalId(Vec<u8>)", "PrincipalId(pub(crate) Vec<u8>)")),
        ("derive", GOOD_PID.replace("Eq, Hash", "Eq, Hash, Serialize")),
        ("open-field", GOOD_PID.replace("PrincipalId(Vec<u8>)", "PrincipalId(pub Vec<u8>)")),
        ("cfg-attr", GOOD_PID.replace("#[derive", "#[cfg_attr(feature = \"s\", derive(Serialize))]\n#[derive")),
    ):
        if rules(pid=pid) != ["P3"]:
            bad.append("positive " + name)
    neg = {
        "comment": "// pub fn f() -> PrincipalId\n/* pub type A = PrincipalId; */",
        "string": 'pub const S: &str = "-> PrincipalId";',
        "pub-crate": "pub(crate) fn f() -> PrincipalId { g() }\npub(super) struct W { pub p: PrincipalId }",
        "private": "fn f() -> PrincipalId { g() }\nstruct W { pub p: PrincipalId }\nimpl W { fn g() -> Self { h() } }",
        "cfg-test": "#[cfg(test)]\nmod t { pub fn f() -> PrincipalId { g() } }",
        "params-only": "pub fn f(p: &PrincipalId) -> bool { true }\npub trait T { fn g(&self, p: PrincipalId); }",
        "private-field": "pub struct W { p: PrincipalId }\nimpl W { pub fn ok(&self) -> bool { true } }",
        "assoc-self": "pub struct W { p: PrincipalId }\nimpl W { pub fn f() -> Self::Out { g() } }",
        "default-other": "pub struct W<T = String> { pub t: T }\npub fn f() -> W { g() }",
        "bound-only": "pub struct W<T: Iterator<Item = PrincipalId>>(T);\npub fn f() -> W<U> { g() }",
        "const-hidden": "impl PrincipalId { const A: u8 = 0; pub(crate) const B: u8 = 0; }",
        "const-other-type": "impl Other { pub const A: u8 = 0; }",
        "path-macro": "std::thread_local! { static A: u8 = 0 }\n::tokio::task_local! { static B: u8; }\n"
                      "bitflags::bitflags!(struct F: u8 {});",
    }
    for name, src in neg.items():
        if rules(other=src) != []:
            bad.append("negative " + name)
    if rules() != [] or tree()["x1"]["crates/core/src/db_contract/principal.rs"] != 2:
        bad.append("negative boundary")
    if rules(contract_extra="pub fn f() -> PrincipalId { g() }") != []:
        bad.append("negative boundary-getter")
    if rules(other="#[cfg(test)]\nmod t;", extra={"crates/core/src/t.rs": "pub fn f() -> PrincipalId { g() }"}) != []:
        bad.append("negative cfg-test-file")
    for name, kw in (
        ("sentinel-pid", dict(pid="pub struct Other;")),
        ("sentinel-value", dict(value=GOOD_VALUE.replace("trait PairwiseIdStore", "trait Other"))),
        ("unclassified", dict(members=["crates/core", "crates/web"],
                              extra={"crates/web/Cargo.toml": MF, "crates/web/src/lib.rs": ""})),
        ("lost-mod", dict(other="mod gone;")),
        ("unreachable", dict(extra={"crates/core/src/a.rs": ""})),
        ("unterminated", dict(other='const A: &str = "x;')),
        ("include", dict(other='include!("a");')),
        ("unclosed-generics", dict(other="pub fn f() -> Vec<u8 { g() }")),
        ("unknown-item", dict(other="extern \"C\" { fn f(); }")),
        ("path-include", dict(other='::core::include!("a");')),
        ("path-no-bang", dict(other="a::b {}")),
        ("lib-path", dict(extra={"crates/core/Cargo.toml": MF + "[lib]\npath = \"src/lib.rs\"\n"})),
        ("binary-target", dict(extra={"crates/core/src/main.rs": ""})),
        ("not-a-workspace-member", dict(extra={"crates/web/Cargo.toml": MF})),
        ("outside-members", dict(extra={"crates/web/src/lib.rs": ""})),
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
    res = scan_tree(members, texts, sys.argv[4].split(), sys.argv[5].split())
    errors.extend(res["err"])
    for x in res["viol"]:
        print(x)
    for x in errors:
        print("error: %s" % x)
    count = Counter(x.split()[0] for x in res["viol"])
    print("production files=%d violations: %s cannot-inspect=%d"
          % (res["files"], " ".join("%s=%d" % (r, count[r]) for r in ("P1", "P2", "P3", "S1")), len(errors)))
    print("P types(%d): %s" % (len(res["pid"]), " ".join(sorted(res["pid"]))))
    print("M types(%d): %s" % (len(res["val"]), " ".join(sorted(res["val"]))))
    print("X1 boundary exits of PrincipalId (informational)=%d" % sum(res["x1"].values()))
    for f in sorted(res["x1"]):
        print("X1 %s=%d" % (f, res["x1"][f]))
    print("X2 public trait fns outside the boundary taking a P type (informational)=%d" % res["x2"])
    print("X3 test-only members (informational): %s unreadable=%d"
          % (" ".join("%s=%d" % (r, res["x3"][r]) for r in ("P1", "P2", "S1")), res["x3_unread"]))
    sys.exit(2 if errors else (1 if res["viol"] else 0))


if __name__ == "__main__":
    main()
PY
}

# 関数名は借りた check-core-calls.sh の main と分ける。
principal_exits_main() {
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
  write_exits
  local rc=0 line out
  out="$(python3 -I "${WORK}/exits.py" selftest)" || rc=$?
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
  out="$(python3 -I "${WORK}/exits.py" scan "${ROOT_DIR}" "${WORK}/files.lst" "${PROD_DIRS[*]}" "${TEST_ONLY_DIRS[*]}")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do if [ -n "${line}" ]; then log "${line}"; fi; done
  case "${rc}" in
    0) log "ok: no public return of the internal principal ID was found (heuristic; CLM-42)" ;;
    1) log "FAIL: the internal principal ID may be exposed by a public API (CLM-42)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  principal_exits_main "$@"
fi
