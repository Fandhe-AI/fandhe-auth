#!/usr/bin/env bash
# 内部の本人 ID と保存した sub・sid が、公開 API・ログ・イベント・エラーから出ないことを走査する（TASK-791・CLM-42。関連 CLM-5・AAUD-42）。
# 規則: P0 番兵（欠けは 2）/ P1・P2・P3・S1 公開 API の戻り値・欄 / P4・S2 包む型の表示・書き出し / L1 ログ / D1 値の型の書式 / V1 イベント / E1 エラー / X1〜X5 参考。
# 契約の本文（規則・境界・限界）: docs/rules/makefile/pid-exits-contract.md。呼び出し元: make pid-exits と scripts/check.sh（make check）。
# 規則 ID・名前・境界は〔提案〕（決めるのは人。ACPT-7）。引数・環境変数・除外の口は作らない（DPOL-30〜32）。
# 型の名前による発見的な走査で、人のレビュー（TASK-83）の代わりにならず、CLM-42・AAUD-42 を確定にしない。
# 出力は規則 ID・相対パス:行・識別子・件数だけ（ソースの行の中身・絶対パスは出さない）。毎回、先に自己試験を流す。
# 字句の部品は check-core-calls.sh の judge.py を借りる。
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
EVENT_FILE = "crates/core/src/auth_event_sink.rs"
# P0 の番兵。改名・移動で走査が空振りしないためのもの。
SENTINELS = ((PID_FILE, "struct", PID),) + tuple((VALUE_FILE, "struct", n) for n in VALUE_SEEDS) + (
    (VALUE_FILE, "trait", "PairwiseIdStore"), (EVENT_FILE, "enum", "AuthEvent"), (EVENT_FILE, "trait", "AuthEventSink"))
# 境界（保存の契約の口）。check-audit-ids.sh の境界と同じにする。
BOUNDARY_FILES = ("crates/core/src/db_contract.rs", "crates/db-tests/src/contract.rs")
BOUNDARY_DIRS = ("crates/core/src/db_contract/", "crates/db-tests/src/contract/")
PID_DERIVES = {"Clone", "PartialEq", "Eq", "Hash"}
PID_ATTRS = {"derive", "doc", "must_use"}
PID_FNS = {"new", "as_bytes"}
TEST_DIRS = ("tests/", "benches/", "examples/")
OPEN, CLOSE = "([{", ")]}"
# 保存した値そのものの型（書式で外へ出ないことを D1 で見る）。
STORED = ("PairwiseSub", "PairwiseSid")
# 表示・書き出し・中身の借用と取り出しの trait と derive（P4・S2）。型引数や Target は問わない。From・Into は行き先も見る。
OUT_TRAITS = {"Display", "LowerHex", "UpperHex", "Octal", "Binary", "LowerExp", "UpperExp", "Pointer", "ToString", "Serialize",
              "Deref", "DerefMut", "AsRef", "AsMut", "Borrow", "BorrowMut"}
OUT_DERIVES = {"Display", "LowerHex", "UpperHex", "Octal", "Binary", "LowerExp", "UpperExp", "Pointer", "Serialize", "Error",
                "Deref", "DerefMut", "AsRef", "AsMut", "Into", "TryInto"}
FROMS, INTOS = {"From", "TryFrom"}, {"Into", "TryInto"}
LOG_MACROS = {"print", "println", "eprint", "eprintln", "dbg", "trace", "debug", "info", "warn", "error", "event",
              "log", "span"}
MSG_MACROS = {"panic", "assert", "assert_eq", "assert_ne", "debug_assert", "debug_assert_eq", "debug_assert_ne",
              "unreachable", "todo", "unimplemented", "format"}
CAPTURE = re.compile(r"\{([^\W\d]\w*)(?=\s*[:}])")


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


def ret_ids(t, i, end, self_ids, core=False):
    """戻り値・欄の型の識別子。`Self`（後ろに `::` が無いもの）は impl の型に読み替える。
    core=True はパスの区切り（後ろに `::` があるもの）と `mut` を除く。"""
    out = []
    for j in range(i, end):
        if t[j][0] != "id":
            continue
        path = isp(t, j + 1, ":") and isp(t, j + 2, ":")
        if core and (path or t[j][1] == "mut"):
            continue
        if t[j][1] == "Self" and self_ids is not None and not path:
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


def fields(t, i, end, named, sink, prefix=""):
    """欄の並びを [(可視性, 名前, 型の識別子, 行)] にする。欄の属性は sink に (行, 名前, 中身) で足す。"""
    out = []
    for a, b in split_commas(t, i, end):
        atts, a = attrs(t, a, b)
        vis, a = visibility(t, a)
        if a >= b:
            raise Insp("field-form")
        line, name = t[a][2], str(len(out))
        if named:
            if not (isid(t, a) and isp(t, a + 1, ":")):
                raise Insp("field-form")
            name, a = t[a][1], a + 2
        sink.extend((line, prefix + name, vals) for vals in atts)
        out.append((vis, name, ids(t, a, b), line))
    return out


def variants(t, i, end, sink):
    out = []
    for a, b in split_commas(t, i, end):
        atts, a = attrs(t, a, b)
        if a == b:
            continue
        if not isid(t, a):
            raise Insp("variant-form")
        name, line = t[a][1], t[a][2]
        sink.extend((line, name, vals) for vals in atts)
        if isp(t, a + 1, "("):
            fs = fields(t, a + 2, close(t, a + 1), False, sink, name + ".")
        elif isp(t, a + 1, "{"):
            fs = fields(t, a + 2, close(t, a + 1), True, sink, name + ".")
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
            params, ret, core, k = ids(t, j + 1, pend), [], [], pend + 1
            if isp(t, k, "-") and isp(t, k + 1, ">"):
                e = until(t, k + 2, end, "{;", where=True)
                ret, core = ret_ids(t, k + 2, e, ctx["self_ids"]), ret_ids(t, k + 2, e, ctx["self_ids"], True)
                k = e
            while k < end and not (isp(t, k, "{") or isp(t, k, ";")):
                if not isid(t, k, "where") and k == pend + 1:
                    raise Insp("fn-form")
                k = until(t, k + 1, end, "{;")
            if k >= end:
                raise Insp("fn-form")
            public = vis == "pub" or (kind == "trait" and ctx["pubtrait"]) or (kind == "impl" and ctx["trait"] is not None)
            out["fns"].append(dict(
                line=line, name=name, ret=ret, core=core, params=params, public=public, kind=kind,
                owner=ctx["self_name"], trait=ctx["trait"], vis=vis))
            i = close(t, k) + 1 if isp(t, k, "{") else k + 1
        elif word in ("struct", "enum") or (word == "union" and isid(t, i + 1)):
            if not isid(t, i + 1):
                raise Insp("type-form")
            name, j = t[i + 1][1], i + 2
            j = generics(t, j, name, out)
            fs, field_attrs = [], []
            if isid(t, j, "where"):
                j = until(t, j + 1, end, "{;")
            if isp(t, j, "("):
                if word != "struct":
                    raise Insp("type-form")
                pend = close(t, j)
                fs = fields(t, j + 1, pend, False, field_attrs)
                j = until(t, pend + 1, end, ";")
                i = j + 1
            elif isp(t, j, "{"):
                bend = close(t, j)
                fs = (variants(t, j + 1, bend, field_attrs) if word == "enum"
                      else fields(t, j + 1, bend, True, field_attrs))
                i = bend + 1
            elif not isp(t, j, ";"):
                raise Insp("type-form")
            else:
                i = j + 1
            out["types"].append(dict(line=line, kind=word, name=name, vis=vis, fields=fs, attrs=atts,
                                      field_attrs=field_attrs))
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


# ---- ログ・イベント・エラー用の抽出（fn の本体も見るので、位置によらず語の並びから拾う） ----
def refs(t, i, end):
    """[i, end) の (識別子と書式文字列の取り込み名, `.名前(` で呼ぶ名前)。"""
    names, calls = set(), set()
    for j in range(i, end):
        if t[j][0] == "id":
            names.add(t[j][1])
            if isp(t, j - 1, ".") and isp(t, j + 1, "("):
                calls.add(t[j][1])
        elif t[j][0] == "str":
            names.update(CAPTURE.findall(t[j][1].replace("{{", "")))
    return names, calls


def item_impls(t):
    """項目の `impl`（型の位置の `impl Trait` は除く）の本体の範囲・型の識別子・trait 名。"""
    out = []
    for i in range(len(t)):
        if not isid(t, i, "impl"):
            continue
        if not (i == 0 or (t[i - 1][0] == "p" and t[i - 1][1] in "{};]")
                or isid(t, i - 1, "unsafe") or isid(t, i - 1, "default")):
            continue
        j = i + 1
        if isp(t, j, "<"):
            j = angle(t, j) + 1
        body = until(t, j, len(t), "{")
        if not isp(t, body, "{"):
            raise Insp("impl-form")
        head, at, k = body, None, j
        while k < body:
            if isp(t, k, "<"):
                k = angle(t, k)
            elif t[k][0] == "p" and t[k][1] in OPEN:
                k = close(t, k)
            elif isid(t, k, "where"):
                head = k
                break
            elif isid(t, k, "for") and not isp(t, k + 1, "<"):
                at = k
            k += 1
        path = ids(t, j, until(t, j, at, "<(")) if at is not None else []
        out.append(dict(start=body, end=close(t, body), line=t[i][2], trait=path[-1] if path else None,
                        self_ids=ids(t, j if at is None else at + 1, head)))
    return out


def innermost(ranges, pos):
    found = None
    for r in ranges:
        if r["start"] < pos < r["end"] and (found is None or r["start"] > found["start"]):
            found = r
    return found


def lone_colon(t, i, end):
    """[i, end) の括弧の外の単独の `:` の位置。無ければ None（構造体パターンの中の `:` を型注記と取らない）。"""
    k = i
    while k < end:
        if t[k][0] == "p" and t[k][1] in OPEN:
            k = close(t, k)
        elif isp(t, k, ":") and not isp(t, k - 1, ":") and not isp(t, k + 1, ":"):
            return k
        k += 1
    return None


def lets(t, i, end):
    """本体の `let` を (束縛の名前, 型注記と右辺の識別子, 右辺で呼ぶ名前) にする。"""
    out = []
    for j in range(i, end):
        if not isid(t, j, "let"):
            continue
        eq = until(t, j + 1, end, "=;")
        if not isp(t, eq, "="):
            continue
        found = lone_colon(t, j + 1, eq)
        colon = eq if found is None else found
        # `if let`・`while let` の右辺は本体の `{` の手前まで。
        head = isid(t, j - 1, "if") or isid(t, j - 1, "while") or isp(t, j - 1, "&")
        k = eq + 1
        while k < end and not (t[k][0] == "p" and (t[k][1] in ";)]}" or (head and t[k][1] == "{"))):
            k = close(t, k) + 1 if t[k][0] == "p" and t[k][1] in OPEN else k + 1
        bound = {x for x in ids(t, j + 1, colon) if x not in ("mut", "ref") and not x[0].isupper()}
        names, calls = refs(t, eq + 1, k)
        out.append((bound, names | set(ids(t, colon, eq)), calls))
    return out


def fn_scopes(t, impls):
    """本体を持つ `fn`（入れ子も）の範囲・引数・`let`・`self` の型の識別子。"""
    out = []
    for i in range(len(t)):
        if not (isid(t, i, "fn") and isid(t, i + 1)):
            continue
        j = i + 2
        if isp(t, j, "<"):
            j = angle(t, j) + 1
        if not isp(t, j, "("):
            continue
        pend = close(t, j)
        body = until(t, pend + 1, len(t), "{;")
        if not isp(t, body, "{"):
            continue
        params, receiver, impl = [], False, innermost(impls, i)
        for a, b in split_commas(t, j + 1, pend):
            colon = lone_colon(t, a, b)
            if colon is None:
                receiver = receiver or "self" in ids(t, a, b)
                continue
            params.append(({x for x in ids(t, a, colon) if x not in ("mut", "ref") and not x[0].isupper()},
                            set(ret_ids(t, colon + 1, b, impl["self_ids"] if impl else None))))
        end = close(t, body)
        out.append(dict(start=body, end=end, params=params, lets=lets(t, body + 1, end),
                        self_ids=set(impl["self_ids"]) if impl and receiver else set()))
    return out


def macro_calls(t, scopes):
    """マクロの呼び出しと `Err(…)` の (名前, 行, 引数の識別子, 呼ぶ名前, 囲む fn の番号)。"""
    out = []
    for i in range(len(t)):
        if t[i][0] != "id":
            continue
        if isp(t, i + 1, "!") and i + 2 < len(t) and t[i + 2][0] == "p" and t[i + 2][1] in OPEN:
            name, at = t[i][1], i + 2
        elif t[i][1] == "Err" and isp(t, i + 1, "("):
            name, at = "Err", i + 1
        else:
            continue
        inner = innermost(scopes, i)
        names, calls = refs(t, at + 1, close(t, at))
        out.append(dict(name=name, line=t[i][2], ids=names, calls=calls,
                        scope=None if inner is None else scopes.index(inner)))
    return out


def log_aliases(t):
    """`use tracing::info as x` のような、ログ系マクロの別名。"""
    out = set()
    for i in range(len(t)):
        if isid(t, i, "use") and not isp(t, i + 1, "<"):
            out.update(a for p, a, glob, _ in judge.parse_use(t, i + 1)[0]
                        if not glob and p[0] in ("tracing", "log") and a != p[-1])
    return out


def result_errors(t, impls):
    """`Result<_, E>` の E の位置の (行, 識別子)。引数が 1 つの別名は対象外。"""
    out = []
    for i in range(len(t)):
        if not isid(t, i, "Result"):
            continue
        j = i + 3 if isp(t, i + 1, ":") and isp(t, i + 2, ":") else i + 1
        if not isp(t, j, "<"):
            continue
        parts = split_commas(t, j + 1, angle(t, j))
        if len(parts) == 2:
            impl = innermost(impls, i)
            out.append((t[i][2], ret_ids(t, parts[1][0], parts[1][1], impl["self_ids"] if impl else None)))
    return out


def debug_self(t, impls, scopes):
    """`Debug` の実装の `fn` の本体に `self` が現れる (行, 型の識別子)。"""
    out = []
    for r in impls:
        if r["trait"] != "Debug":
            continue
        for f in scopes:
            if r["start"] < f["start"] < r["end"] and "self" in refs(t, f["start"], f["end"])[0]:
                out.append((r["line"], r["self_ids"]))
                break
    return out


def every_definition(t, impls):
    """`fn` の本体や `const` の式の中の型・型の別名・`use` を拾う（型の集合と P4・S2 に効く。直下と `mod` の中は `walk` が読む）。
    マクロの中は見ない。`impl`・`trait` の直下の `type` は関連型なので別名にしない。"""
    out = dict(fns=[], types=[], aliases=[], values=[], traits=[], impls=[], defaults=[])
    ctx = dict(kind="mod", pubtrait=False, self_ids=None, self_name=None, trait=None)
    assoc = {r["start"] for r in impls}
    assoc.update(until(t, i + 2, len(t), "{") for i in range(len(t)) if isid(t, i, "trait") and isid(t, i + 1))
    stack, block, start, skip, n = [], 0, None, 0, len(t)
    for i in range(n):
        if i < skip:
            continue
        kind, word = t[i][0], t[i][1]
        if kind == "p":
            if word == "#" and (isp(t, i + 1, "[") or isp(t, i + 1, "!")):
                skip = judge.attr_end(t, i)[0]
                start = i if start is None else start
                continue
            if word == "{":
                is_mod = isid(t, i - 2, "mod")
                stack.append((i, is_mod))
                block += not is_mod
            elif word == "}" and stack:
                block -= not stack.pop()[1]
        elif kind == "id":
            if word == "pub":
                skip = visibility(t, i)[1]
                start = i if start is None else start
                continue
            if isp(t, i + 1, "!") and word not in ("return", "if", "while", "match", "in", "else", "break"):
                j = i + 3 if isid(t, i + 2) else i + 2
                if j < n and t[j][0] == "p" and t[j][1] in OPEN:
                    skip, start = close(t, j) + 1, None
                    continue
            if block and word in ("struct", "enum", "union", "type", "use") and len(t[i]) == 3:
                at = i if start is None else start
                if word in ("struct", "enum") or (word == "union" and isid(t, i + 1)
                                                  and (isp(t, i + 2, "{") or isp(t, i + 2, "<")
                                                        or isid(t, i + 2, "where"))):
                    end = until(t, i + 2, n, "{;")
                    walk(t, at, close(t, end) + 1 if isp(t, end, "{") else end + 1, ctx, out)
                elif word == "type" and isid(t, i + 1) and stack[-1][0] not in assoc:
                    walk(t, at, until(t, i + 2, n, ";") + 1, ctx, out)
                elif word == "use" and not isp(t, i + 1, "<"):
                    walk(t, at, judge.parse_use(t, i + 1)[1], ctx, out)
        start = None
    return out


def parse_file(toks):
    out = dict(fns=[], types=[], aliases=[], values=[], traits=[], impls=[], defaults=[])
    walk(toks, 0, len(toks), dict(kind="mod", pubtrait=False, self_ids=None, self_name=None, trait=None), out)
    out["impls"] = impl_headers(toks)
    impls = item_impls(toks)
    every = every_definition(toks, impls)
    out["every_types"] = every["types"]
    out["aliases"] += every["aliases"]
    out["defaults"] += every["defaults"]
    out["scopes"] = fn_scopes(toks, impls)
    out["macros"] = macro_calls(toks, out["scopes"])
    out["log_aliases"] = log_aliases(toks)
    out["errors"] = result_errors(toks, impls)
    out["debug_self"] = debug_self(toks, impls, out["scopes"])
    return out


# ---- 型の集合と規則 ----
def closure(seeds, parsed):
    """seeds の名前を欄・別名の先・総称引数の既定値に含む型を、増えなくなるまで足す。"""
    found = set(seeds)
    while True:
        add = set()
        for items in parsed.values():
            add.update(d["name"] for d in items["types"] + items["every_types"]
                        if any(found.intersection(f[2]) for f in d["fields"]))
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
            viol.extend(opaque_breaks("P3", rel, d))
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


def opaque_breaks(rule, rel, d):
    """型の定義が不透明でなくなる形（可視性を付けた欄・許していない属性と derive）。"""
    where = "%s %s:%d" % (rule, rel, d["line"])
    out = ["%s pub-field %s.%s" % (where, d["name"], f[1]) for f in d["fields"] if f[0]]
    for vals in d["attrs"]:
        head = vals[0] if vals else "?"
        if head not in PID_ATTRS:
            out.append("%s attribute %s" % (where, head))
        elif head == "derive":
            out.extend("%s derive %s" % (where, x) for x in vals[1:]
                        if re.fullmatch(r"\w+", x) and x not in PID_DERIVES)
    return out


def value_methods(parsed, roots):
    """`self` を受け、本人 ID か保存した値（と `Option`）だけを返す fn の名前。"""
    return {f["name"] for items in parsed.values() for f in items["fns"]
            if "self" in f["params"] and roots.intersection(f["core"]) and set(f["core"]) <= roots | {"Option"}}


def tainted(scope, types, methods):
    """fn の中で本人 ID か保存した値を持つ束縛の名前。`let` を増えなくなるまでたどる。"""
    found = set()
    for names, type_ids in scope["params"]:
        if types & type_ids:
            found |= names
    if types & scope["self_ids"]:
        found.add("self")
    while True:
        add = set()
        for bound, names, calls in scope["lets"]:
            if names & (found | types) or calls & methods:
                add |= bound
        if add <= found:
            return found
        found |= add


def judge_logs(parsed, types, methods):
    """L1。戻り値は (違反, 参考 X4 = ログ系マクロの総数)。"""
    viol, total = [], 0
    alias = set().union(*(items["log_aliases"] for items in parsed.values())) if parsed else set()
    for rel, items in sorted(parsed.items()):
        for m in items["macros"]:
            if not (m["name"] in LOG_MACROS or m["name"].endswith("_span") or m["name"] in alias):
                continue
            total += 1
            bound = set() if m["scope"] is None else tainted(items["scopes"][m["scope"]], types, methods)
            hit = sorted(m["ids"] & (types | bound)) or sorted(m["calls"] & methods)
            if hit:
                viol.append("L1 %s:%d %s! (%s)" % (rel, m["line"], m["name"], hit[0]))
    return viol, total


def judge_values(parsed, aliases):
    """D1。保存した値の型の形、保存した値とそれを持つ起点の型の実装、本人 ID を含めた `Debug` の中身。"""
    viol = []
    for rel, items in sorted(parsed.items()):
        for d in items["types"]:
            if d["name"] in STORED:
                viol.extend(opaque_breaks("D1", rel, d))
        for _, self_ids, line, trait_name in items["impls"]:
            name = first(self_ids, VALUE_SEEDS)
            if name and trait_name != "Debug":
                viol.append("D1 %s:%d impl %s for %s" % (rel, line, trait_name, name))
        for line, self_ids in items["debug_self"]:
            name = first(self_ids, aliases.union(VALUE_SEEDS))
            if name:
                viol.append("D1 %s:%d debug-reads-self %s" % (rel, line, name))
    return viol


def renamed(parsed, names):
    """names に、別名（`use … as x`・型の別名）を増えなくなるまで足す。"""
    found = set(names)
    while True:
        add = {n for items in parsed.values() for n, target in items["aliases"] if target and target[-1] in found}
        if add <= found:
            return found
        found |= add


def surely_holding(parsed, seeds, seed_file):
    """同じ名前の定義（型と別名。本体の中も）が全部、起点かこの集合の名前を持つ名前。`From`・`Into` の除外はこれだけに掛ける。"""
    defs = {}
    for rel, items in parsed.items():
        for d in items["types"]:
            ids = None if rel == seed_file and d["name"] in seeds else {x for f in d["fields"] for x in f[2]}
            defs.setdefault(d["name"], []).append(ids)
        for d in items["every_types"]:
            defs.setdefault(d["name"], []).append({x for f in d["fields"] for x in f[2]})
        for name, target in items["aliases"]:
            defs.setdefault(name, []).append(set(target))
    sure = set()
    while True:
        add = {n for n, found in defs.items() if all(x is None or x & sure for x in found)}
        if add <= sure:
            return sure
        sure |= add


def judge_wrappers(parsed, rule, types, own_impls, own_derives, own_sources, sure):
    """P4・S2。包む型が表示・書き出し・取り出しのできる形。own_* は別の規則（P3・D1）が見る型で、二重に数えない。"""
    viol = []
    traits, derives = renamed(parsed, OUT_TRAITS), renamed(parsed, OUT_DERIVES)
    froms, intos = renamed(parsed, FROMS), renamed(parsed, INTOS)
    impl_types, def_types, sources = types - own_impls, types - own_derives, types - own_sources
    for rel, items in sorted(parsed.items()):
        for k, d in enumerate(items["types"] + items["every_types"]):
            if d["name"] not in types:
                continue
            where = "%s %s:%d" % (rule, rel, d["line"])
            # P3・D1 は本体の中の型を見ないので、除外は直下の型だけに掛ける。
            derived = k >= len(items["types"]) or d["name"] in def_types
            for vals in d["attrs"]:
                if derived and "derive" in vals:
                    viol.extend("%s derive %s for %s" % (where, x, d["name"])
                                for x in vals[vals.index("derive") + 1:] if x in derives)
            for line, label, vals in d["field_attrs"]:
                if "serde" in vals and any(x in ("with", "serialize_with") and vals[k + 1:k + 2] == ["="]
                                            for k, x in enumerate(vals)):
                    viol.append("%s %s:%d serde-with %s.%s" % (rule, rel, line, d["name"], label))
        for trait, self_ids, line, trait_name in items["impls"]:
            where = "%s %s:%d" % (rule, rel, line)
            name = first(self_ids, impl_types)
            args = trait[trait.index(trait_name) + 1:] if trait_name in trait else trait
            if name and trait_name in traits:
                viol.append("%s impl %s for %s" % (where, trait_name, name))
            elif name and trait_name in intos and not first(args, sure):
                viol.append("%s impl %s for %s" % (where, trait_name, name))
            elif trait_name in froms:
                # 元の側を除くのは、P3 が実際に当てる綴り（`From`・`TryFrom`）のときだけ。
                hit = first(args, sources if any(x in FROMS for x in trait) else types)
                if hit and not first(self_ids, sure):
                    viol.append("%s impl %s<%s>" % (where, trait_name, hit))
    return viol


def judge_events(parsed, types):
    """V1。`AuthEvent` の欄と、送出の口（`…Sink`・`…NoticePort` の trait）の引数。"""
    viol = []
    for rel, items in sorted(parsed.items()):
        for d in items["types"]:
            if d["name"] == "AuthEvent" and d["kind"] == "enum":
                for _, name, type_ids, line in d["fields"]:
                    hit = first(type_ids, types)
                    if hit:
                        viol.append("V1 %s:%d AuthEvent::%s (%s)" % (rel, line, name, hit))
        for f in items["fns"]:
            if f["kind"] == "trait" and f["owner"].endswith(("Sink", "NoticePort")):
                hit = first(f["params"], types)
                if hit:
                    viol.append("V1 %s:%d %s::%s (%s)" % (rel, f["line"], f["owner"], f["name"], hit))
    return viol


def judge_errors(parsed, types):
    """E1。エラーの型（`Result` の E の位置と `impl Error for`）が本人 ID か保存した値を持つ形。"""
    viol = []
    for rel, items in sorted(parsed.items()):
        for line, type_ids in items["errors"]:
            hit = first(type_ids, types)
            if hit:
                viol.append("E1 %s:%d Result-error (%s)" % (rel, line, hit))
        for _, self_ids, line, trait_name in items["impls"]:
            hit = first(self_ids, types)
            if hit and trait_name == "Error":
                viol.append("E1 %s:%d impl Error (%s)" % (rel, line, hit))
    return viol


def count_messages(parsed, roots, methods):
    """X5。メッセージを作るマクロと `Err(…)` に、値の引数名か値を返す呼び出しが直接現れる件数。"""
    total = 0
    for items in parsed.values():
        for m in items["macros"]:
            if m["name"] in MSG_MACROS or m["name"] == "Err":
                names = set()
                if m["scope"] is not None:
                    for bound, type_ids in items["scopes"][m["scope"]]["params"]:
                        if roots & type_ids:
                            names |= bound
                total += bool(m["ids"] & names or m["calls"] & methods)
    return total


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
    res = dict(viol=[], err=[], x1=Counter(), x2=0, x3=Counter(), x3_unread=0, x4=0, x5=0, pid=set(), val=set(),
                files=0)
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
    aliases = pid_aliases(parsed)
    res["viol"], res["x1"], res["x2"] = judge_rules(parsed, res["pid"], res["val"], aliases)
    roots = aliases.union(VALUE_SEEDS)
    types = res["pid"] | res["val"] | roots
    methods = value_methods(parsed, roots)
    logs, res["x4"] = judge_logs(parsed, types, methods)
    # `PrincipalId`（と直接の別名）は P3、M の起点は D1 が見る。D1 が derive を見ない Obtained の 2 型は S2 が見る。
    # `From<起点> for String` は self が起点でないので D1 に当たらない。元の側は起点も S2 が見る。
    wrappers = (judge_wrappers(parsed, "P4", res["pid"], aliases, {PID}, aliases,
                                surely_holding(parsed, {PID}, PID_FILE))
                + judge_wrappers(parsed, "S2", res["val"], set(VALUE_SEEDS), set(STORED), set(),
                                  surely_holding(parsed, set(VALUE_SEEDS), VALUE_FILE)))
    for found in (wrappers, logs, judge_values(parsed, aliases), judge_events(parsed, types),
                  judge_errors(parsed, types)):
        res["viol"].extend(found)
    res["x5"] = count_messages(parsed, roots, methods)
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
GOOD_EVENT = """#[non_exhaustive]
pub enum AuthEvent { Rejected {} }
pub trait AuthEventSink { fn record(&self, ev: AuthEvent) -> impl Future<Output = Result<(), SinkError>> + Send; }
"""
MF = "[package]\nname = \"x\"\n"


def selftest():
    bad = []

    def tree(other="", pid=GOOD_PID, value=GOOD_VALUE, extra=None, members=None, contract_extra="", event=GOOD_EVENT):
        t = {
            "crates/core/Cargo.toml": MF,
            "crates/core/src/lib.rs": "mod db_contract;\nmod auth_event_sink;\n" + other, EVENT_FILE: event,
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
        ("bin-target", dict(extra={"crates/core/Cargo.toml": MF + "[[bin]]\nname = \"b\"\npath = \"src/lib.rs\"\n"})),
        ("not-a-workspace-member", dict(extra={"crates/web/Cargo.toml": MF})),
        ("outside-members", dict(extra={"crates/web/src/lib.rs": ""})),
        ("sentinel-event", dict(event=GOOD_EVENT.replace("enum AuthEvent {", "enum Other {"))),
        ("sentinel-sink", dict(event=GOOD_EVENT.replace("trait AuthEventSink", "trait Other"))),
    ):
        if rules(**kw) != ["insp"]:
            bad.append("cannot-inspect " + name)
    bad.extend(selftest_exits(rules))
    bad.extend(selftest_wrappers(rules, tree))
    if tree(other='fn f() { println!("x"); }')["x4"] != 1:
        bad.append("reference x4")
    named = ('fn f(p: &PrincipalId) -> Result<(), E> { Err(E::new(p)) }\n'
              'fn g(h: &Held) { panic!("{:?}", h.principal()); }')
    if tree(other=named)["x5"] != 2:
        bad.append("reference x5")
    return bad


def selftest_exits(rules):
    """L1・D1・V1・E1 の陽性・陰性対照。各経路で本人 ID と保存した値の両方を入れる。"""
    bad = []
    pid, sub = "p: &PrincipalId", "s: &PairwiseSub"
    wrap = "pub(crate) struct W { p: PrincipalId }\n"
    logs = {
        "direct-pid": 'fn f(%s) { println!("{:?}", p); }' % pid,
        "direct-sub": 'fn f(%s) { eprintln!("{}", s.as_str()); }' % sub,
        "capture-pid": 'fn f(%s) { dbg!(0); info!("who {p:?}"); }' % pid,
        "capture-sub": 'fn f(%s) { debug!("{s:?}"); }' % sub,
        # 名前と `}`・`:` の間の空白（escape で書いた形を含む）は rustc が受け付ける。
        "capture-space-pid": 'fn f(%s) { println!("{p }"); }' % pid,
        "capture-space-sub": 'fn f(%s) { debug!("{s :?}"); }' % sub,
        "capture-space-escape": 'fn f(%s) { info!("{p\\t}"); }' % pid,
        "let-pid": 'fn f(%s) { let a = p; let b = a.as_bytes(); print!("{:?}", b); }' % pid,
        "let-sub": 'fn f(%s) { if let Some(v) = Some(s.as_str()) { trace!("{v}"); } }' % sub,
        "let-struct": 'fn f(%s) { let a = H { x: p }; warn!("{:?}", a.x); }' % pid,
        "field-name": 'fn f(%s) { tracing::warn!(who = ?p); }' % pid,
        "method-pid": 'fn f(h: &H) { log::info!("{:?}", h.principal()); }',
        "method-sub": 'fn f(o: &H) { error!("{:?}", o.sub()); }\nstruct O; impl O { fn sub(&self) -> &PairwiseSub { g() } }',
        "self": wrap + 'impl W { fn f(&self) { info!("{:?}", self.p); } }',
        "alias-macro": 'use tracing::info as note;\nfn f(%s) { note!("{p:?}"); }' % pid,
        "span": 'fn f(%s) { let _s = tracing::info_span!("x", s = s.as_str()); }' % sub,
        "type-name": 'fn f() { println!("{:?}", PrincipalId::new(g())); }',
        # 構造体パターンの改名束縛（中の `:` は型注記ではない）。
        "let-pattern-pid": 'fn f(%s) { let H { x: id } = H { x: p }; println!("{id}"); }' % pid,
        "let-pattern-sub": 'fn f(%s) { if let H { y: G { x: v } } = g(s) { trace!("{v}"); } }' % sub,
        "param-pattern-pid": 'fn f(H { x: id }: &PrincipalId) { println!("{id}"); }',
        "param-pattern-sub": 'fn f(H { y: G { x: v, z: _ } }: &PairwiseSub) { debug!("{v}"); }',
    }
    held = "struct O; impl O { fn who(%s) -> %s { g() } }\nfn f(h: &H) { println!(\"{:?}\", h.who()); }"
    logs.update({
        "method-path": held % ("&self", "&crate::db_contract::PrincipalId"),
        "method-mut": held % ("&mut self", "&mut PrincipalId"),
        "self-param": wrap + 'impl W { fn f(o: &Self) { println!("{:?}", o.p) } }',
        "self-typed": wrap + 'impl W { fn f(self: &Self) { println!("{:?}", self.p) } }',
    })
    for name, src in logs.items():
        got = rules(other=src)
        if "L1" not in got or set(got) - {"L1"}:
            bad.append("positive log-" + name)
    if rules(contract_extra='fn f(%s) { println!("{p:?}"); }' % pid) != ["L1"]:
        bad.append("positive log-boundary")
    debug = GOOD_PID.replace('f.write_str("x")', 'f.debug_tuple("P").field(&self.0).finish()')
    value_debug = GOOD_VALUE + ('impl fmt::Debug for %s { fn fmt(&self, f: &mut F) -> fmt::Result '
                                '{ f.write_str(&self.0) } }')
    for name, kw in (
        ("derive-debug", dict(value=GOOD_VALUE.replace("pub struct PairwiseSub", "#[derive(Debug)]\npub struct PairwiseSub"))),
        ("derive-serialize", dict(value=GOOD_VALUE.replace("pub struct PairwiseSid", "#[derive(Serialize)]\npub struct PairwiseSid"))),
        ("display", dict(value=GOOD_VALUE + "impl fmt::Display for PairwiseSub {}")),
        ("open-field", dict(value=GOOD_VALUE.replace("PairwiseSid(String)", "PairwiseSid(pub String)"))),
        ("debug-pid", dict(pid=debug)),
        ("debug-sub", dict(value=value_debug % "PairwiseSub")),
        ("debug-sid", dict(value=value_debug % "PairwiseSid")),
        ("display-obtained-sub", dict(value=GOOD_VALUE + "impl fmt::Display for ObtainedSub { fn fmt(&self, f: &mut F) "
                                      "-> fmt::Result { f.write_str(self.sub.as_str()) } }")),
        ("display-obtained-sid", dict(value=GOOD_VALUE + "impl fmt::Display for ObtainedSid {}")),
        ("debug-obtained-sub", dict(value=value_debug % "ObtainedSub")),
        ("debug-obtained-sid", dict(value=value_debug % "ObtainedSid")),
    ):
        if rules(**kw) != ["D1"]:
            bad.append("positive value-" + name)
    derived = GOOD_VALUE.replace("pub struct Obtained", "#[derive(Debug, Clone, PartialEq, Eq)]\npub struct Obtained")
    if rules(value=derived) != []:
        bad.append("negative value-obtained-derive")
    base = "pub enum AuthEvent { Rejected {} }"
    sink = GOOD_EVENT + "pub(crate) trait ClockNoticePort { fn send(&self, %s); }"
    for name, event in (
        ("variant-pid", GOOD_EVENT.replace(base, "pub enum AuthEvent { Rejected { p: PrincipalId } }")),
        ("variant-sub", GOOD_EVENT.replace(base, "pub enum AuthEvent { Rejected(Option<PairwiseSub>) }")),
        ("variant-wrapped", GOOD_EVENT.replace(base, wrap + "pub enum AuthEvent { Rejected { d: W } }")),
        ("sink-pid", GOOD_EVENT.replace("ev: AuthEvent", "ev: AuthEvent, p: PrincipalId")),
        ("sink-sub", sink % sub),
        ("sink-other", sink % pid),
        ("sink-suffix", GOOD_EVENT + "trait AuditSink { fn put(&self, s: PairwiseSub); }"),
    ):
        if "V1" not in rules(event=event) or set(rules(event=event)) - {"V1", "P1", "P2", "S1"}:
            bad.append("positive event-" + name)
    for name, kw in (
        ("field-pid", dict(other="struct Oops { p: PrincipalId }\nfn f() -> Result<u8, Oops> { g() }")),
        ("field-sub", dict(other="pub(crate) enum Fail { A(PairwiseSub) }\nfn f() -> Result<(), Fail> { g() }")),
        ("direct-sid", dict(other="fn f() -> Result<(), Vec<PairwiseSid>> { g() }")),
        ("boundary", dict(contract_extra="struct Bad(PrincipalId);\nfn f() -> Result<(), Bad> { g() }")),
        ("impl-error-pid", dict(other="struct Lost(PrincipalId);\nimpl std::error::Error for Lost {}")),
        ("impl-error-sub", dict(other="struct Lost(PairwiseSub);\nimpl Error for Lost {}")),
        ("self", dict(other=wrap + "impl W { fn f(self) -> Result<(), Self> { g() } }")),
    ):
        if rules(**kw) != ["E1"]:
            bad.append("positive error-" + name)
    for name, src in {
        "log-plain": 'fn f(%s, n: u8) { info!("ok {n } {{p }}"); println!("PrincipalId p"); }' % pid,
        "log-text": '// println!("{p:?}")\nconst A: &str = "dbg!(p)";',
        "log-cfg-test": '#[cfg(test)]\nmod t { fn f(%s) { println!("{p:?}"); } }' % pid,
        "log-self-other": 'struct N(u8); impl N { fn f(o: &Self) { info!("{:?}", o.0) } }',
        "log-other-fn": 'fn f(%s) {}\nfn g(p: u8) { info!("{p}"); }' % pid,
        "error-ok-side": "fn f() -> Result<ObtainedSub, StoreError> { g() }",
        "sink-audit": "struct AuditEvent2 { p: PrincipalId }\ntrait Ledger { fn append(&self, e: AuditEvent2); }",
        "debug-fixed": "struct H(u8);\nimpl fmt::Debug for H { fn fmt(&self) -> u8 { self.0 } }",
    }.items():
        if rules(other=src) != []:
            bad.append("negative " + name)
    return bad


def selftest_wrappers(rules, tree):
    """P4・S2 の陽性・陰性対照。"""
    bad = []
    wrap = "pub(crate) struct W { p: PrincipalId }\n"
    held = "pub(crate) struct W { s: PairwiseSub }\n"
    field = "pub(crate) struct W { p: PrincipalId, %s n: u8 }"
    pid = {
        "display": wrap + "impl fmt::Display for W { fn fmt(&self) -> u8 { self.p.as_bytes()[0] } }",
        "serialize": wrap + "impl serde::Serialize for W {}",
        "lower-hex": wrap + "impl fmt::LowerHex for W {}",
        "to-string": wrap + "impl ToString for W {}",
        "as-ref": wrap + "impl<'a> AsRef<[u8]> for &'a W {}",
        "borrow": wrap + "impl Borrow<[u8]> for W {}",
        "deref": wrap + "impl Deref for W { type Target = [u8]; }",
        "into": wrap + "impl Into<Vec<u8>> for W {}",
        "try-into": wrap + "impl TryInto<String> for W {}",
        "from": wrap + "impl From<W> for Vec<u8> {}",
        "from-ref": wrap + "impl<'a> From<&'a W> for String {}",
        "try-from": wrap + "impl TryFrom<W> for String {}",
        "twice": wrap + "struct V(W);\nimpl Display for V {}",
        "nested": wrap + "fn f() { impl Display for W {} }",
        "use-as": wrap + "use std::fmt::Display as Show;\nimpl Show for W {}",
        "derive": "#[derive(Clone, serde::Serialize)]\npub(crate) struct W { p: PrincipalId }",
        "derive-cfg-attr": "#[cfg_attr(feature = \"s\", derive(Serialize))]\npub(crate) enum V { A(PrincipalId) }",
        "derive-display": "#[derive(derive_more::Display)]\npub(crate) struct W(PrincipalId);",
        "derive-error": "#[derive(thiserror::Error)]\npub(crate) struct W(PrincipalId);",
        "serialize-with": field % '#[serde(serialize_with = "f")]',
        "with": field % '#[serde(with = "m")]',
        "with-cfg-attr": field % '#[cfg_attr(feature = "s", serde(with = "m"))]',
        "with-variant": 'pub(crate) enum V { #[serde(with = "m")] A(PrincipalId) }',
        "with-variant-field": 'pub(crate) enum V { A { #[serde(serialize_with = "f")] p: PrincipalId } }',
    }
    for name, src in pid.items():
        if rules(other=src) != ["P4"]:
            bad.append("positive wrapper-" + name)
    if rules(contract_extra=wrap + "impl Display for W {}") != ["P4"]:
        bad.append("positive wrapper-boundary")
    for name, src in {
        "display": held + "impl fmt::Display for W {}",
        "serialize": held + "impl Serialize for W {}",
        "deref": held + "impl Deref for W { type Target = [u8]; }",
        "into": held + "impl Into<String> for W {}",
        "from": held + "impl From<W> for String {}",
        "from-seed": "impl From<PairwiseSub> for String {}",
        "derive": "#[derive(Serialize)]\npub(crate) struct W(PairwiseSid);",
        "serialize-with": "pub(crate) struct W { #[serde(serialize_with = \"f\")] s: ObtainedSid }",
    }.items():
        if rules(other=src) != ["S2"]:
            bad.append("positive stored-" + name)
    # 対象の名前は実装の集合とは別に持ち、1 つずつ回す（集合から 1 つ消えても気づくため）。
    lists = (
        ("impl %(x)s for W%(n)d {}", "P4 impl %(x)s for W%(n)d",
          "Display LowerHex UpperHex Octal Binary LowerExp UpperExp Pointer ToString Serialize "
          "Deref DerefMut AsRef AsMut Borrow BorrowMut"),
        ("impl %(x)s<String> for W%(n)d {}", "P4 impl %(x)s for W%(n)d", "Into TryInto"),
        ("impl %(x)s<W%(n)d> for String {}", "P4 impl %(x)s<W%(n)d>", "From TryFrom"),
        ("#[derive(%(x)s)]\nstruct X%(n)d(W%(n)d);", "P4 derive %(x)s for X%(n)d",
          "Display LowerHex UpperHex Octal Binary LowerExp UpperExp Pointer Serialize "
          "Error Deref DerefMut AsRef AsMut Into TryInto"),
    )
    src, want = [], set()
    for form, label, names in lists:
        for x in names.split():
            n = len(want)
            src.append("struct W%d(PrincipalId);\n%s" % (n, form % {"x": x, "n": n}))
            want.add(label % {"x": x, "n": n})
    res = tree(other="\n".join(src))
    if res["err"] or {" ".join([v.split()[0]] + v.split()[2:]) for v in res["viol"]} != want:
        bad.append("positive wrapper-names")
    local = "struct L(PrincipalId); impl Display for L {}"
    for name, src in {
        "fn-body": "fn f() { %s }" % local,
        "const-block": "const _: () = { %s };" % local,
        "method-body": "struct H;\nimpl H { fn f(&self) { %s } }" % local,
        "body-derive": "fn f() { #[derive(Serialize)] struct L(PrincipalId); }",
        "body-field-attr": 'fn f() { struct L { #[serde(with = "m")] p: PrincipalId } }',
        "body-alias": "fn f() { type A = Vec<PrincipalId>; struct L(A); impl Display for L {} }",
        "body-use-as": wrap + "fn f() { use std::fmt::Display as Show; impl Show for W {} }",
        "from-as": "use std::convert::From as F;\nimpl F<PrincipalId> for String {}",
        "try-from-as": "use std::convert::TryFrom as F;\nimpl F<PrincipalId> for String {}",
        "derive-same-name-as-alias": "use crate::db_contract::PrincipalId as Who;\n"
                                      "mod m { #[derive(Serialize)] struct Who(super::PrincipalId); }",
    }.items():
        if rules(other=src) != ["P4"]:
            bad.append("positive wrapper-" + name)
    if rules(other="fn f() { struct L(PairwiseSub); impl Display for L {} }") != ["S2"]:
        bad.append("positive stored-fn-body")
    # 行き先の名前に、本人 ID を持たない定義が 1 つでもあれば除外しない。
    two = "struct Ids(PrincipalId);\nstruct Wq(PrincipalId);\n%s\n"
    for name, other in (("module", "mod m { struct Ids(u8); }"), ("fn-body", "fn f() { struct Ids(u8); }"),
                        ("alias", "mod m { type Ids = u8; }"), ("use-as", "use crate::Plain as Ids;")):
        for form, impl in (("from", "impl From<Wq> for Ids {}"), ("into", "impl Into<Ids> for Wq {}")):
            if rules(other=two % other + impl) != ["P4"]:
                bad.append("positive same-name-%s-%s" % (name, form))
        if rules(other=two % other + "struct V(Ids);\nimpl From<Wq> for V {}") != ["P4"]:
            bad.append("positive same-name-%s-nested" % name)
    stored = ("struct Ids(PairwiseSub);\nmod m { struct Ids(u8); }\nstruct Wq(PairwiseSub);\n"
              "impl From<Wq> for Ids {}")
    if rules(other=stored) != ["S2"]:
        bad.append("positive same-name-stored")
    for name, src in {
        "both-hold": two % "mod m { struct Ids(super::PrincipalId); }" + "impl From<Wq> for Ids {}",
        "into-seed": wrap + "impl Into<PrincipalId> for W {}",
        "into-alias": wrap + "type A = Vec<PrincipalId>;\nimpl Into<A> for W {}",
        "into-stored-seed": "pub(crate) struct W { s: PairwiseSub }\nimpl Into<ObtainedSub> for W {}",
    }.items():
        if rules(other=src) != []:
            bad.append("negative same-name-" + name)
    if rules(other="fn f() { #[derive(Serialize)] struct PrincipalId(u8); }") != ["P4"]:
        bad.append("positive body-derive-seed-name")
    if rules(other="fn f() { #[derive(Serialize)] struct PairwiseSub(u8); }") != ["S2"]:
        bad.append("positive body-derive-stored-name")
    where = "fn f() { union L where u8: Copy { p: PrincipalId }\nimpl Display for L {} }"
    if rules(other=where) != ["P4"]:
        bad.append("positive wrapper-union-where")
    # 起点の扱いは番兵のファイルの直下の起点の定義だけ。他の場所の同名の型と番兵のファイルの他の型は除外しない。
    wq = "struct Wq(PrincipalId);\n"
    if rules(other=wq + "mod m { pub struct PrincipalId(String); }\nimpl Into<m::PrincipalId> for Wq {}") != ["P4"]:
        bad.append("positive seed-name-outside-file")
    stored = "struct Wq(PairwiseSub);\nmod m { pub struct PairwiseSub(String); }\nimpl Into<m::PairwiseSub> for Wq {}"
    if rules(other=stored) != ["S2"]:
        bad.append("positive stored-seed-name-outside-file")
    if rules(pid=GOOD_PID + "struct Plain(String);\n", other=wq + "impl From<Wq> for Plain {}") != ["P4"]:
        bad.append("positive other-type-in-seed-file")
    if rules(other=wq + "fn f() { struct PrincipalId(String); }\nimpl Into<PrincipalId> for Wq {}") != ["P4"]:
        bad.append("positive seed-name-in-fn-body")
    if rules(other="fn f() { struct L<T = PrincipalId>(T); impl Display for L {} }") != ["P4"]:
        bad.append("positive body-generic-default")
    for name, src in {
        "assoc-type": "trait Tr { type Out = PrincipalId; }\nstruct Out;\nimpl Display for Out {}",
        "body-other": "fn f() { struct L(u8); impl Display for L {} }",
    }.items():
        if rules(other=src) != []:
            bad.append("negative wrapper-" + name)
    # 欄の属性は P3・D1 が見ないので、`PrincipalId` と起点の型もここで見る。
    if rules(pid=GOOD_PID.replace("PrincipalId(Vec<u8>)", 'PrincipalId(#[serde(with = "m")] Vec<u8>)')) != ["P4"]:
        bad.append("positive wrapper-own-field")
    if rules(value=GOOD_VALUE.replace("PairwiseSub(String)", 'PairwiseSub(#[serde(with = "m")] String)')) != ["S2"]:
        bad.append("positive stored-own-field")
    # D1 が見ない Obtained の derive と欄の属性。
    for name, value in (
        ("obtained-derive", GOOD_VALUE.replace("pub struct ObtainedSub", "#[derive(Serialize)]\npub struct ObtainedSub")),
        ("obtained-with", GOOD_VALUE.replace("sid: PairwiseSid }", '#[serde(with = "m")] sid: PairwiseSid }')),
    ):
        if rules(value=value) != ["S2"]:
            bad.append("positive stored-" + name)
    for name, src in {
        "debug-redacted": wrap + "impl fmt::Debug for W { fn fmt(&self, f: &mut F) -> R { f.write_str(\"x\") } }",
        "derive-plain": "#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]\npub(crate) struct W(PrincipalId);",
        "params-only": "pub(crate) struct V(u8);\nimpl V { fn f(&self, p: &PrincipalId) {} }\nimpl Display for V {}",
        "other-type": "#[derive(Serialize)]\npub(crate) struct V { #[serde(with = \"m\")] n: u8 }\n"
                      "impl Deref for V { type Target = [u8]; }\nimpl From<V> for String {}",
        "build-wrapper": wrap + "impl From<u8> for W {}",
        "between-wrappers": wrap + "struct V(W);\nimpl From<W> for V {}\nimpl Into<V> for W {}",
        "other-trait": wrap + "impl Drop for W {}\nimpl Clone for W {}",
        "other-serde": field % '#[serde(rename = "with", skip)]',
        "cfg-test": wrap + "#[cfg(test)]\nmod t { impl Display for super::W {} }",
    }.items():
        if rules(other=src) != []:
            bad.append("negative wrapper-" + name)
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
          % (res["files"], " ".join("%s=%d" % (r, count[r]) for r in ("P1", "P2", "P3", "P4", "S1", "S2", "L1", "D1", "V1", "E1")),
              len(errors)))
    print("P types(%d): %s" % (len(res["pid"]), " ".join(sorted(res["pid"]))))
    print("M types(%d): %s" % (len(res["val"]), " ".join(sorted(res["val"]))))
    print("X1 boundary exits of PrincipalId (informational)=%d" % sum(res["x1"].values()))
    for f in sorted(res["x1"]):
        print("X1 %s=%d" % (f, res["x1"][f]))
    print("X2 public trait fns outside the boundary taking a P type (informational)=%d" % res["x2"])
    print("X3 test-only members (informational): %s unreadable=%d"
          % (" ".join("%s=%d" % (r, res["x3"][r]) for r in ("P1", "P2", "S1")), res["x3_unread"]))
    print("X4 log macros in the production range (informational)=%d" % res["x4"])
    print("X5 message macros and Err(..) naming a value directly (informational)=%d" % res["x5"])
    sys.exit(2 if errors else (1 if res["viol"] else 0))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # 想定外の失敗は違反ではなく検査不能にする。例外の文は出さない。
        print("error: unexpected %s; cannot inspect" % type(e).__name__)
        sys.exit(2)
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
    0) log "ok: no exit of the principal ID or stored sub/sid, and no display/serialize form on their wrapper types, was found (public API, logs, events, errors, wrappers; heuristic; CLM-42)" ;;
    1) log "FAIL: the principal ID or a stored sub/sid may be exposed (CLM-42)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  principal_exits_main "$@"
fi
