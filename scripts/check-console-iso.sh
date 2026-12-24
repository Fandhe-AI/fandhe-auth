#!/usr/bin/env bash
# console 固有の表と stub への依存、会話 session の識別子との混同が 0 件かを走査する（TASK-239 1/4〜3/4・SESS-41・SESS-42）。
# 入口は `make console-iso` と `make check`。発見的な走査で、人のレビュー（TASK-83）の代わりにならず、確定にしない（CG-2・ACPT-7）。
# 区分（EXCLUDED・REFERENCE・NAME_REFERENCE）と語は Claude の案で、人が決める。表に無い member は検査対象（本番）。
# 検査を外す引数・環境変数・除外の一覧は作らない（DPOL-30〜32）。C2・C3 は期待する名前の集合を固定で持つ。
# C2 は別に、通知のクレーム名 1 つだけを完全一致で認める（RVPG-13・Issue #1265 の 2026-12-24 の決定）。場所は定数の 1 ファイル。
# 規則: T1 5 つの表名の SQL の参照 / N1・N2 stub の名前（全文・Cargo.toml）/ D1〜D3 stub への依存 /
#   C1 会話 session の語 / C2 `sid` でないセッションの識別子の名前の文字列 /
#   C3 `sid`・`session_value` でない、生の型で受ける識別子の欄・引数。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（走査の起点が無い場合を含む）。行の中身と絶対パスは出さない。
# 限界: 別の名前で運ぶ経路・実行時に組み立てる名前や SQL・値の由来は見ない。コメントや英文も当たる（厳しい側）。
#   詳細は docs/rules/makefile/console-iso-contract.md。
set -euo pipefail
unset CDPATH
export LC_ALL=C
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
for c in python3 git; do
  require_cmd "${c}" || exit 2
done

rc=0
python3 -I - "${ROOT_DIR}" "$(basename "$0")" <<'PY' || rc=$?
import bisect
import os
import posixpath
import re
import stat
import subprocess
import sys
import tempfile


def say(msg):
    """進捗・結果は lib.sh の log と同じ接頭辞で stderr に出す。"""
    print("[%s] %s" % (sys.argv[2], msg), file=sys.stderr)


try:
    import tomllib
except ImportError:
    say("error: python3 3.11 or later (tomllib) is required; cannot inspect")
    sys.exit(2)

EXCLUDED = {"crates/" + n for n in ("console-stub", "rp-stub", "it-harness", "e2e-harness", "load-harness", "trial-deps")}
REFERENCE = {"crates/adapter-pg"}
# C2・C3 だけ参考にする member（表の種別・診断の名前のため）。
NAME_REFERENCE = {"crates/adapter-pg", "crates/db-tests"}
REQUIRED = {"crates/" + n for n in ("core", "secret", "db-tests", "client", "plugin-oidc", "backend",
    "adapter-pg", "console-stub", "it-harness")}
STUB = "crates/console-stub"
SQL_HOME = "crates/adapter-pg/src/"
SKIP_DIRS = (".agents/", ".claude/", "docs/spec/")

TABLES = r"(?:questions|answers|attempts|delegations|memberships)"
# 区切り: 空白・`\` の行継続・`\n` `\t` の表記・SQL のコメント。
# 切り分け方が 1 通りの形にする（複数あるとコメントの並びで指数的にバックトラックする）。
SEP = r"(?:\s|\\\r?\n|\\[ntr]|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|--(?:(?!\\n)[^\n])*(?:\n|\\n))"
QUOTE = r'(?:\\?")?'
IDENT = QUOTE + r"[A-Za-z_][A-Za-z0-9_]*" + QUOTE
EXISTS = r"(?:IF" + SEP + r"+(?:NOT" + SEP + r"+)?EXISTS" + SEP + r"+)?"
# 語の前の境界。`\n` `\t` `\r` の表記は末尾が英字でも区切りとみなす。
HEAD = r"(?:(?<![A-Za-z0-9_])|(?<=\\[ntr]))"
# 開き括弧は表参照を括れる語の後だけ許す（`USING (列)`・`ON (条件)` を当てないため）。
KEYWORDS = (
    r"(?:(?:FROM|JOIN|ONLY)" + SEP + r"+(?:\(" + SEP + r"*)*"
    + r"|(?:INTO|UPDATE|TABLE|REFERENCES|TRUNCATE|COPY|ON|USING|LOCK|ANALYZE|VACUUM|OWNED" + SEP + r"+BY)"
    + SEP + r"+)")
T1 = re.compile(
    HEAD + KEYWORDS + EXISTS + r"(?:ONLY" + SEP + r"+)?"
    + r"(?:" + IDENT + SEP + r"*\." + SEP + r"*)*" + QUOTE + r"(" + TABLES + r")(?![A-Za-z0-9_])",
    re.I | re.S)
N1 = re.compile(r"console[-_]?stub", re.I)
CREATE = re.compile(
    HEAD + r"CREATE" + SEP + r"+(?:(?:GLOBAL|LOCAL|TEMP|TEMPORARY|UNLOGGED)" + SEP + r"+)*TABLE"
    + SEP + r"+" + EXISTS + r"(?:" + IDENT + r"\." + r")?" + QUOTE + r"[A-Za-z_]", re.I | re.S)
# `concat!` で分けた文字列の境目（raw 文字列の `r"…"`・`r#"…"#` を含む）。間の Rust のコメントも飛ばす。
# SEP と同じく切り分け方が 1 通りの形にする。
GAP = r"(?:\s|//[^\n]*\n|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)*"
SPLIT = re.compile('"#*' + GAP + "," + GAP + '(?:r#*)?"')

# C1: 会話 session の語。`ai` は `email` 等を除くため前の境界を要る。std の `ThreadId` は当てない。
JOIN = r"[-_ ]?"
C1 = re.compile(
    r"conversation|(?:chat|dialog|dialogue)" + JOIN + r"(?:session|thread|id)"
    + r"|(?:llm|assistant|agent|console|(?:(?<![A-Za-z])|(?-i:(?<=[a-z])(?=A)))ai)" + JOIN + r"(?:session|chat|thread)"
    + r"|thread[-_]id|(?-i:threadI[dD])", re.I)
# C2: 引用符の直後から引用符（`\"` を含む）までが 1 語の文字列と、その末尾がセッションの識別子の名前か。
LITERAL = re.compile(r'(?<=")[A-Za-z0-9_.:/-]+(?=\\?")')
ID_NAME = re.compile(
    r"(?:(?:^|[-_.:/])sids?|(?-i:(?<=[a-z0-9])Sid)s?"
    + r"|(?:(?<![A-Za-z])|(?-i:(?<=[a-z0-9])(?=S)))sessions?(?:[-_.]?(?:id|ref|key|token|value|handle|state|index|uuid)s?)?)$",
    re.I)
# C3: 小文字で始まる欄・引数の名前と生の型（大文字の定数名は当てない）。包む型は何段でも飛ばす。
# 包みの各分岐は先頭の語が別で、切り分け方が 1 通り。
QUALIFIER = r"(?:::\s*)?(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*"
WRAPPER = (r"(?:&\s*(?:'[a-z_]+\s+)?(?:mut\s+)?|\[\s*|" + QUALIFIER
    + r"(?:Option|Vec|VecDeque|Box|Arc|Rc|HashSet|BTreeSet)\s*<\s*)")
RAW_TYPE = (r"(?:(?:String|str|SecretString)(?![A-Za-z0-9_])|Vec\s*<\s*u8\s*>|\[\s*u8(?![A-Za-z0-9_])|Cow\s*<"
            + r"|impl\s+" + QUALIFIER + r"(?:Into|AsRef)\s*<)")
RAW_FIELD = re.compile(
    r"(?<![A-Za-z0-9_])([a-z_][A-Za-z0-9_]*)\s*:(?!:)\s*" + WRAPPER + "*" + QUALIFIER + RAW_TYPE)
ID_SEGMENTS = {"sid", "sids", "session", "sessions"}
C2_ALLOWED = frozenset({"sid"})
C3_ALLOWED = frozenset({"sid", "session_value"})
# C2 で認めるだけで、走査の起点にはしない名前（通知のクレーム名。RVPG-13・#1265）。定数を置く 1 ファイルの完全一致だけ。
# そのファイルでは、この名前で始まる別の文字列（後ろに `/` が続く形など）も C2 の違反にする。
NOTICE_FILE = "crates/core/src/logout_token/notice_names.rs"
NOTICE_NAME = "/claims/sessions"
TEST_FILE = re.compile(r"(?:^|/)(?:tests/|tests\.rs$|test_[^/]*$)|_tests?\.rs$|_test_support\.rs$")
# 走査の起点。core の定義が消えたら、空振りを合格にせず検査不能にする。
ANCHORS = (
    ("struct", "IssuedSessionValue"), ("fn", "derive_sid"), ("struct", "AccessTokenClaims"),
    ("struct", "LogoutTokenClaims"), ("struct", "NewRefresh"), ("struct", "PresentedSession"),
    ("fn", "read_session_value"))


class Cannot(Exception):
    pass


def read_text(root, rel):
    path = os.path.join(root, rel)
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise Cannot("not a regular file: " + rel)
        with open(path, "rb") as f:
            return f.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise Cannot("unreadable file: " + rel) from None


def read_toml(root, rel):
    try:
        return tomllib.loads(read_text(root, rel))
    except tomllib.TOMLDecodeError:
        raise Cannot("cannot parse TOML: " + rel) from None


def git_files(root):
    p = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
    capture_output=True)
    if p.returncode != 0:
        raise Cannot("git ls-files failed")
    try:
        return sorted(set(x for x in p.stdout.decode("utf-8").split("\0") if x))
    except UnicodeDecodeError:
        raise Cannot("path is not UTF-8") from None


def dep_tables(manifest):
    tables = [manifest]
    target = manifest.get("target", {})
    if not isinstance(target, dict):
        raise Cannot("unexpected [target] form")
    tables += list(target.values())
    for t in tables:
        if not isinstance(t, dict):
            raise Cannot("unexpected [target] form")
        for key, kind in (("dependencies", "normal"), ("build-dependencies", "build"),
                          ("build_dependencies", "build"), ("dev-dependencies", "dev"),
                          ("dev_dependencies", "dev")):
            if key in t:
                if not isinstance(t[key], dict):
                    raise Cannot("unexpected dependency table form")
                for name, spec in t[key].items():
                    yield kind, name, spec


def resolve(member, key, spec, ws_deps, names):
    """依存の宣言を実の package 名に直す。直せない形は検査不能。"""
    base = member
    if isinstance(spec, dict) and spec.get("workspace") is True:
        if key not in ws_deps:
            raise Cannot("unresolved workspace dependency in " + member)
        spec, base = ws_deps[key], ""
    if isinstance(spec, str):
        return key
    if not isinstance(spec, dict) or "workspace" in spec:
        raise Cannot("unresolved dependency form in " + member)
    name = spec.get("package", key)
    if "path" in spec:
        if not isinstance(spec["path"], str):
            raise Cannot("unresolved dependency path in " + member)
        target = posixpath.normpath(posixpath.join(base, spec["path"]))
        if names.get(target) != name:
            raise Cannot("path dependency is not a listed member in " + member)
    return name


def toml_strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from toml_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from toml_strings(v)
    elif isinstance(value, str):
        yield value


def unlisted_manifest(root, rel, stub):
    """members に無い Cargo.toml の直接依存・N2・C1 の違反の行。別 workspace の継承は検査不能。"""
    manifest = read_toml(root, rel)
    bad = []
    for kind, key, spec in dep_tables(manifest):
        if not isinstance(spec, (str, dict)) or (isinstance(spec, dict) and "workspace" in spec):
            raise Cannot("unresolved dependency form in " + rel)
        name, path = key, None
        if isinstance(spec, dict):
            name, path = spec.get("package", key), spec.get("path")
        if not isinstance(name, str) or not isinstance(path, (str, type(None))):
            raise Cannot("unexpected dependency form in " + rel)
        to_stub = path is not None and posixpath.normpath(posixpath.join(posixpath.dirname(rel), path)) == STUB
        if name == stub or N1.search(name) or to_stub:
            bad.append("D1 %s [%s: %s]" % (rel, kind, name))
    return bad + n2_hits(rel, manifest)


def n2_hits(where, manifest):
    """Cargo.toml のキー・値の N2 と C1。"""
    out = []
    for rule, pattern in (("N2", N1), ("C1", C1)):
        words = sorted({x.group(0) for v in toml_strings(manifest) for x in pattern.finditer(v)})
        out += ["%s %s [%s]" % (rule, where, w) for w in words]
    return out


def route(start, edges, stub):
    """start（package 名の列）から normal・build の辺をたどり stub に届く最短の経路を返す。"""
    queue = [[n] for n in start]
    seen = set(start)
    while queue:
        path = queue.pop(0)
        if path[-1] == stub or N1.search(path[-1]):
            return path
        for n in sorted(edges.get(path[-1], ())):
            if n not in seen:
                seen.add(n)
                queue.append(path + [n])
    return None


def line_of(text):
    """文字位置を行番号に直す関数を返す。"""
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    return lambda pos: bisect.bisect_right(starts, pos)


def c1_hits(text):
    line = line_of(text)
    return {("C1", line(m.start()), m.group(0)) for m in C1.finditer(text)}


def id_hits(text, rust):
    """C2・C3 の候補の (規則, 行番号, 名前)。期待する名前も含む。"""
    line = line_of(text)
    hits = [("C2", line(m.start()), m.group(0)) for m in LITERAL.finditer(text) if ID_NAME.search(m.group(0))]
    for m in RAW_FIELD.finditer(text) if rust else ():
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", m.group(1)).lower().split("_")
        if ID_SEGMENTS.intersection(words):
            hits.append(("C3", line(m.start(1)), m.group(1)))
    return hits


def text_hits(text):
    """T1・N1・C1 の (規則, 行番号, 当たった語) の集合。"""
    line = line_of(text)
    hits = c1_hits(text)
    for m in N1.finditer(text):
        hits.add(("N1", line(m.start()), m.group(0)))
    for m in T1.finditer(text):
        hits.add(("T1", line(m.start(1)), m.group(1).lower()))
    parts, segments, copy_pos, orig = [], [], 0, 0
    for m in list(SPLIT.finditer(text)) + [None]:
        end = m.start() if m else len(text)
        segments.append((copy_pos, orig))
        parts.append(text[orig:end])
        copy_pos += end - orig
        orig = m.end() if m else end
    if len(parts) > 1:
        keys = [s[0] for s in segments]
        for m in T1.finditer("".join(parts)):
            seg_copy, seg_orig = segments[bisect.bisect_right(keys, m.start(1)) - 1]
            hits.add(("T1", line(seg_orig + m.start(1) - seg_copy), m.group(1).lower()))
    return hits


def inspect(root, files, excluded=EXCLUDED, reference=REFERENCE, allowed=(C2_ALLOWED, C3_ALLOWED)):
    """戻り値は (違反の行, 参考の行, 件数の dict)。検査できなければ Cannot。"""
    for p in files:
        if any(ord(c) < 32 or ord(c) == 127 for c in p):
            raise Cannot("control character in path")
    top = read_toml(root, "Cargo.toml")
    ws = top.get("workspace")
    if not isinstance(ws, dict) or not isinstance(ws.get("members"), list):
        raise Cannot("no workspace members")
    if "package" in top or "patch" in top or "replace" in top:
        raise Cannot("root package / [patch] / [replace] is not supported")
    members = []
    for m in ws["members"]:
        if not isinstance(m, str) or any(c in m for c in "*?[]{}"):
            raise Cannot("glob or non-string in workspace members")
        members.append(posixpath.normpath(m))
    missing = REQUIRED - set(members)
    if missing:
        raise Cannot("required member missing: " + ", ".join(sorted(missing)))

    manifests, names = {}, {}
    for m in members:
        manifests[m] = read_toml(root, m + "/Cargo.toml")
        name = manifests[m].get("package", {}).get("name")
        if not isinstance(name, str) or name in names.values():
            raise Cannot("missing or duplicate package name: " + m)
        names[m] = name
    stub = names[STUB]
    ws_deps = ws.get("dependencies", {})
    deps = {m: [(k, resolve(m, key, spec, ws_deps, names)) for k, key, spec in dep_tables(manifests[m])]
            for m in members}
    edges = {names[m]: {n for k, n in deps[m] if k != "dev"} for m in members}

    # ルートは members・exclude の列挙（stub の置き場を含む）だけを除いて N2 を当てる。
    rest = {k: v for k, v in ws.items() if k not in ("members", "exclude")}
    bad, ref = n2_hits("Cargo.toml", dict(top, workspace=rest)), []
    for m in members:
        if m in excluded:
            direct = sum(1 for _, n in deps[m] if n == stub)
            if direct:
                ref.append("out-of-scope %s: direct stub dependencies=%d" % (m, direct))
            continue
        where = m + "/Cargo.toml"
        for kind, n in deps[m]:
            if n == stub or N1.search(n):
                bad.append("D1 %s [%s: %s]" % (where, kind, n))
        found = route(sorted(edges[names[m]]), edges, stub)
        if found and len(found) > 1:
            bad.append("D2 %s [%s]" % (where, " -> ".join([names[m]] + found)))
        dev = sorted({n for k, n in deps[m] if k == "dev" and n != names[m]})
        found = route(dev, edges, stub)
        if found and len(found) > 1:
            text = "D3 %s [%s -(dev)-> %s]" % (where, names[m], " -> ".join(found))
            (ref if m in reference else bad).append(text)
        bad += n2_hits(where, manifests[m])

    listed = {m + "/Cargo.toml" for m in members}
    for p in files:
        if (p.startswith("crates/") and posixpath.basename(p) == "Cargo.toml" and p not in listed
                and not any(p.startswith(x + "/") for x in excluded)):
            bad += unlisted_manifest(root, p, stub)

    counts = {"rs": 0, "sql": 0, "create": 0, "create_home": 0}
    ref_hits = {}
    seen = set()
    for p in files:
        if p.startswith(SKIP_DIRS):
            continue
        is_link = os.path.islink(os.path.join(root, p))
        if is_link and (p.startswith("crates/") or p.endswith((".rs", ".sql", "Cargo.toml"))):
            raise Cannot("symbolic link: " + p)
        ext = p.rsplit(".", 1)[-1].lower() if "." in p else ""
        is_json = ext == "json" and p.startswith("crates/")
        if ext not in ("rs", "sql") and not is_json:
            continue
        owner = max((m for m in members if p.startswith(m + "/")), key=len, default=None)
        text = read_text(root, p)
        # *.json は C1・C2 だけ。T1・N1 と件数は *.rs・*.sql のもの。
        hits = c1_hits(text) if is_json else text_hits(text)
        id_names = []
        inner = p[len(owner) + 1:] if owner else ""
        if ext != "sql" and inner.startswith("src/") and not TEST_FILE.search(inner):
            id_names = id_hits(text, ext == "rs")
            if owner == "crates/core":
                for rule, _, word in id_names:
                    seen.add((rule, word))
                if ext == "rs":
                    for kind, name in ANCHORS:
                        if re.search(r"(?m)^\s*(?:pub(?:\([^)\n]*\))?\s+)?" + kind + r"\s+" + name + r"\b", text):
                            seen.add((kind, name))
        expected = {"C2": allowed[0], "C3": allowed[1]}
        id_names = [h for h in id_names if h[2] not in expected[h[0]]]
        if p == NOTICE_FILE:
            line = line_of(text)
            id_names = [h for h in id_names if not (h[0] == "C2" and h[2].startswith(NOTICE_NAME))]
            id_names += [
                ("C2", line(m.start()), m.group(0)) for m in LITERAL.finditer(text)
                if m.group(0).startswith(NOTICE_NAME) and m.group(0) != NOTICE_NAME]
        if owner in excluded:
            for rule, _, _ in list(hits) + id_names:
                ref_hits[(owner, rule)] = ref_hits.get((owner, rule), 0) + 1
            continue
        if owner in NAME_REFERENCE:
            for rule, _, _ in id_names:
                ref_hits[(owner, rule)] = ref_hits.get((owner, rule), 0) + 1
            id_names = []
        for rule, line, word in sorted(list(hits) + id_names, key=lambda h: (h[1], h[0], h[2])):
            bad.append("%s %s:%d [%s]" % (rule, p, line, word))
        if is_json:
            continue
        counts[ext] += 1
        n = len(CREATE.findall(text))
        counts["create"] += n
        if p.startswith(SQL_HOME):
            counts["create_home"] += n
    for (owner, rule), n in sorted(ref_hits.items()):
        label = "out-of-scope" if owner in excluded else "reference-only"
        ref.append("%s %s: %s=%d" % (label, owner, rule, n))
    if counts["rs"] + counts["sql"] == 0:
        raise Cannot("no source files in scope")
    if counts["create_home"] == 0:
        raise Cannot("no CREATE TABLE found under " + SQL_HOME + " (the scan would be vacuous)")
    required = list(ANCHORS) + [("C2", w) for w in C2_ALLOWED] + [("C3", w) for w in C3_ALLOWED]
    lost = sorted("%s %s" % a for a in required if a not in seen)
    if lost:
        raise Cannot("scan anchor missing under crates/core/src: " + ", ".join(lost))
    return bad, ref, counts


# --- 自己試験 ---

ANCHOR_FILE = "crates/core/src/anchors.rs"
ANCHOR_LINES = (
    "pub(crate) struct IssuedSessionValue;",
    "pub(crate) fn derive_sid() {}",
    "pub(crate) struct AccessTokenClaims;",
    "pub(crate) struct LogoutTokenClaims;",
    "pub struct NewRefresh;",
    "pub struct PresentedSession(SecretString);",
    "    pub(crate) fn read_session_value<'a>() {}",
    'const CLAIM: &str = "sid";',
    "fn a(sid: &str) {}",
    "fn b(session_value: SecretString) {}",
)


def fixture():
    files = {"Cargo.toml": ""}
    members = sorted(REQUIRED | {"crates/rp-stub"})
    files["Cargo.toml"] = "[workspace]\nmembers = [%s]\n" % ", ".join('"%s"' % m for m in members)
    for m in members:
        files[m + "/Cargo.toml"] = '[package]\nname = "%s"\n' % m.split("/")[1]
        files[m + "/src/lib.rs"] = "// ok\n"
    files["crates/adapter-pg/src/lib.rs"] = 'const S: &str = "CREATE TABLE IF NOT EXISTS credentials (id text)";\n'
    # 起点は lib.rs と別のファイルに置く（src() が lib.rs を差し替えるため）。
    files[ANCHOR_FILE] = "".join(x + "\n" for x in ANCHOR_LINES)
    return files


def run(files, links=()):
    with tempfile.TemporaryDirectory() as d:
        for rel, body in files.items():
            os.makedirs(os.path.join(d, posixpath.dirname(rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8") as f:
                f.write(body)
        for rel, target in links:
            os.symlink(target, os.path.join(d, rel))
        try:
            bad, ref, _ = inspect(d, sorted(list(files) + [r for r, _ in links]))
        except Cannot:
            return 2, [], []
        return (1 if bad else 0), bad, ref


def expect(label, files, want, rule=None, links=()):
    rc, bad, ref = run(files, links)
    got = bad if want == 1 else ref
    if rc != want or (rule and not any(x.startswith(rule + " ") for x in got)):
        say("FAIL selftest %s: expected %d %s, got %d" % (label, want, rule, rc))
        sys.exit(1)


def add(member, text):
    f = fixture()
    f["crates/%s/Cargo.toml" % member] += text
    return f


def src(text, path="crates/core/src/lib.rs"):
    f = fixture()
    f[path] = text + "\n"
    return f


def selftest():
    expect("clean", fixture(), 0)
    for t in ("questions", "answers", "attempts", "delegations", "memberships"):
        expect("T1 " + t, src('q("SELECT * FROM %s");' % t), 1, "T1")
    for label, body in (
            ("lower", 'q("delete from attempts");'),
            ("continuation", 'q("SELECT * FROM \\\n    answers");'),
            ("newline", 'q("SELECT * FROM\n  answers");'),
            ("schema", 'q("SELECT * FROM public.questions");'),
            ("quoted", 'q("SELECT * FROM \\"questions\\"");'),
            ("raw-quoted", 'q(r#"SELECT * FROM "public"."questions""#);'),
            ("concat", 'concat!("SELECT * FROM ", "delegations");'),
            ("concat-space", 'concat!("SELECT * FROM", " memberships");'),
            ("concat-raw", 'concat!("SELECT * ", "FROM ", r"answers");'),
            ("concat-raw-hash", 'concat!(r#"SELECT * FROM "#, r#"answers"#);'),
            ("concat-line-comment", 'concat!("SELECT * FROM ", // c\n "answers");'),
            ("concat-block-comment", 'concat!("SELECT * FROM " /* c */, /* d */ "answers");'),
            ("concat-comment-before-comma", 'concat!("SELECT * FROM " // c\n , // d\n r"answers");'),
            ("three-part", 'q("SELECT * FROM db.public.answers");'),
            ("three-part-quoted", 'q(r#"SELECT * FROM "db" . "public" . "answers""#);'),
            # 改行・タブの表記の直後の語。
            ("after-lf", 'q("SELECT id\\nFROM answers");'),
            ("after-space-lf", 'q("SELECT id \\nFROM answers");'),
            ("after-tab", 'q("SELECT id\\tFROM\\tanswers");'),
            ("after-crlf", 'q("BEGIN;\\r\\nUPDATE answers SET a=1");'),
            ("after-cr", 'q("x\\rFROM answers");'),
            ("create", 'q("CREATE TABLE IF NOT EXISTS memberships (a int)");'),
            ("references", 'q("a text REFERENCES questions(id)");'),
            # 語ごとに、その語だけで当たる形（語を落とすと自己試験が失敗する）。
            ("word-join", 'q("JOIN answers a");'),
            ("word-update", 'q("UPDATE answers SET a = 1");'),
            ("word-only", 'q("x ONLY answers");'),
            ("word-truncate", 'q("TRUNCATE answers");'),
            ("word-copy", 'q("COPY answers FROM stdin");'),
            ("word-on", 'q("CREATE INDEX i ON answers (id)");'),
            ("word-using", 'q("DELETE FROM a USING answers");'),
            ("word-lock", 'q("LOCK answers IN SHARE MODE");'),
            ("word-analyze", 'q("ANALYZE answers");'),
            ("word-vacuum", 'q("VACUUM answers");'),
            ("word-owned-by", 'q("ALTER SEQUENCE s OWNED BY answers.id");'),
            ("spaced-dot", 'q("select * from public . questions");'),
            ("paren", 'q("SELECT * FROM (answers)");'),
            ("paren-join", 'q("SELECT * FROM (answers a JOIN b ON 1)");'),
            ("paren-after-join", 'q("x JOIN ((answers a JOIN b ON 1))");'),
            ("paren-after-only", 'q("x ONLY (answers)");'),
            # コメントや英文も当たるのは厳しい側の期待（除外しない）。
            ("prose-on", "// limit on attempts"),
            ("prose-from", "// read from answers"),
            ("prose-update", "// update memberships later"),
            ("prose-join", "// join questions"),
            ("comment-sep", 'q("SELECT * FROM /* x */ answers");')):
        expect("T1 " + label, src(body), 1, "T1")
    expect("T1 sql file", dict(fixture(), **{"db/x.sql": "insert into answers values (1);\n"}), 1, "T1")
    for word in ("console" + "-stub", "console" + "_stub", "Console" + "Stub", "console" + "_stub_x"):
        expect("N1 " + word, src("// " + word), 1, "N1")
    expect("N2 value", add("core", '[features]\nx = ["a-console-stub"]\n'), 1, "N2")
    dep = 'fandhe = { package = "console-stub", path = "../console-stub" }\n'
    for label, head in (("normal", "[dependencies]"), ("dev", "[dev-dependencies]"),
                        ("build", "[build-dependencies]"), ("target", "[target.'cfg(unix)'.dependencies]")):
        expect("D1 " + label, add("core", head + "\n" + dep), 1, "D1")
    f = add("core", "[dependencies]\nalias = { workspace = true }\n")
    f["Cargo.toml"] += '[workspace.dependencies]\nalias = { package = "console-stub", path = "crates/console-stub" }\n'
    expect("D1 workspace", f, 1, "D1")
    f = fixture()
    f["Cargo.toml"] += 'exclude = ["crates/console-stub/fuzz"]\n'
    expect("neg root members and exclude", f, 0)
    for label, tail in (("dependency", '[workspace.dependencies]\nconsole-stub = { path = "crates/console-stub" }\n'),
                        ("metadata", '[workspace.metadata.it]\ndb = "console_stub_db"\n')):
        f = fixture()
        f["Cargo.toml"] += tail
        expect("N2 root " + label, f, 1, "N2")
    link = '[dependencies]\nit-harness = { path = "../it-harness" }\n'
    chain = add("it-harness", '[dependencies]\nconsole-stub = { path = "../console-stub" }\n')
    expect("out-of-scope dependency", chain, 0, "out-of-scope")
    f = dict(chain)
    f["crates/core/Cargo.toml"] += link
    expect("D2", f, 1, "D2")
    dev_link = link.replace("[dependencies]", "[dev-dependencies]")
    f = dict(chain)
    f["crates/core/Cargo.toml"] += dev_link
    expect("D3 production", f, 1, "D3")
    f = dict(chain)
    f["crates/adapter-pg/Cargo.toml"] += dev_link
    expect("D3 reference", f, 0, "D3")
    expect("neg registration_attempts", src('q("SELECT * FROM registration_attempts");'), 0)
    expect("neg registration_attempts after newline", src('q("SELECT * FROM\\nregistration_attempts");'), 0)
    expect("neg identifiers", src("let attempts = x.attempts(); stable answers;"), 0)
    expect("neg format", src('format!("attempts={n}");'), 0)
    expect("neg using columns", src('q("SELECT * FROM a JOIN b USING (attempts)");'), 0)
    expect("neg on condition", src('q("SELECT * FROM a JOIN b ON (attempts > 3)");'), 0)
    expect("neg order by", src('q("SELECT * FROM a ORDER BY attempts");'), 0)
    expect("neg call", src("let x = u32::from(attempts);"), 0)
    expect("neg word boundary", src("// unlock attempts, block answers"), 0)
    # 不一致で終わる形にコメントを多数並べる。区切りが指数的に戻ると、ここで終わらなくなる。
    for label, unit in (("block", "/* a */ "), ("line", "-- a\\n"), ("mixed", "/* a */ -- b\\n")):
        for head in ('"SELECT * FROM ', '"CREATE ', '"SELECT * FROM (", "', '"SELECT * FROM public . '):
            expect("neg many comments " + label, src(head + unit * 200 + 'x";'), 0)
    for label, unit in (("block", "/* a */ "), ("line", "// a\n")):
        expect("neg many concat comments " + label, src('concat!("SELECT * FROM ", ' + unit * 200 + 'x);'), 0)
    expect("neg many qualifiers", src('q("SELECT * FROM ' + "a . " * 200 + 'x");'), 0)
    for label, path, want, rule in (("unlisted manifest", "crates/core/fuzz/Cargo.toml", 1, "D1"),
                                    ("unlisted out-of-scope", "crates/it-harness/fuzz/Cargo.toml", 0, None)):
        f = fixture()
        f[path] = '[dependencies]\nx = { package = "console-stub", path = "../../console-stub" }\n'
        expect(label, f, want, rule)
    f = fixture()
    f["crates/core/fuzz/Cargo.toml"] = '[dependencies]\nx = { path = "../../console-stub" }\n'
    expect("unlisted path only", f, 1, "D1")
    f["crates/core/fuzz/Cargo.toml"] = '[features]\nx = ["a-console-stub"]\n'
    expect("unlisted N2", f, 1, "N2")
    f["crates/core/fuzz/Cargo.toml"] = "[dependencies]\nx = { workspace = true }\n"
    expect("unlisted workspace inherit", f, 2)
    expect("neg toml comment", add("core", "# console-stub\n"), 0)
    expect("broken toml", add("core", "[\n"), 2)
    f = fixture()
    f["Cargo.toml"] = f["Cargo.toml"].replace('"crates/backend", ', "")
    expect("missing member", f, 2)
    f = fixture()
    f["Cargo.toml"] = f["Cargo.toml"].replace('"crates/backend"', '"crates/*"')
    expect("member glob", f, 2)
    expect("unlisted path dependency", add("core", '[dependencies]\nx = { path = "../x" }\n'), 2)
    expect("symlink", fixture(), 2, links=(("crates/core/src/l.rs", "lib.rs"),))
    expect("CREATE after newline", src('q("x;\\nCREATE TABLE a (id text)");', "crates/adapter-pg/src/lib.rs"), 0)
    expect("no CREATE TABLE", src("// none", "crates/adapter-pg/src/lib.rs"), 2)
    selftest_ids()


def selftest_ids():
    """C1〜C3（SESS-42）の自己試験。"""
    for label, body in (
            ("conversation", "let conversation_id = 1;"), ("camel", "let chatSessionId = 1;"),
            ("kebab", 'h("chat-thread");'), ("dialog", "struct DialogId;"), ("dialogue", "// dialogue session"),
            ("ai", "let ai_session = 1;"), ("ai-camel", "let userAiChat = 1;"), ("llm", "let llm_thread = 1;"),
            ("assistant", "let assistantSession = 1;"), ("agent", "let agent_session = 1;"),
            ("console", "// the console session"), ("thread-snake", "let thread_id = 1;"),
            ("thread-kebab", 'h("thread-id");'), ("thread-camel", 'h("threadId");')):
        expect("C1 " + label, src(body), 1, "C1")
    expect("C1 sql column", dict(fixture(), **{"db/x.sql": "select chat_id from t;\n"}), 1, "C1")
    expect("C1 json key", dict(fixture(), **{"crates/core/x.json": '{"conversation": 1}\n'}), 1, "C1")
    expect("C1 toml value", add("core", '[features]\nx = ["chat-session"]\n'), 1, "C1")
    for label, body in (
            ("snake", 'h("session_id");'), ("suffix", 'h("auth_session");'), ("raw", 'h(r"session_ref");'),
            ("escaped", 'h("{\\"session_id\\":1}");'), ("camel", 'h("authSessionId");'),
            ("other-sid", 'h("op_sid");'), ("upper", 'h("SID");'), ("bytes", 'h(b"session_id");'),
            ("token", 'h("session_token");'), ("value", 'h("session_value");'), ("handle", 'h("session_handle");'),
            ("state", 'h("session_state");'), ("index", 'h("session_index");'), ("uuid", 'h("session_uuid");'),
            ("plural", 'h("session_ids");'), ("plural-camel", 'h("sessionIds");'), ("sids", 'h("sids");'),
            ("sids-camel", 'h("opSids");')):
        expect("C2 " + label, src(body), 1, "C2")
    # 通知のクレーム名は、置き場の 1 ファイルでの完全一致だけ認める。
    path = NOTICE_FILE
    body = 'const N: &str = "%s"; h("{\\"%s\\":1}");' % (NOTICE_NAME, NOTICE_NAME)
    expect("neg notice claim", src(body, path), 0)
    for other in ("crates/core/src/lib.rs", "crates/core/src/notice_names.rs",
                  "crates/client/src/logout_token/notice_names.rs"):
        expect("C2 notice claim elsewhere " + other, src(body, other), 1, "C2")
    for name in (
            "/claims/session", "claims/sessions", "sessions", "/claims/sessions_id", "/claims/sessions_x",
            "/claims/sessions/", "/claims/sessions/x", "/claims/Sessions", "x/claims/sessions",
            "/x/claims/sessions", "//claims/sessions"):
        expect("C2 near notice claim " + name, src('h("%s");' % name, path), 1, "C2")
    # 認める名前は、`sid` の起点の代わりにならない。
    f = src(body, path)
    f[ANCHOR_FILE] = f[ANCHOR_FILE].replace('"sid"', '"x"')
    expect("notice claim is not the sid anchor", f, 2)
    expect("C2 json", dict(fixture(), **{"crates/core/src/x.json": '{"session_key": 1}\n'}), 1, "C2")
    for label, body in (
            ("string", "struct S { session_id: String }"), ("option", "fn f(session_ref: Option<&'a str>) {}"),
            ("secret", "fn f(auth_session: SecretString) {}"), ("path", "fn f(sid_alt: std::string::String) {}"),
            ("bytes", "fn f(session: &[u8]) {}"), ("vec", "fn f(sessions: Vec<u8>) {}"),
            ("cow", "fn f(session_key: Cow<'a, str>) {}"), ("into", "fn f(session: impl Into<String>) {}"),
            ("as-ref", "fn f(session: impl AsRef<str>) {}"), ("boxed", "struct S { session_id: Box<str> }"),
            ("arc", "struct S { session_id: std::sync::Arc<str> }"), ("list", "struct S { session_ids: Vec<String> }"),
            ("slice", "fn f(sessions: &[&str]) {}"), ("ref-option", "fn f(session_id: &Option<String>) {}"),
            ("set", "struct S { sessions: HashSet<String> }"),
            ("sids", "struct S { sids: Vec<String> }"), ("rc", "struct S { session_id: Rc<str> }"),
            ("vec-deque", "struct S { session_ids: VecDeque<String> }"),
            ("btree-set", "struct S { session_ids: BTreeSet<String> }"),
            ("into-path", "fn f(session_id: impl std::convert::Into<String>) {}"),
            ("as-ref-path", "fn f(session_id: impl core::convert::AsRef<str>) {}"),
            ("into-root-path", "fn f(session_id: impl ::std::convert::Into<String>) {}")):
        expect("C3 " + label, src(body), 1, "C3")
    for label, body in (
            ("sid", 'h("sid"); fn f(sid: Option<&str>, session_value: &SecretString) {}'),
            ("typed", "fn f(session: SessionId, p: PresentedSession, sessions: Vec<SessionId>) {}"),
            ("count", "struct S { session_count: u8, sessions: Vec<u32> }"),
            ("codes", 'h("session_revoked"); h("session_invalid"); h("SessionId(..)");'),
            ("substrings", 'h("possession"); h("obsession_id"); h("inside"); h("side"); h("proof_of_possession");'),
            ("fields", "fn f(possession: String, side: &str, inside: Vec<u8>) {}"),
            ("const", "const SID_PURPOSE: &[u8] = b\"x\";"), ("thread", "use std::thread::ThreadId;"),
            ("words", "// email session, maintain chat"), ("japanese", "// AI の会話 session は受けない")):
        expect("neg " + label, src(body), 0)
    text = '{"q": "SELECT * FROM answers", "s": "console-stub"}\n'
    expect("neg json T1 and N1", dict(fixture(), **{"crates/core/x.json": text}), 0)
    bad = 'fn f(session_id: String) { h("session_id"); }'
    for name in ("tests.rs", "a_test.rs", "a_tests.rs", "test_receiver.rs", "a_test_support.rs", "x/tests/a.rs"):
        path = "crates/core/src/" + name
        expect("neg test file " + path, dict(fixture(), **{path: bad + "\n"}), 0)
    for member in ("adapter-pg", "db-tests", "rp-stub"):
        files = dict(fixture(), **{"crates/%s/src/x.rs" % member: bad + "\n"})
        expect("reference " + member, files, 0, "out-of-scope" if member == "rp-stub" else "reference-only")
    for member in ("adapter-pg", "db-tests"):
        expect("C1 " + member, src("let conversation_id = 1;", "crates/%s/src/x.rs" % member), 1, "C1")
    f = fixture()
    f["crates/core/fuzz/Cargo.toml"] = '[features]\nx = ["chat-session"]\n'
    expect("C1 unlisted manifest", f, 1, "C1")
    for n, line in enumerate(ANCHOR_LINES):
        f = fixture()
        f[ANCHOR_FILE] = "".join(x + "\n" for i, x in enumerate(ANCHOR_LINES) if i != n)
        expect("missing anchor %d" % n, f, 2)
    for label, body in (
            ("words", "chat " * 200 + "ai " * 200), ("refs", "session_id: " + "& " * 200 + "x"),
            ("options", "session_id: " + "Option<" * 200 + "x"),
            ("slices", "session_id: " + "[" * 200 + "x"), ("wrappers", "session_id: " + "a::Vec<" * 200 + "x"), ("paths", "session_id: " + "a::" * 200 + "x"),
            ("impl-paths", "session_id: impl ::" + "a::" * 200 + "x"),
            ("literal", 'h("' + "session-" * 200 + 'x");')):
        expect("neg long " + label, src(body), 0)


def main(root):
    selftest()
    files = git_files(root)
    # 実物の陽性対照: it-harness を検査対象に入れると stub への依存と名前が出る。
    # C2・C3 は期待する名前の集合を空にして、core の実物の `sid` 等を検出できることを見る。
    control, _, _ = inspect(root, files, excluded=EXCLUDED - {"crates/it-harness"},
                            allowed=(frozenset(), frozenset()))
    for rule, where in (("D1", "it-harness"), ("N1", "it-harness"), ("C1", "it-harness"), ("C2", "core"),
                        ("C3", "core")):
        if not any(x.startswith("%s crates/%s/" % (rule, where)) for x in control):
            say("FAIL positive control: %s not detected in %s" % (rule, where))
            return 1
    say("selftest ok (T1, N1, N2, D1-D3, C1-C3, negatives, cannot-inspect, positive control)")
    bad, ref, counts = inspect(root, files)
    for x in ref:
        say("reference: " + x)
    for x in bad:
        say("violation: " + x)
    say("scanned: rs=%(rs)d sql=%(sql)d; CREATE TABLE statements=%(create)d (adapter-pg/src=%(create_home)d)"
        % counts)
    say("scan: " + " ".join("%s=%d" % (r, sum(1 for x in bad if x.startswith(r + " ")))
                            for r in ("T1", "N1", "N2", "D1", "D2", "D3",
                                      "C1", "C2", "C3")))
    if bad:
        say("FAIL: console table or stub dependency (SESS-41), or conversation session identifier mix-up (SESS-42)")
        return 1
    say("ok: no console table/stub dependency and no conversation session identifier (heuristic scan, "
        "not a confirmation of SESS-41 or SESS-42)")
    return 0


try:
    sys.exit(main(sys.argv[1]))
except Cannot as e:
    say("error: %s; cannot inspect" % e)
    sys.exit(2)
except Exception as e:  # 想定外の失敗は違反ではなく検査不能にする。
    say("error: unexpected %s; cannot inspect" % type(e).__name__)
    sys.exit(2)
PY

case "${rc}" in
  0 | 1) exit "${rc}" ;;
  *) exit 2 ;;
esac
