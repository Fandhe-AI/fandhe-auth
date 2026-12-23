#!/usr/bin/env bash
# console 固有の表と console の stub への依存が 0 件かを走査する（TASK-239 1/4・SESS-41）。入口は `make console-iso`。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない（CG-2）。SESS-41 の確定の範囲を広げない（ACPT-7）。
# 区分（EXCLUDED・REFERENCE）と stub の語は Claude の案で、人が決める。表に無い member は検査対象（本番）。
# 検査を外す引数・環境変数・許可リストは作らない（DPOL-30〜32）。
# 規則: T1 5 つの表名の SQL の参照（*.rs・*.sql）/ N1 stub の名前（同）/ N2 同じ語が Cargo.toml のキー・値
#   （ルートは members・exclude の値を除く）/
#   D1 直接の依存 / D2 normal・build の推移の依存 / D3 起点だけ dev も含む推移（REFERENCE は参考）。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能。出力は行の中身と絶対パスを出さない。
# 限界: 実行時に組み立てる SQL・マクロが作るコード・カンマ区切りの 2 つ目以降の表・語の一覧に無い文は見ない。
#   エスケープ（`\x20` 等）の区切り・入れ子のコメントは見ない。コメントや英文も当たる（厳しい側）。起動中の DB は照会しない。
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
    """members に無い Cargo.toml の直接依存と N2 の違反の行。別 workspace の継承は検査不能。"""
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
    words = sorted({x.group(0) for v in toml_strings(manifest) for x in N1.finditer(v)})
    return ["N2 %s [%s]" % (where, w) for w in words]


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


def text_hits(text):
    """(規則, 行番号, 当たった語) の集合。"""
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(pos):
        return bisect.bisect_right(starts, pos)

    hits = set()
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


def inspect(root, files, excluded=EXCLUDED, reference=REFERENCE):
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
    for p in files:
        if p.startswith(SKIP_DIRS):
            continue
        is_link = os.path.islink(os.path.join(root, p))
        if is_link and (p.startswith("crates/") or p.endswith((".rs", ".sql", "Cargo.toml"))):
            raise Cannot("symbolic link: " + p)
        ext = p.rsplit(".", 1)[-1].lower() if "." in p else ""
        if ext not in ("rs", "sql"):
            continue
        owner = max((m for m in members if p.startswith(m + "/")), key=len, default=None)
        text = read_text(root, p)
        hits = text_hits(text)
        if owner in excluded:
            for rule, _, _ in hits:
                ref_hits[(owner, rule)] = ref_hits.get((owner, rule), 0) + 1
            continue
        counts[ext] += 1
        for rule, line, word in sorted(hits, key=lambda h: (h[1], h[0], h[2])):
            bad.append("%s %s:%d [%s]" % (rule, p, line, word))
        n = len(CREATE.findall(text))
        counts["create"] += n
        if p.startswith(SQL_HOME):
            counts["create_home"] += n
    for (owner, rule), n in sorted(ref_hits.items()):
        ref.append("out-of-scope %s: %s=%d" % (owner, rule, n))
    if counts["rs"] + counts["sql"] == 0:
        raise Cannot("no source files in scope")
    if counts["create_home"] == 0:
        raise Cannot("no CREATE TABLE found under " + SQL_HOME + " (the scan would be vacuous)")
    return bad, ref, counts


# --- 自己試験 ---

def fixture():
    files = {"Cargo.toml": ""}
    members = sorted(REQUIRED | {"crates/rp-stub"})
    files["Cargo.toml"] = "[workspace]\nmembers = [%s]\n" % ", ".join('"%s"' % m for m in members)
    for m in members:
        files[m + "/Cargo.toml"] = '[package]\nname = "%s"\n' % m.split("/")[1]
        files[m + "/src/lib.rs"] = "// ok\n"
    files["crates/adapter-pg/src/lib.rs"] = 'const S: &str = "CREATE TABLE IF NOT EXISTS credentials (id text)";\n'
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


def main(root):
    selftest()
    files = git_files(root)
    # 実物の陽性対照: it-harness を検査対象に入れると stub への依存と名前が出る。
    control, _, _ = inspect(root, files, excluded=EXCLUDED - {"crates/it-harness"})
    for rule in ("D1", "N1"):
        if not any(x.startswith(rule + " crates/it-harness/") for x in control):
            say("FAIL positive control: %s not detected in it-harness" % rule)
            return 1
    say("selftest ok (T1, N1, N2, D1-D3, negatives, cannot-inspect, positive control)")
    bad, ref, counts = inspect(root, files)
    for x in ref:
        say("reference: " + x)
    for x in bad:
        say("violation: " + x)
    say("scanned: rs=%(rs)d sql=%(sql)d; CREATE TABLE statements=%(create)d (adapter-pg/src=%(create_home)d)"
        % counts)
    say("scan: " + " ".join("%s=%d" % (r, sum(1 for x in bad if x.startswith(r + " ")))
                            for r in ("T1", "N1", "N2", "D1", "D2", "D3")))
    if bad:
        say("FAIL: console-specific table or stub dependency (SESS-41)")
        return 1
    say("ok: no console-specific table or stub dependency (heuristic scan, not a confirmation of SESS-41)")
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
