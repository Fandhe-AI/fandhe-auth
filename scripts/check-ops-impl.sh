#!/usr/bin/env bash
# 本体の repo に運用の実装が入っていないことを走査する（TASK-719 4/6・LIB-18）。呼び出し元: make ops-impl。
# 規則 F1 配備の定義のファイル / F2 監視の定義のファイル / F3 SQL・migration / R1 実行ファイル / R2 待ち受け・常駐・プロセス制御 /
# R3 DDL・接続 URL の文字列 / D1 監視・通知・migration の crate への依存 / W1 配備のコマンドと environment:。
# 範囲・語の一覧・既存の検査との分担は docs/rules/makefile/ops-impl-contract.md（〔提案〕。決めるのは人。ACPT-7）。
# 引数・環境変数・除外の口は作らない（DPOL-30〜32）。make check には結線していない。
# 限界: 名前と語の発見的な走査で、人のレビュー（TASK-83）の代わりにならず、LIB-18 を確定にしない。
# 出力は規則 ID・相対パス:行・件数だけ（行の中身・絶対パスは出さない）。毎回、先に自己試験を流す。
# 字句の部品は check-core-calls.sh の judge.py を借りる。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（読めない・UTF-8 でない・symlink・submodule・未分類・知らない uses: など。
# 一覧は契約の文書）。
set -euo pipefail
# hook などから継いだ GIT_* で、別の repo や index を走査しないように外す。
unset CDPATH GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE
unset GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# lib.sh・WORK・cleanup・write_judge を借りる（source したときは本体が走らない）。
# shellcheck source=./check-core-calls.sh
source "${DIR}/check-core-calls.sh"

# member の分類。check-crypto-primitives.sh の表と同じにする（起動時に照合し、違えば 2）。
PROD_DIRS=(core secret db-tests client plugin-oidc backend)
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg third-party-host minimal-host)

write_ops() {
  cat >"${WORK}/ops.py" <<'PY'
import os, re, sys, tomllib, unicodedata
from collections import Counter

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import judge
    from judge import Insp, isid, isp
except Exception:
    print("error: cannot load the inspection parts; cannot inspect")
    sys.exit(2)

RULES = ("F1", "F2", "F3", "R1", "R2", "R3", "D1", "W1")
# 走査しない場所（外部取得物・開発支援・submodule）と、知っている最上位のディレクトリ・dev/ の下。
SKIP_PREFIXES = (".agents/", ".claude/", "docs/spec/")
SKIP_PATHS = ("docs/spec",)
TOP_DIRS = ("crates", ".github", "scripts", "docs", "dev")
DEV_DIRS = ("front-proxy", "ledger-store", "postgres")
TEST_DIRS = ("tests/", "benches/", "examples/")

F1_NAME = re.compile(
    r"(?:Dockerfile.*|Containerfile.*|(?:docker-)?compose.*\.ya?ml|Chart\.yaml|kustomization\.ya?ml|"
    r".*\.(?:dockerfile|tf|tfvars|service|timer|socket|conf)|Procfile|fly\.toml)", re.I)
F1_DIRS = {"deploy", "k8s", "helm", "terraform", "ansible"}
F2_NAME = re.compile(r"(?:prometheus|alertmanager).*\.ya?ml", re.I)
F2_DIRS = {"monitoring", "grafana", "prometheus"}
F3_DIRS = {"migrations", "migration"}

R2_IDS = {"TcpListener", "UdpSocket", "UnixListener", "UnixDatagram", "signal_hook", "ctrl_c"}
R2_PAIRS = {("process", "Command"), ("thread", "spawn"), ("thread", "sleep"), ("thread", "Builder")}
R2_GLOBS = {"process", "thread"}
R3_RE = re.compile(
    r"\b(?:create|alter|drop)\s+(?:or\s+replace\s+)?(?:(?:global|local|temp|temporary|unlogged|unique)\s+)*"
    r"(?:table|index|role|database|schema)\b|postgres(?:ql)?://", re.I)
D1_RE = re.compile(r"(?:prometheus|metrics|opentelemetry|sentry|signal-hook|refinery).*|tracing-subscriber|lettre")
BEFORE = r"(?<![A-Za-z0-9_.-])"
AFTER = r"(?=\s|$)"
W1_RE = re.compile(
    BEFORE + r"(?:kubectl|helm|terraform|tofu|ansible-playbook|ansible|flyctl|gcloud|aws|az|ssh|scp|rsync|systemctl|"
    r"docker\s+(?:push|login|stack|service|swarm))" + AFTER)
DOCKER_WORD = re.compile(BEFORE + r"docker(?=\s)")
PUSH_WORD = re.compile(BEFORE + r"(?:--)?push(?![A-Za-z0-9_.-])")
DOCKER_ANY = re.compile(BEFORE + r"(?:--)?(?:push|login|stack|service|swarm)(?![A-Za-z0-9_.-])")
MAKE_PREFIX = re.compile(r"^[\s@+-]+")
ALIAS_LIMIT = 512
RELATIVE = ("self", "crate", "super")
DOCKER_SUB = {"push", "login", "stack", "service", "swarm"}
DOCKER_GROUPS = {"build", "buildx", "builder", "image", "manifest", "compose", "container"}
DOCKER_VALUE_OPTS = {"--context", "-c", "--config", "--host", "-H", "--log-level", "-l", "--tlscacert", "--tlscert", "--tlskey"}
# この repo がいま使う action と再利用 workflow（分類は提案）。版（@sha）の検査は check-ci-complete.sh の担当。
USES_OK = {
    "actions/checkout", "actions/cache/restore", "actions/cache/save",
    "Fandhe-AI/actions/main-red-issue",
    "Fandhe-AI/actions/.github/workflows/ai-review-multi.yml",
    "Fandhe-AI/actions/.github/workflows/update-external.yml",
}
USES_ANY = re.compile(r"""(?<![A-Za-z0-9_-])["']?uses["']?\s*:""")
USES_LINE = re.compile(r"""\s*(?:-\s+)?(["']?)uses\1\s*:\s+(["']?)([^\s"'#{}\[\],&*!|>]+)\2(?:\s+#.*)?\s*""")
# make・lefthook が読む別名。中身を見ないので、あれば検査不能にする。
ALIAS_ENTRY = re.compile(r"(?:gnumakefile|makefile|.*\.mk|\.?lefthook(?:-local)?\.(?:ya?ml|toml|jsonc?))", re.I)
W1_ENV = re.compile(r"""^\s*(?:-\s+)?["']?environment["']?\s*:""")


def file_rules(path):
    """パスだけで決まる規則（F1〜F3）。"""
    parts = path.split("/")
    name, dirs = parts[-1], {d.lower() for d in parts[:-1]}
    out = []
    if F1_NAME.fullmatch(name) or dirs & F1_DIRS:
        out.append("F1")
    if F2_NAME.fullmatch(name) or dirs & F2_DIRS:
        out.append("F2")
    if name.lower().endswith(".sql") or dirs & F3_DIRS:
        out.append("F3")
    return out


def is_workflow(path):
    """.github/ の YAML（workflow と composite action）。"""
    return path.startswith(".github/") and path.endswith((".yml", ".yaml"))


def is_entry(path):
    return is_workflow(path) or path in ("Makefile", "lefthook.yml")


def is_runbook(path):
    return path.startswith("docs/approver-procedures/") or (path.startswith("docs/") and "runbook" in path.lower())


def logical_lines(text):
    """(始まりの行, つないだ候補, 物理行)。`\\` の継続は、空白なし（shell）と空白あり（make）の両方でつなぐ。"""
    buf, phys = [], []
    for no, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not buf and line.lstrip().startswith("#"):
            continue
        phys.append((no, line))
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield phys[0][0], ("".join(buf), " ".join(buf)), phys
        buf, phys = [], []
    if buf:
        yield phys[0][0], ("".join(buf), " ".join(buf)), phys


def docker_hit(line):
    """W1_RE に足す検出。全体のオプションを飛ばしてサブコマンドを見る。push・--push は論理行の後ろ全体。"""
    for m in DOCKER_WORD.finditer(line):
        rest = line[m.end():].split()
        # オプションの値に空白が入ると飛ばせないので、直後がオプションなら後ろ全体を見る（多めに当たる）。
        if rest and rest[0].startswith("-") and DOCKER_ANY.search(line[m.end():]):
            return True
        while rest and rest[0].startswith("-"):
            rest = rest[2 if rest[0] in DOCKER_VALUE_OPTS else 1:]
        sub = re.match(r"[A-Za-z]*", rest[0]).group() if rest else ""
        if sub in DOCKER_SUB or (sub in DOCKER_GROUPS and PUSH_WORD.search(" ".join(rest[1:]))):
            return True
    return False


def both(line):
    """引用符を外す前と後。"""
    return (line, line.replace('"', "").replace("'", ""))


def w1_lines(path, text):
    def forms(line):
        """Makefile は、レシピの接頭辞（@ + -）を外した形も見る。"""
        extra = both(MAKE_PREFIX.sub("", line)) if path == "Makefile" else ()
        return both(line) + extra

    out = set()
    for start, variants, phys in logical_lines(text):
        hits = {no for no, line in phys if not line.lstrip().startswith("#")
                and (any(W1_RE.search(x) for x in forms(line)) or (is_workflow(path) and W1_ENV.match(line)))}
        if not hits and any(W1_RE.search(x) or docker_hit(x) for v in variants for x in forms(v)):
            hits = {start}
        out |= hits
    return sorted(out)


def entry_errors(path, text):
    """中身を読み切れない入口（知らない・読めない uses:、Makefile の include）。"""
    out = []
    if re.search(r"\r(?!\n)|[\x85\u2028\u2029]", text):
        out.append("%s: unsupported line break" % path)
    if path == "lefthook.yml":
        # 字下げ・フロー形式・`?` の複合キーを問わず当てる（多めに当たる側）。
        ext = re.compile(r"""(?<![A-Za-z0-9_-])(["']?)(?:extends|remotes)\1\s*:|\?\s*["']?(?:extends|remotes)(?![A-Za-z0-9_-])""")
        out.extend("%s:%d: extends or remotes" % (path, no) for no, line in enumerate(text.split("\n"), 1)
                    if not line.lstrip("\ufeff \t").startswith("#") and ext.search(line))
    if is_workflow(path):
        for no, line in enumerate(text.split("\n"), 1):
            line = line.rstrip("\r")
            if line.lstrip().startswith("#") or not USES_ANY.search(line):
                continue
            m = USES_LINE.fullmatch(line)
            if not m:
                out.append("%s:%d: unreadable uses" % (path, no))
            elif m.group(3).split("@")[0] not in USES_OK:
                out.append("%s:%d: uses not in allow list" % (path, no))
    if path == "Makefile":
        inc = re.compile(r"\s*(?:-include|sinclude|include)\b")
        out.extend("%s:%d: include" % (path, no) for no, v, _ in logical_lines(text) if inc.match(v[1]))
    return out


def bad_path(path):
    return any(unicodedata.category(c) in ("Cc", "Cf") for c in path)


def uses(toks):
    """use の文を展開する。(項目, 文の範囲)。"""
    ents, spans, i = [], [], 0
    while i < len(toks):
        if (isid(toks, i, "use") and not isp(toks, i + 1, "<") and not isp(toks, i - 1, ".")
                and not isp(toks, i - 1, ":")):
            found, j = judge.parse_use(toks, i + 1)
            ents.extend(found)
            spans.append((i, j))
            i = j
        else:
            i += 1
    return ents, spans


def code_hits(toks):
    """R2・R3 の [(規則, 行)]。修飾付きのパス・use の波括弧・別名を展開して見る。"""
    out, aliases = [], {}
    ents, spans = uses(toks)
    for path, alias, glob, line in ents:
        if not glob and alias and alias != "_":
            aliases.setdefault(alias, set()).add(tuple(path))

    def expand(chain):
        """別名を解いた候補（幅優先。同じ候補は 1 回、同じ名前は 1 経路で 1 回）。多すぎれば検査不能。"""
        queue = [(tuple(chain), frozenset())]
        found = {queue[0][0]}
        for c, used in queue:
            yield c
            nexts = [(c[1:], used)] if len(c) > 1 and c[0] in RELATIVE else []
            if c and c[0] not in used:
                nexts.extend((p + c[1:], used | {c[0]}) for p in sorted(aliases.get(c[0], ())))
            for n, u in nexts:
                if n not in found:
                    if len(found) >= ALIAS_LIMIT:
                        raise Insp("alias-expansion-limit")
                    found.add(n)
                    queue.append((n, u))

    cache = {}

    def r2(chain):
        key = tuple(chain)
        if key not in cache:
            cache[key] = any(p in R2_PAIRS for c in expand(key) for p in zip(c, c[1:]))
        return cache[key]

    for path, alias, glob, line in ents:
        if r2(path) or (glob and any(c and c[-1] in R2_GLOBS for c in expand(path))):
            out.append(("R2", line))
    for t in toks:
        if t[0] == "id" and t[1] in R2_IDS:
            out.append(("R2", t[2]))
        elif t[0] == "str" and R3_RE.search(t[1]):
            out.append(("R3", t[2]))
    inside = {k for a, b in spans for k in range(a, b)}
    i = 0
    while i < len(toks):
        if i in inside or not isid(toks, i):
            i += 1
            continue
        chain, line, j = [toks[i][1]], toks[i][2], i + 1
        while isp(toks, j, ":") and isp(toks, j + 1, ":") and isid(toks, j + 2):
            chain.append(toks[j + 2][1])
            j += 3
        if r2(chain):
            out.append(("R2", line))
        i = j
    return out


def dep_hits(doc, ws):
    """D1: 通常・build の依存（target.* を含む。dev は除く）の実体の名前。"""
    wsd = (ws.get("workspace") or {}).get("dependencies") or {}
    tables = [doc] + list((doc.get("target") or {}).values())
    out = []
    for t in tables:
        for key in ("dependencies", "build-dependencies", "build_dependencies"):
            for name, val in (t.get(key) or {}).items():
                if isinstance(val, dict) and val.get("workspace") is True:
                    if name not in wsd:
                        raise Insp("unresolved-workspace-dependency %s" % name)
                    val = wsd[name]
                real = val.get("package", name) if isinstance(val, dict) else name
                if D1_RE.fullmatch(real.replace("_", "-")):
                    out.append(real)
    return out


def scan_crate(member, files, manifest, ws, prod):
    """files: member 内の相対パス -> 本文（*.rs）。戻り値は ([(規則, 相対パス, 行)], 誤り)。"""
    found, err = [], []
    try:
        doc = tomllib.loads(manifest)
        found.extend(("D1", member + "/Cargo.toml", 0) for _ in dep_hits(doc, ws))
    except tomllib.TOMLDecodeError:
        return found, ["%s/Cargo.toml: toml" % member]
    except Insp as e:
        return found, ["%s/Cargo.toml: %s" % (member, e)]
    bins = doc.get("bin") or []
    found.extend(("R1", member + "/Cargo.toml", 0) for _ in bins)
    found.extend(("R1", "%s/%s" % (member, f), 0) for f in sorted(files)
                  if f == "src/main.rs" or f.startswith("src/bin/"))
    if prod:
        lib = doc.get("lib")
        if isinstance(lib, dict) and "path" in lib:
            err.append("%s/Cargo.toml: lib-path" % member)
        if isinstance((doc.get("package") or {}).get("build"), str):
            err.append("%s/Cargo.toml: build-path" % member)
        if any(isinstance(b, dict) and not str(b.get("path", "src/")).startswith("src/") for b in bins):
            err.append("%s/Cargo.toml: bin-path" % member)
        if "src/lib.rs" not in files and "src/main.rs" not in files:
            err.append("%s/src/lib.rs: missing" % member)
        err.extend("%s/%s: unknown-location" % (member, f) for f in sorted(files)
                    if not f.startswith(("src/",) + TEST_DIRS) and f != "build.rs")
    lexed, picked = {}, {}
    for f, text in sorted(files.items()):
        if prod and f.startswith(TEST_DIRS):
            continue
        try:
            lexed[f] = judge.lex(text)
            if prod:
                bad = judge.forbidden_forms(lexed[f])
                if bad:
                    raise Insp(bad)
                picked[f] = judge.split_tokens(lexed[f])[0]
            else:
                picked[f] = lexed[f]
        except Insp as e:
            err.append("%s/%s: %s" % (member, f, e))
    test_only = set()
    if prod and not err and "src/lib.rs" in lexed:
        src = {f: files[f] for f in lexed if f.startswith("src/")}
        reached, e1 = judge.reach(src, lexed, lambda t: judge.split_tokens(t)[0])
        full, e2 = judge.reach(src, lexed, lambda t: t)
        err.extend("%s/%s" % (member, x) for x in sorted(set(e1 + e2)))
        # cfg(test) の mod からだけたどれるファイルは合否に入れない。どこからもたどれないファイルは入れる。
        test_only = full - reached
    for f, toks in sorted(picked.items()):
        if f in test_only:
            continue
        try:
            found.extend((r, "%s/%s" % (member, f), n) for r, n in code_hits(toks))
        except Insp as e:
            err.append("%s/%s: %s" % (member, f, e))
    return found, err


def scan(paths, texts, links, prod_dirs, test_dirs, subrepos=()):
    """paths: 相対パスの一覧。texts: 読んだ本文。links: symlink。subrepos: gitlink とディレクトリ。
    戻り値は (違反, 検査不能, 参考件数, 手順書)。"""
    viol, err, ref, books = [], [], Counter(), []
    scope = [p for p in paths if p not in SKIP_PATHS and not p.startswith(SKIP_PREFIXES)]
    err.extend("%s: symlink" % p for p in scope if p in links)
    nested = {p for p in scope if p in subrepos or p.endswith("/")}
    err.extend("%s: submodule or nested repository" % p for p in sorted(nested))
    scope = [p for p in scope if p not in nested]
    for p in scope:
        name = p.split("/")[-1]
        if p not in ("Makefile", "lefthook.yml") and (name == "Makefile" or ALIAS_ENTRY.fullmatch(name)):
            err.append("%s: unscanned make or lefthook file" % p)
    try:
        ws = tomllib.loads(texts.get("Cargo.toml", ""))
        members = (ws.get("workspace") or {}).get("members")
    except tomllib.TOMLDecodeError:
        ws, members = {}, None
    err.extend("Cargo.toml: root-%s" % k for k in ("package", "bin", "lib") if k in ws)
    if (not isinstance(members, list) or not members
            or not all(isinstance(m, str) and re.fullmatch(r"crates/[A-Za-z0-9_-]+", m) for m in members)):
        return viol, err + ["workspace-members-unreadable"], ref, books
    for m in members:
        name = m[len("crates/"):]
        if (name in prod_dirs) == (name in test_dirs):
            err.append("%s: member not classified (PROD_DIRS or TEST_ONLY_DIRS)" % m)
        if m + "/Cargo.toml" not in texts:
            err.append("%s: Cargo.toml missing" % m)
    crate_files = {m: {} for m in members}
    for p in scope:
        parts = p.split("/")
        member = "/".join(parts[:2])
        if len(parts) > 1 and parts[0] not in TOP_DIRS:
            err.append("%s: unknown top-level directory" % p)
            continue
        if parts[0] == "crates" and (len(parts) < 3 or member not in crate_files):
            err.append("%s: outside-members" % p)
            continue
        if parts[0] == "dev" and (len(parts) < 3 or parts[1] not in DEV_DIRS):
            err.append("%s: unknown location under dev/" % p)
            continue
        if parts[0] == "crates" and parts[1] in prod_dirs and len(parts) > 3 and parts[-1] == "Cargo.toml":
            err.append("%s: nested-manifest" % p)
        for r in file_rules(p):
            if parts[0] == "dev":
                ref[r] += 1
            else:
                viol.append((r, p, 0))
        if is_runbook(p):
            books.append(p)
        if parts[0] == "crates" and p.endswith(".rs") and p in texts:
            crate_files[member][p[len(member) + 1:]] = texts[p]
        if is_entry(p) and p in texts:
            viol.extend(("W1", p, n) for n in w1_lines(p, texts[p]))
            err.extend(entry_errors(p, texts[p]))
    for m in sorted(members):
        if m + "/Cargo.toml" not in texts:
            continue
        name = m[len("crates/"):]
        prod = name in prod_dirs
        found, e = scan_crate(m, crate_files[m], texts[m + "/Cargo.toml"], ws, prod)
        if prod:
            viol.extend(found)
            err.extend(e)
        else:
            ref.update(r for r, _, _ in found)
            ref["cannot-inspect"] += len(e)
    return viol, err, ref, books


def selftest():
    bad = []
    ws = '[workspace]\nmembers = ["crates/core", "crates/stub"]\n[workspace.dependencies]\nm = { package = "metrics" }\n'
    mf = "[package]\nname = \"x\"\n"
    base = {"Cargo.toml": ws, "crates/core/Cargo.toml": mf, "crates/core/src/lib.rs": "",
            "crates/stub/Cargo.toml": mf, "crates/stub/src/lib.rs": ""}

    def run(extra=None, links=(), subs=()):
        t = dict(base)
        t.update(extra or {})
        return scan(sorted(set(t) | set(links) | set(subs)), t, set(links), ("core",), ("stub",), set(subs))

    def rules(**kw):
        v, e, _, _ = run(**kw)
        return ["insp"] if e else sorted({x[0] for x in v})

    def lib(src):
        return {"crates/core/src/lib.rs": src}

    def cargo(dep):
        return {"crates/core/Cargo.toml": mf + dep}

    wf = ".github/workflows/x.yml"
    pos = [
        ("dockerfile", {"Dockerfile": ""}, "F1"), ("compose", {"docs/docker-compose.yml": ""}, "F1"),
        ("conf", {"crates/core/a.conf": ""}, "F1"), ("deploy-dir", {"scripts/deploy/a.sh": ""}, "F1"),
        ("prometheus", {"prometheus.yml": ""}, "F2"), ("grafana-dir", {"docs/grafana/a.json": ""}, "F2"),
        ("sql", {"crates/core/a.sql": ""}, "F3"), ("migrations", {"docs/migrations/a.txt": ""}, "F3"),
        ("main", {"crates/core/src/main.rs": "fn main() {}"}, "R1"),
        ("bin-dir", {"crates/core/src/bin/a.rs": "fn main() {}"}, "R1"),
        ("bin-table", cargo('[[bin]]\nname = "a"\npath = "src/a.rs"\n'), "R1"),
        ("listener", lib("use std::net::{IpAddr, TcpListener};"), "R2"),
        ("udp", lib("fn f() { std::net::UdpSocket::bind(a); }"), "R2"),
        ("command", lib("use std::process::{self, Command};"), "R2"),
        ("command-path", lib("use std::process; fn f() { process::Command::new(a); }"), "R2"),
        ("thread-alias", lib("use std::thread as t; fn f() { t::spawn(a); }"), "R2"),
        ("thread-brace", lib("use std::thread::{sleep, Builder};"), "R2"),
        ("thread-glob", lib("use std::thread::*;"), "R2"),
        ("signal", lib("fn f() { tokio::signal::ctrl_c(); }"), "R2"),
        ("ddl", lib('const A: &str = "CREATE TABLE t (a int)";'), "R3"),
        ("ddl-raw", lib('const A: &str = r#"drop\n  role x"#;'), "R3"),
        ("ddl-index", lib('const A: &str = "create unique index i on t";'), "R3"),
        ("url", lib('const A: &str = "postgresql://h/d";'), "R3"),
        ("dep", cargo('[dependencies]\nprometheus-client = "1"\n'), "D1"),
        ("dep-alias", cargo('[dependencies]\nx = { package = "lettre", version = "1", optional = true }\n'), "D1"),
        ("dep-target", cargo("[target.'cfg(unix)'.dependencies]\nsignal-hook = \"1\"\n"), "D1"),
        ("dep-build", cargo('[build-dependencies]\nrefinery = "1"\n'), "D1"),
        ("dep-workspace", cargo("[dependencies]\nm = { workspace = true }\n"), "D1"),
        ("kubectl", {wf: "  run: kubectl apply -f a\n"}, "W1"),
        ("environment", {wf: "    environment: production\n"}, "W1"),
        ("docker-push", {"Makefile": "\tdocker push x\n"}, "W1"),
        ("ssh", {"lefthook.yml": "  run: /usr/bin/ssh h\n"}, "W1"),
        ("quoted", {"Makefile": '\t"kubectl" apply\n'}, "W1"),
        ("quote-adjacent", {"Makefile": "\ta'ssh h'\n"}, "W1"),
        ("dash-kubectl", {"Makefile": "\t-kubectl delete x\n"}, "W1"),
        ("at-dash-kubectl", {"Makefile": "\t@-kubectl apply\n"}, "W1"),
        ("dash-docker", {"Makefile": "\t-docker push x\n"}, "W1"),
        ("context-expr", {wf: "  run: docker --context ${{ env.X }} push x\n"}, "W1"),
        ("context-quoted", {"Makefile": '\tdocker --context "a b" push x\n'}, "W1"),
        ("at-docker", {"Makefile": "\t@docker push x\n"}, "W1"),
        ("at-login", {"Makefile": "\t-@docker login\n"}, "W1"),
        ("assigned", {"Makefile": 'C="docker push x"\n'}, "W1"),
        ("sh-c", {"Makefile": "\tsh -c'docker push x'\n"}, "W1"),
        ("bracket", {wf: "  run: [docker push x]\n"}, "W1"),
        ("push-after-subshell", {"Makefile": "\tdocker buildx build -t a:$(git rev-parse HEAD) --push .\n"}, "W1"),
        ("push-after-expr", {wf: "  run: docker buildx build -t ${{ a || b }} --push\n"}, "W1"),
        ("environment-continued", {wf: "  a: \\\n    environment: x\n"}, "W1"),
        ("relative-alias", lib("use std::process as p; mod m { use super::p::Command; }"), "R2"),
        ("buildx", {wf: "  run: docker buildx build -t a --push .\n"}, "W1"),
        ("docker-context", {"Makefile": "\tdocker --context p push x\n"}, "W1"),
        ("continued", {wf: "  run: |\n    docker \\\n      push x\n"}, "W1"),
        ("continued-word", {"Makefile": "\tkube\\\nctl apply\n"}, "W1"),
        ("composite", {".github/actions/a/action.yml": "  run: helm upgrade a\n"}, "W1"),
        ("alias-chain", lib("use std::process as p; use p::Command;"), "R2"),
        ("alias-twice", lib("use std::thread as a; use a as b; fn f() { b::spawn(x); }"), "R2"),
        ("alias-glob", lib("use std::thread as t; use t::*;"), "R2"),
        ("alias-multi", lib("mod a { use std::thread as t; fn f() { t::spawn(x); } } mod b { use x::y as t; }"), "R2"),
        ("upper-dockerfile", {"docs/a.Dockerfile": ""}, "F1"), ("upper-dir", {"scripts/Deploy/a": ""}, "F1"),
        ("upper-prometheus", {"Prometheus.YML": ""}, "F2"),
    ]
    for name, extra, want in pos:
        if rules(extra=extra) != [want]:
            bad.append("positive " + name)
    neg = [
        ("comment", lib('// TcpListener "drop table"\n/* std::thread::spawn */')),
        ("cfg-test", lib('#[cfg(test)]\nmod t { use std::net::TcpListener; const A: &str = "drop table t"; }')),
        ("cfg-test-file", {"crates/core/src/lib.rs": "#[cfg(test)]\nmod t;",
                            "crates/core/src/t.rs": "fn f() { std::thread::spawn(a); }"}),
        ("tests-dir", {"crates/core/tests/a.rs": "fn f() { std::thread::spawn(a); }"}),
        ("panicking", lib("fn f() { std::thread::panicking(); }")),
        ("ipaddr", lib("use std::net::IpAddr;")),
        ("process-exit", lib("fn f() { std::process::abort(); }")),
        ("docker-version", {wf: "  docker version --format x\n  docker compose version\n"}),
        ("aws-lc", {"Makefile": "\techo aws-lc-rs\n"}),
        ("yaml-comment", {wf: "  # kubectl apply\n"}),
        ("dev-dep", cargo('[dev-dependencies]\nmetrics = "1"\n')),
        ("skipped", {".claude/Dockerfile": "", "docs/spec/a.sql": ""}),
        ("lefthook-comment", {"lefthook.yml": "# extends: a\n  # remotes:\n"}),
        ("uses-ok", {wf: "    - uses: actions/checkout@0 # v1\n      uses: 'actions/cache/save@0'\n"}),
        ("docker-options", {"Makefile": "\tdocker --context p version\n\tdocker build .\n\tgit push\n"}),
        ("alias-cycle", lib("use a as b; use b as a; fn f() { a::c(); }")),
        ("test-nested-manifest", {"crates/stub/fuzz/Cargo.toml": mf}),
    ]
    for name, extra in neg:
        if rules(extra=extra) != []:
            bad.append("negative " + name)
    v, e, ref, books = run(extra={"dev/postgres/compose.yaml": "", "crates/stub/src/main.rs":
                                  "use std::net::TcpListener; fn main() {}", "docs/a-runbook.md": ""})
    if v or e or ref["F1"] != 1 or ref["R1"] != 1 or ref["R2"] != 1 or books != ["docs/a-runbook.md"]:
        bad.append("informational counts")
    for name, kw in (
        ("unclassified", dict(extra={"Cargo.toml": ws.replace('"crates/stub"', '"crates/web"'),
                                      "crates/web/Cargo.toml": mf})),
        ("outside-members", dict(extra={"crates/x/src/lib.rs": ""})),
        ("top-level", dict(extra={"infra/a.txt": ""})),
        ("dev-unknown", dict(extra={"dev/x/a.txt": ""})),
        ("unterminated", dict(extra=lib('const A: &str = "x;'))),
        ("include-macro", dict(extra=lib('include!("a");'))),
        ("symlink", dict(links=("docs/a",))),
        ("toml", dict(extra={"crates/core/Cargo.toml": "["})),
        ("unreadable-members", dict(extra={"Cargo.toml": ""})),
        ("gitlink", dict(subs=("docs/sub",))),
        ("nested-repo", dict(extra={"docs/n/": ""})),
        ("uses-unknown", dict(extra={wf: "    - uses: a/b@0\n"})),
        ("uses-local", dict(extra={wf: "    uses: ./.github/actions/a\n"})),
        ("uses-flow", dict(extra={wf: "    - {uses: actions/checkout@0}\n"})),
        ("uses-next-line", dict(extra={wf: "    uses:\n      actions/checkout@0\n"})),
        ("gnumakefile", dict(extra={"GNUmakefile": ""})),
        ("mk", dict(extra={"scripts/a.mk": ""})),
        ("lefthook-local", dict(extra={"lefthook-local.yml": ""})),
        ("dot-lefthook", dict(extra={".lefthook.yml": ""})),
        ("include", dict(extra={"Makefile": "-include a\n"})),
        ("root-package", dict(extra={"Cargo.toml": ws + '[package]\nname = "r"\n'})),
        ("root-bin", dict(extra={"Cargo.toml": ws + '[[bin]]\nname = "r"\n'})),
        ("root-lib", dict(extra={"Cargo.toml": ws + "[lib]\n"})),
        ("nested-manifest", dict(extra={"crates/core/x/Cargo.toml": mf})),
        ("alias-explosion", dict(extra=lib("".join(
            "use a%d::x as a%d; use a%d::y as a%d; " % (i + 1, i, i + 1, i) for i in range(24)) + "fn f() { a0::z(); }"))),
        ("bare-cr", dict(extra={"Makefile": "#\r\tkubectl apply\n"})),
        ("nel", dict(extra={"Makefile": "#\x85\tkubectl apply\n"})),
        ("line-separator", dict(extra={"lefthook.yml": "#\u2028run: x\n"})),
        ("paragraph-separator", dict(extra={wf: "#\u2029run: x\n"})),
        ("lefthook-indented", dict(extra={"lefthook.yml": "  extends:\n    - a.yml\n"})),
        ("lefthook-flow", dict(extra={"lefthook.yml": "{min_version: 1, extends: [a.yml]}\n"})),
        ("lefthook-flow-quoted", dict(extra={"lefthook.yml": '{"remotes": []}\n'})),
        ("lefthook-complex-key", dict(extra={"lefthook.yml": "? extends\n: [a.yml]\n"})),
        ("lefthook-dash", dict(extra={"lefthook.yml": "- remotes: []\n"})),
        ("lefthook-extends", dict(extra={"lefthook.yml": "extends:\n  - a.yml\n"})),
        ("lefthook-remotes", dict(extra={"lefthook.yml": '"remotes": []\n'})),
    ):
        if rules(**kw) != ["insp"]:
            bad.append("cannot-inspect " + name)
    if not (bad_path("a\x01") and bad_path("a\u202eb")) or bad_path("docs/あ.md"):
        bad.append("path characters")
    if guard(lambda: run(extra={"crates/core/Cargo.toml": "dependencies = 1\n"}), quiet=True) != 2:
        bad.append("unexpected exception")
    return bad


def guard(fn, quiet=False):
    """想定外の例外は固定の文言と 2（traceback と絶対パスを出さない）。"""
    try:
        fn()
        return 0
    except Exception:
        if not quiet:
            print("error: unexpected failure while inspecting; cannot inspect")
        return 2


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
    if any(bad_path(p) for p in paths):
        print("error: control or format character in path")
        sys.exit(2)
    with open(sys.argv[6], "rb") as fh:
        subrepos = {x.split(b"\t", 1)[1].decode("utf-8") for x in fh.read().split(b"\0") if x.startswith(b"160000 ")}
    errors, texts, links = [], {}, set()
    for p in paths:
        full = os.path.join(root, p)
        if p in SKIP_PATHS or p.startswith(SKIP_PREFIXES):
            continue
        if os.path.islink(full):
            links.add(p)
        elif os.path.isdir(full):
            subrepos.add(p)
        elif p in subrepos:
            continue
        elif (is_entry(p) or p == "Cargo.toml"
              or (p.startswith("crates/") and (p.endswith(".rs") or p.endswith("/Cargo.toml")))):
            try:
                with open(full, "rb") as fh:
                    texts[p] = fh.read().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                errors.append("%s: unreadable" % p)
    viol, err, ref, books = scan(paths, texts, links, prod_dirs, test_dirs, subrepos)
    errors.extend(err)
    count = Counter(r for r, _, _ in viol)
    for r, p, n in sorted(viol):
        print("%s %s:%d" % (r, p, n) if n else "%s %s" % (r, p))
    for x in errors:
        print("error: %s" % x)
    print("violations: %s" % " ".join("%s=%d" % (r, count[r]) for r in RULES))
    print("reference hits (informational): %s" % " ".join("%s=%d" % (r, ref[r]) for r in RULES if r != "W1"))
    print("reference cannot-inspect (informational)=%d" % ref["cannot-inspect"])
    print("runbook documents (informational)=%d" % len(books))
    for p in books:
        print("runbook: %s" % p)
    sys.exit(2 if errors else (1 if viol else 0))


if __name__ == "__main__":
    sys.exit(guard(main))
PY
}

# 分類の表が check-crypto-primitives.sh と違えば、範囲の穴を作らないために 2 で止める。
check_tables() {
  local name mine theirs
  for name in PROD_DIRS TEST_ONLY_DIRS; do
    mine="$(grep "^${name}=(" "${DIR}/check-ops-impl.sh" 2>/dev/null)" || mine=""
    theirs="$(grep "^${name}=(" "${DIR}/check-crypto-primitives.sh" 2>/dev/null)" || theirs=""
    if [ -z "${mine}" ] || [ "${mine}" != "${theirs}" ]; then
      log "error: ${name} differs from check-crypto-primitives.sh; cannot inspect"
      exit 2
    fi
  done
}

# 関数名は借りた check-core-calls.sh の main と分ける。
ops_main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in git grep mktemp python3 rm; do
    require_cmd "${c}" || exit 2
  done
  cd "${ROOT_DIR}" 2>/dev/null || {
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  }
  check_tables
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
  write_ops
  local rc=0 line out
  out="$(python3 -I "${WORK}/ops.py" selftest)" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${out}" | while IFS= read -r line; do log "${line}"; done
    log "error: selftest failed"
    if [ "${rc}" -ne 1 ]; then rc=2; fi
    exit "${rc}"
  fi
  log "selftest ok"
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  git -C "${ROOT_DIR}" ls-files -z --stage >"${WORK}/stage.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  rc=0
  out="$(python3 -I "${WORK}/ops.py" scan "${ROOT_DIR}" "${WORK}/files.lst" "${PROD_DIRS[*]}" "${TEST_ONLY_DIRS[*]}" "${WORK}/stage.lst")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do if [ -n "${line}" ]; then log "${line}"; fi; done
  case "${rc}" in
    0) log "ok: no operations implementation found by these rules in this range (heuristic; LIB-18)" ;;
    1) log "FAIL: an operations implementation may be in this repository (LIB-18)" ;;
    *)
      rc=2
      log "error: cannot inspect (see errors above)"
      ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  ops_main "$@"
fi
