#!/usr/bin/env bash
# 試験用の経路を示す feature 定義・cfg の分岐（2/8・#362）と、環境変数・設定・引数・ヘッダの入力の経路（3/8・#363）を走査する（TASK-676・DPOL-28・DPOL-30・DPOL-32・HOST-22）。
# 呼び出し元: `make test-paths` と `make check`（CI の `check` ジョブ。8/8・#368）。検査を外す引数・環境変数・個別ファイルの除外は、下の E4 の 1 件のほかは作らない。
# 規則 ID・語の表・既知の cfg 名の表・名前は〔提案〕で暫定（Claude の案。決めるのは人。ACPT-7）。許可リストは、利用者が認めた下の 1 件だけ（承認は人の記録の後）。
# E4 の例外（利用者の決定。2026-12-24。D-2026-12-24-7）: 外へ送る側の crates/plugin-oidc/src/outbound.rs の本番の通常の文字列リテラル（接頭辞・エスケープの無いもの）
#   content-type・accept・authorization だけを E4 に数えない。パスと名前の完全一致で、当たった件数と位置を出す。どれかが実体に無ければ検査不能（2）にする。
#   期限は置かず、ファイルを移す・名前を足す・この規則を変えるときに人が見直す。
#   F1 feature の定義名・値・`features = [...]`・暗黙の feature の名前が語の表に当たる（V・L・S・M の語は部分一致、一般の語は `-` 区切りの完全一致）
#   F2 cfg の述語の `feature = "x"` の x が語の表に当たる
#   F3 ソースの `feature = "x"` の x が、そのメンバーの feature として未定義（RUSTFLAGS の --cfg で入れられる経路になる）
#   F4 既知の cfg 名の表に無い原子（manifest の check-cfg・target の cfg・build.rs の rustc-cfg 出力を含む）
#   F5 `any(test|doctest, 他)` の形の述語、`debug_assertions` を含む述語
#   E1 環境変数 / E2 設定ファイル・fs / E3 引数 / E4 要求のヘッダ名・型 / E5 ビルド時の値（env!・include*!・build.rs の環境変数） / E6 標準入力・process・socket・`use std::*`
#   E は `::` のパスで照合し（`use` は展開）、本番の領域（mod の木で届き cfg(test) の項目の外）だけ合否に入れる。`list I4` は設定の口の一覧で合否に入れない。
#   自己試験に `POC_MUTATION` を 1 件として検出する対照を含む（7/8・#367）。
#   `list I5` は環境変数の読み取りの一覧（4/8・#364）で合否に入れない。件数 2 行は 0 件でも出し、名前は全体が大文字の識別子のリテラルだけ出す（他は (non-literal)）。
#   `list I7` は検証を外す語・試験用ログインの語・ログインを省く分岐の語の一覧（6/8・#366）で合否に入れない。語ごとの件数は 0 件でも出す。文字列は名前を `-` にし中身を出さない。意味は判定しない。
#   `list I6` は scope とクレームの対応表の一覧（5/8・#365）で合否に入れない。件数 2 行は 0 件でも出し、名前は識別子か語の表の語だけ出す。
# 合否は PROD_DIRS（+ ルートの Cargo.toml）。TEST_ONLY_DIRS は `T:` 接頭辞の参考で合否に入れない。範囲は表 1 つで変える（未決）。
# L の語は crates/e2e-harness/tests/prod_feature_scan.rs の LOGIN_FEATURES・prod_build_scan.rs の LOGIN_WORDS に揃える。
# 述語は字句解析して閉じ括弧まで読む（複数行の cfg_attr を数える）。文字列・コメントの中は数えない。毎回、先に自己試験を流す。
# 限界: E は表に無い crate 名・ヘッダ名・マクロが作るコード・依存の内部・定数の連結で作る名前・別名の型の先が見えない。マクロが作る属性・include!・#[path]（src では検査不能）・`target.<triple>` 形のキー（`cfg(` で始まるキーだけ読む）・RUSTFLAGS の実行時の値・解決後の feature 集合（prod_feature_scan.rs の担当）・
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
TEST_ONLY_DIRS=(rp-stub console-stub it-harness e2e-harness load-harness trial-deps adapter-pg third-party-host minimal-host)

WORK=""
cleanup() { [ -n "${WORK}" ] && rm -rf "${WORK}" 2>/dev/null || true; }

write_judge() {
  cat >"${WORK}/judge.py" <<'PY'
import os, re, sys, tomllib

V_WORDS = ["disable", "skip_", "bypass", "no_csrf", "insecure", "allow_all", "without_gate", "no_gate", "unchecked"]
L_WORDS = ["test-login", "test_login", "testlogin", "poc6-test", "poc6_test"]
S_WORDS = ["skip_login", "login_bypass", "no_auth", "noauth", "auto_login", "fake_login"]
M_WORDS = ["mutation", "poc"]
SUBSTR = V_WORDS + L_WORDS + S_WORDS + M_WORDS
WORDS = {"test", "mock", "fake", "stub", "dummy", "fault", "inject", "debug", "danger", "dev", "http", "localhost", "loopback"}
KNOWN = {"feature", "test", "doctest", "doc", "debug_assertions", "overflow_checks", "panic", "proc_macro", "unix", "windows",
            "miri", "ub_checks", "relocation_model", "sanitize", "fmt_debug", "clippy", "rustfmt"}
KNOWN_RE = re.compile(r"^target_(arch|os|family|env|endian|pointer_width|vendor|abi|feature|has_atomic|has_atomic_equal_alignment|has_atomic_load_store|thread_local)$")
DEPS = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")
RULES = ("F1", "F2", "F3", "F4", "F5", "E1", "E2", "E3", "E4", "E5", "E6")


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
class Plain(str):
    """接頭辞（b・c・r）もエスケープも無い通常の文字列リテラルの中身の印（E4 の例外だけが見る）。"""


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
            body = src[i + 1:j]
            toks.append(("str", unescape(body) if "\\" in body else Plain(body), line))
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
    toks = lex(src)
    return find_cfgs_t(toks, match_map(toks))


def find_cfgs_t(toks, mp):
    """(行, 述語) の一覧。"""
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


# ---- E: 入力の経路（TASK-676 3/8。本番の領域は mod の木と cfg(test) の範囲で決める）----
ENV_CRATES = {"dotenvy", "dotenv", "envy", "envconfig", "env_logger"}
FS_CRATES = {"config", "figment", "toml", "toml_edit", "confy"}
ARG_CRATES = {"clap", "argh", "pico_args", "structopt", "lexopt", "getopts"}
HDR_TYPES = {"HeaderMap", "HeaderName", "HeaderValue"}
SOCKETS = {"TcpStream", "TcpListener", "UdpSocket", "UnixStream", "UnixListener", "UnixDatagram"}
IPOK = {"IpAddr", "Ipv4Addr", "Ipv6Addr", "SocketAddr", "SocketAddrV4", "SocketAddrV6", "AddrParseError", "Ipv6MulticastScope"}
MACROS = {"env", "option_env", "include", "include_str", "include_bytes"}
HDR_NAMES = {"host", "authorization", "cookie", "origin", "referer", "user-agent", "forwarded", "dpop", "content-type",
    "content-length", "accept", "accept-language", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
    "sec-fetch-user", "upgrade-insecure-requests"}
RESP_ONLY = {"x-frame-options", "x-content-type-options", "x-xss-protection", "x-permitted-cross-domain-policies",
    "x-download-options", "x-dns-prefetch-control", "x-robots-tag"}
XHDR = re.compile(r"x-[a-z0-9-]+")
# E4 の例外（利用者の決定。上の注記）。引数・環境変数・ファイルから足せない定数だけにする。
E4_SENDER_FILE = "crates/plugin-oidc/src/outbound.rs"
E4_SENDER_NAMES = ("accept", "authorization", "content-type")
I4_SUFFIX = ("Config", "Profile", "Mode", "Policy", "Settings", "Options")
ITEM_KW = {"fn", "mod", "impl", "struct", "enum", "trait", "union"}


def test_only(n):
    if n[0] == "atom":
        return n[1] in ("test", "doctest") and n[2] is None
    if n[0] == "all":
        return any(test_only(k) for k in n[1])
    if n[0] == "any":
        return bool(n[1]) and all(test_only(k) for k in n[1])
    return False


def in_ranges(ranges, idx):
    return any(a <= idx <= b for a, b in ranges)


def item_extent(toks, mp, s):
    """属性の後の項目の終わりのトークン番号。項目でなければ None（欄・腕・文は範囲にしない）。"""
    n, i = len(toks), s
    if i < n and toks[i][0] == "id" and toks[i][1] == "pub":
        i += 1
        if is_p(toks, i, "("):
            i = mp[i] + 1
    brace, saw_extern = False, False
    while i < n and toks[i][0] == "id":
        w = toks[i][1]
        if w in ("unsafe", "async", "default"):
            i += 1
        elif w == "extern":
            if i + 1 < n and toks[i + 1][0] == "id" and toks[i + 1][1] == "crate":
                break
            i += 1
            saw_extern = True
            if i < n and toks[i][0] == "str":
                i += 1
        elif w == "const":
            if i + 1 < n and toks[i + 1][0] == "id" and toks[i + 1][1] in ("fn", "async", "unsafe", "extern"):
                i += 1
            else:
                break
        else:
            break
    if saw_extern and is_p(toks, i, "{"):
        return mp[i]
    if i >= n or toks[i][0] != "id":
        return None
    w = toks[i][1]
    if w in ITEM_KW or w == "macro_rules":
        brace = True
    elif w not in ("use", "type", "const", "static", "extern"):
        return None
    j = i
    while j < n:
        if toks[j][0] == "p":
            c = toks[j][1]
            if c == ";":
                return j
            if c == "{":
                if brace:
                    return mp[j]
                j = mp[j] + 1
                continue
            if c in "([":
                j = mp[j] + 1
                continue
        j += 1
    return None


def regions(toks, mp):
    """(ファイル全体が試験専用か, 試験専用の項目のトークン範囲の一覧)。"""
    ranges, whole, top = [], False, True
    n, i = len(toks), 0
    pend, pflag = None, False
    while i < n:
        if is_p(toks, i, "#"):
            j = i + 1
            inner = is_p(toks, j, "!")
            if inner:
                j += 1
            if is_p(toks, j, "["):
                flag = False
                if j + 2 < n and toks[j + 1][0] == "id" and toks[j + 1][1] == "cfg" and is_p(toks, j + 2, "("):
                    pred, _e = parse_pred(toks, j + 3)
                    flag = test_only(pred)
                if inner:
                    if flag and top:
                        whole = True
                    elif flag:
                        # インラインの mod・fn の内側の属性は、それを囲む波括弧の中を試験専用にする（子 mod の分類にも効く）
                        for k in range(i - 1, -1, -1):
                            if is_p(toks, k, "{") and mp[k] > i:
                                ranges.append((k, mp[k]))
                                break
                else:
                    if pend is None:
                        pend, pflag = i, False
                    pflag = pflag or flag
                i = mp[j] + 1
                continue
        if pend is not None:
            if pflag:
                e = item_extent(toks, mp, i)
                if e is not None:
                    ranges.append((pend, e))
            pend = None
        top = False
        i += 1
    return whole, ranges


def use_tree(toks, mp, i, prefix, out):
    n = len(toks)
    while is_p(toks, i, ":") and is_p(toks, i + 1, ":"):
        i += 2
    segs = list(prefix)
    while True:
        if i < n and toks[i][0] == "id":
            segs.append(toks[i][1])
            i += 1
            if is_p(toks, i, ":") and is_p(toks, i + 1, ":"):
                i += 2
                continue
            break
        if is_p(toks, i, "*"):
            segs.append("*")
            i += 1
            break
        if is_p(toks, i, "{"):
            close, j = mp[i], i + 1
            while j < close:
                j = use_tree(toks, mp, j, segs, out)
                if is_p(toks, j, ","):
                    j += 1
                elif j != close:
                    raise Insp("use-syntax")
            return close + 1
        raise Insp("use-syntax")
    line = toks[i - 1][2]
    alias = None
    if i < n and toks[i][0] == "id" and toks[i][1] == "as":
        if i + 1 < n and toks[i + 1][0] == "id":
            alias = toks[i + 1][1]
        i += 2
    if segs and segs[-1] == "self" and len(segs) > 1:
        segs = segs[:-1]
    out.append((segs, line, alias))
    return i


def path_rules(a):
    """パス（`::` の区切り）が当たる (規則, 名前) の一覧。同じ規則は 1 つにまとめる。"""
    hits = []
    head = a[0]
    nm = "::".join(a[:4])
    if head in ("std", "core", "alloc"):
        sub = a[1] if len(a) > 1 else None
        third = a[2] if len(a) > 2 else None
        if head == "std" and (sub is None or sub == "*"):
            hits.append("E6")
        elif sub == "env":
            hits.append("E3" if third in ("args", "args_os") else "E1")
        elif sub == "fs":
            hits.append("E2")
        elif sub == "process":
            if third in (None, "Command", "Stdio", "Child", "*"):
                hits.append("E6")
        elif sub == "io":
            if third in ("stdin", "Stdin", "*"):
                hits.append("E6")
        elif sub == "net":
            if third is None or third == "*" or third not in IPOK:
                hits.append("E6")
        elif sub == "os":
            if "net" in a[2:]:
                hits.append("E6")
    elif len(a) >= 2 and head in ENV_CRATES:
        hits.append("E1")
    elif len(a) >= 2 and head in FS_CRATES:
        hits.append("E2")
    elif len(a) >= 2 and head in ARG_CRATES:
        hits.append("E3")
    elif head == "tokio" and len(a) >= 2:
        if a[1] == "fs":
            hits.append("E2")
        elif a[1] in ("net", "process"):
            hits.append("E6")
    if a[:2] == ["io", "stdin"]:
        hits.append("E6")
    if head == "File" and len(a) > 1 and a[1] in ("open", "create", "create_new", "options"):
        hits.append("E2")
    if "OpenOptions" in a:
        hits.append("E2")
    if head == "Command" and len(a) > 1 and a[1] == "new":
        hits.append("E6")
    if any(s in HDR_TYPES for s in a):
        hits.append("E4")
    if any(s in SOCKETS for s in a):
        hits.append("E6")
    seen, out = set(), []
    for r in hits:
        if r not in seen:
            seen.add(r)
            out.append((r, nm))
    return out


def e4_exempt(rel, rule, tok):
    """E4 の例外に当たるか。通常の文字列リテラルの完全一致で、型（HeaderMap 等）・大文字の形・b／c／r の接頭辞やエスケープのある形は当てない。"""
    return rule == "E4" and rel == E4_SENDER_FILE and tok[0] == "str" and isinstance(tok[1], Plain) and tok[1] in E4_SENDER_NAMES


def scan_e(toks, mp):
    """[(トークン番号, 行, 規則, 名前)]。単独の識別子 `env` は数えず、`.` の後ろ（欄・メソッド）も数えない。"""
    out, n, i = [], len(toks), 0
    # `use ... as 別名` の別名を先に集め、使用時のパスの先頭を元のパスへ解決する（DPOL-32。範囲はファイル全体で、見落としより過検出に倒す）
    # 同名の別名は全ての取り込み先を持ち（試験内の別名が本番の別名を上書きしない）、別名の連鎖は循環を避けながら元のパスまで解く
    aliases = {}
    for x in range(n):
        if toks[x][0] == "id" and toks[x][1] == "use" and not is_p(toks, x + 1, "<") and not (x > 0 and is_p(toks, x - 1, ".")):
            ap = []
            try:
                use_tree(toks, mp, x + 1, [], ap)
            except Insp:
                continue
            for segs, _pl, al in ap:
                if al and al != "_" and segs:
                    aliases.setdefault(al, []).append(segs)

    def resolve(segs, seen=()):
        if segs and segs[0] in aliases and segs[0] not in seen:
            # 元のパスも候補に残す（試験内の `use std::path as std` が本番の std::env::var を隠さない。DPOL-32）
            res = [segs]
            for t in aliases[segs[0]]:
                res.extend(resolve(t + segs[1:], seen + (segs[0],)))
            return res
        return [segs]

    while i < n:
        k, v, ln = toks[i]
        if k == "str":
            low = v.lower()
            if low in HDR_NAMES:
                out.append((i, ln, "E4", low))
            elif XHDR.fullmatch(low) and low not in RESP_ONLY:
                out.append((i, ln, "E4", "x-prefixed"))
            i += 1
            continue
        if k != "id":
            i += 1
            continue
        if v == "use" and not is_p(toks, i + 1, "<"):
            paths = []
            j = use_tree(toks, mp, i + 1, [], paths)
            if not is_p(toks, j, ";"):
                raise Insp("use-syntax")
            for segs, pl, _al in paths:
                for rs in resolve(segs):
                    for r, nm in path_rules(rs):
                        out.append((i, pl, r, nm))
            i = j + 1
            continue
        if v == "extern" and i + 2 < n and toks[i + 1][1] == "crate" and toks[i + 2][1] == "std":
            out.append((i, ln, "E6", "extern-crate-std"))
            i += 3
            continue
        segs, j = [v], i + 1
        while is_p(toks, j, ":") and is_p(toks, j + 1, ":") and j + 2 < n and toks[j + 2][0] == "id":
            segs.append(toks[j + 2][1])
            j += 3
        if is_p(toks, j, "!") and not is_p(toks, j + 1, "=") and segs[-1] in MACROS and (len(segs) == 1 or (len(segs) == 2 and segs[0] in ("std", "core"))):
            out.append((i, ln, "E5", segs[-1] + "!"))
        elif not (i > 0 and is_p(toks, i - 1, ".")):
            cands = [segs]
            if segs[0] in aliases and not (len(segs) == 1 and not is_p(toks, j, "(")):
                cands = resolve(segs)
            for rs in cands:
                for r, nm in path_rules(rs):
                    out.append((i, ln, r, nm))
        i = j
    return out


def path_attr(toks, mp):
    for i in range(len(toks)):
        if is_p(toks, i, "#") and (is_p(toks, i + 1, "[") or (is_p(toks, i + 1, "!") and is_p(toks, i + 2, "["))):
            j = i + 2 if is_p(toks, i + 1, "[") else i + 3
            # 属性名が path、または cfg_attr の中の path だけを見る（他の属性の中のキーは見ない）
            if toks[j][0] != "id" or toks[j][1] not in ("path", "cfg_attr"):
                continue
            for x in range(j, mp[j - 1]):
                if toks[x][0] == "id" and toks[x][1] == "path" and is_p(toks, x + 1, "="):
                    return True
    return False


def list_i4(toks, mp):
    """組込み先が渡す設定の口の一覧（合否に入れない）: [(トークン番号, 行, 種類, 名前)]。"""
    out, n = [], len(toks)
    for i in range(n):
        if not (toks[i][0] == "id" and toks[i][1] == "pub") or is_p(toks, i + 1, "(") or i + 1 >= n or toks[i + 1][0] != "id":
            continue
        w = toks[i + 1][1]
        if w in ("struct", "enum", "type", "trait") and i + 2 < n and toks[i + 2][0] == "id" and toks[i + 2][1].endswith(I4_SUFFIX):
            out.append((i, toks[i][2], "type", toks[i + 2][1]))
        elif w == "fn" and i + 3 < n and toks[i + 2][0] == "id" and is_p(toks, i + 3, "("):
            fname = toks[i + 2][1]
            for x in range(i + 4, mp[i + 3]):
                if toks[x][0] == "id" and is_p(toks, x + 1, ":") and not is_p(toks, x + 2, ":") and x + 2 < n and toks[x + 2][1] == "bool":
                    out.append((i, toks[x][2], "bool-arg", fname + "." + toks[x][1]))
        elif is_p(toks, i + 2, ":") and not is_p(toks, i + 3, ":") and i + 3 < n and toks[i + 3][1] == "bool":
            out.append((i, toks[i][2], "bool-field", w))
    return out


I5_FN = {"var": "read", "var_os": "read", "vars": "read-all", "vars_os": "read-all", "set_var": "write", "remove_var": "write"}
I5_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


def list_i5(toks, mp, ehits):
    """環境変数の読み取りの一覧（合否に入れない）: [(トークン番号, 行, 種類, 名前)]。
    scan_e の E1 と env!・option_env! の一致を必ず 1 行以上にし、分類できない形は other にする。
    名前は全体が I5_NAME に一致するリテラルだけ出し、他は (non-literal)。"""
    n, out, seen = len(toks), [], set()
    env_alias, bare = {"env"}, {}
    for x in range(n):
        if toks[x][0] == "id" and toks[x][1] == "use" and not is_p(toks, x + 1, "<") and not (x > 0 and is_p(toks, x - 1, ".")):
            ap = []
            try:
                use_tree(toks, mp, x + 1, [], ap)
            except Insp:
                continue
            for segs, _pl, al in ap:
                if segs[:2] == ["std", "env"] and al != "_":
                    if len(segs) == 2:
                        env_alias.add(al or "env")
                    elif len(segs) == 3 and segs[2] in I5_FN:
                        bare[al or segs[2]] = segs[2]

    def add(idx, ln, kind, nm, end=None):
        # 同じ呼び出しを複数の経路で拾うので、パスの終わりの位置で重複を除く（同じ行の別の呼び出しは残す）
        key = (idx if end is None else end, kind, nm)
        if key not in seen:
            seen.add(key)
            out.append((idx, ln, kind, nm))

    def path_at(i):
        segs, j = [toks[i][1]], i + 1
        while is_p(toks, j, ":") and is_p(toks, j + 1, ":") and j + 2 < n and toks[j + 2][0] == "id":
            segs.append(toks[j + 2][1])
            j += 3
        return segs, j

    def arg(j):
        if is_p(toks, j, "(") and j + 1 < n and toks[j + 1][0] == "str":
            return toks[j + 1][1] if I5_NAME.fullmatch(toks[j + 1][1]) else "(non-literal)"
        return "(non-literal)"

    for idx, ln, r, nm in ehits:
        if not (r == "E1" or (r == "E5" and nm in ("env!", "option_env!"))):
            continue
        if toks[idx][1] == "use":
            add(idx, ln, "crate" if nm.split("::")[0] in ENV_CRATES else "import", "-")
            continue
        segs, j = path_at(idx)
        if r == "E5":
            add(idx, ln, "build", arg(j + 1) if is_p(toks, j, "!") else "(non-literal)", j)
        elif nm.split("::")[0] in ENV_CRATES:
            add(idx, ln, "crate", "-", j)
        else:
            kind = I5_FN.get(nm.split("::")[-1])
            if kind in ("read", "write"):
                add(idx, ln, kind, arg(j), j)
            elif kind:
                add(idx, ln, kind, "-", j)
            else:
                add(idx, ln, "other", nm.split("::")[-1], j)
    for i in range(n):
        if toks[i][0] != "id" or (i > 0 and is_p(toks, i - 1, ".")):
            continue
        segs, j = path_at(i)
        if not is_p(toks, j, "("):
            continue
        fn = I5_FN.get(segs[-1]) if len(segs) >= 2 and segs[-2] in env_alias else None
        if fn is None and len(segs) == 1 and segs[0] in bare:
            fn = I5_FN[bare[segs[0]]]
        if fn in ("read", "write"):
            add(i, toks[i][2], fn, arg(j), j)
        elif fn:
            add(i, toks[i][2], fn, "-", j)
    return out


I6_SCOPE = {"profile", "email", "address", "phone"}
I6_CLAIM = {"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at", "email_verified", "phone_number", "phone_number_verified"}
I6_SCOPE_OK = I6_SCOPE | {"openid", "offline_access"}
I6_TABLE_WORDS = {"scope", "map", "table", "mapping", "extension"}


def i6_words(ident):
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", ident.replace("_", " "))
    out = set()
    for w in parts:
        w = w.lower()
        out.add(w[:-1] if len(w) > 3 and w.endswith("s") else w)
    return out


def list_i6(toks):
    """scope とクレームの対応表に当たるものの一覧（合否に入れない）: [(トークン番号, 行, 種類, 名前)]。
    識別子は `claim` と scope・map 等の語の両方を含むもの、文字列は語の表の語だけ。名前は識別子か表の語。"""
    out = []
    for i, (k, v, ln) in enumerate(toks):
        if k == "id":
            w = i6_words(v)
            if "claim" in w and w & I6_TABLE_WORDS:
                out.append((i, ln, "table-name", v))
        elif k == "str":
            parts = v.split()
            if not parts or not all(x.lower() in I6_SCOPE_OK | I6_CLAIM for x in parts):
                continue
            for x in parts:
                x = x.lower()
                if x in I6_SCOPE:
                    out.append((i, ln, "scope-literal", x))
                elif x in I6_CLAIM:
                    out.append((i, ln, "claim-literal", x))
    return out


def norm_forms(v):
    low = v.lower().replace("-", "_")
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", v)).lower().replace("-", "_")
    return (low, snake)


I7_WORDS = []
for _c, _ws in (("V", V_WORDS), ("L", L_WORDS), ("S", S_WORDS)):
    for _w in _ws:
        _n = _w.lower().replace("-", "_")
        if (_c, _n) not in I7_WORDS:
            I7_WORDS.append((_c, _n))


def list_i7(toks):
    """検証を外す語（V）・試験用ログインの語（L）・ログインを省く分岐の語（S）の一覧（合否に入れない）:
    [(トークン番号, 行, 区分, 種類, 語, 名前)]。名前は識別子そのもの、文字列は `-`（中身を出さない）。"""
    out = []
    for i, (k, v, ln) in enumerate(toks):
        if k not in ("id", "str"):
            continue
        forms = norm_forms(v)
        for c, w in I7_WORDS:
            if any(w in f for f in forms):
                out.append((i, ln, c, k, w, v if k == "id" else "-"))
    return out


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
    def e_rules(src):
        toks = lex(src)
        mp = match_map(toks)
        whole, ranges = regions(toks, mp)
        if whole:
            return set()
        return {r for idx, _ln, r, _nm in scan_e(toks, mp) if not in_ranges(ranges, idx)}

    def i5_rows(src):
        toks = lex(src)
        mp = match_map(toks)
        return sorted((k, nm) for _i, _ln, k, nm in list_i5(toks, mp, scan_e(toks, mp)))

    for label, src, want in (
        ("I5 var literal", 'fn a() { let _ = std::env::var("AB_1"); }', [("read", "AB_1")]),
        ("I5 var_os", 'fn a() { let _ = std::env::var_os("AB"); }', [("read", "AB")]),
        ("I5 non-literal", 'fn a() { let _ = std::env::var(NAME); let _ = std::env::var("low"); }', [("read", "(non-literal)"), ("read", "(non-literal)")]),
        ("I5 vars", "fn a() { let _ = std::env::vars(); }", [("read-all", "-")]),
        ("I5 set_var", 'fn a() { std::env::set_var("AB", "x"); }', [("write", "AB")]),
        ("I5 use then call", 'use std::env;\nfn a() { let _ = env::var("AB"); }', [("import", "-"), ("read", "AB")]),
        ("I5 alias", 'use std::env as e;\nfn a() { let _ = e::var("AB"); }', [("import", "-"), ("read", "AB")]),
        ("I5 env!", 'const A: &str = env!("CARGO_PKG_NAME");', [("build", "CARGO_PKG_NAME")]),
        ("I5 same line twice", 'fn a() { let _ = std::env::var("AB"); let _ = std::env::var("AB"); }', [("read", "AB"), ("read", "AB")]),
        ("I5 fn alias", 'use std::env::var as v;\nfn a() { let _ = v("AB"); }', [("import", "-"), ("read", "AB")]),
        ("I5 crate alias", 'use dotenvy as d;\nfn a() { d::dotenv(); }', [("crate", "-")]),
        ("I5 other", "fn a() { let _ = std::env::temp_dir(); }", [("other", "temp_dir")]),
        ("I5 args not listed", "fn a() { for _x in std::env::args() {} }", []),
        ("I5 comment and string ignored", '// std::env::var("A")\nfn a() { let _ = "std::env::var(\\"A\\")"; }', []),
    ):
        chk(label, i5_rows(src) == sorted(want))

    # M 対照: PoC-1 の変異のスイッチの読み取り 1 箇所が E1 と I5 にちょうど 1 件で出る（DPOL-30）
    m_src = 'pub fn m() -> Option<String> { std::env::var("POC_MUTATION").ok().filter(|s| !s.is_empty()) }'
    m_toks = lex(m_src)
    m_mp = match_map(m_toks)
    m_e = scan_e(m_toks, m_mp)
    chk("M control POC_MUTATION E1", [(r, nm) for _i, _ln, r, nm in m_e] == [("E1", "std::env::var")])
    chk("M control POC_MUTATION I5", i5_rows(m_src) == [("read", "POC_MUTATION")])

    def i6_rows(src):
        return sorted((k, nm) for _i, _ln, k, nm in list_i6(lex(src)))

    for label, src, want in (
        ("I6 CamelCase table", "struct ScopeClaims;", [("table-name", "ScopeClaims")]),
        ("I6 snake table", "fn scope_claims() {}", [("table-name", "scope_claims")]),
        ("I6 screaming table", "const CLAIMS_BY_SCOPE: u8 = 0;", [("table-name", "CLAIMS_BY_SCOPE")]),
        ("I6 ClaimMap", "struct ClaimMap;", [("table-name", "ClaimMap")]),
        ("I6 scope literal", 'const A: &str = "profile";', [("scope-literal", "profile")]),
        ("I6 scope list", 'const A: &str = "openid profile";', [("scope-literal", "profile")]),
        ("I6 claim literal", 'const A: &str = "given_name";', [("claim-literal", "given_name")]),
        ("I6 comment ignored", "// ScopeClaims \"profile\"\nfn a() {}", []),
        ("I6 sentence ignored", 'const A: &str = "the email address";', []),
        ("I6 plain claims ignored", "struct AccessTokenClaims; struct AuthCodeScope;", []),
        ("I6 openid only ignored", 'const A: &str = "openid";', []),
    ):
        chk(label, i6_rows(src) == sorted(want))

    def i7_rows(src):
        return sorted((c, k, w, nm) for _i, _ln, c, k, w, nm in list_i7(lex(src)))

    for label, src, want in (
        ("I7 V snake", "fn skip_csrf() {}", [("V", "id", "skip_", "skip_csrf")]),
        ("I7 V camel", "struct NoCsrf;", [("V", "id", "no_csrf", "NoCsrf")]),
        ("I7 V camel skip", "fn a(SkipVerify: u8) {}", [("V", "id", "skip_", "SkipVerify")]),
        ("I7 V camel allow", "struct AllowAll;", [("V", "id", "allow_all", "AllowAll")]),
        ("I7 V camel gate", "struct WithoutGate;", [("V", "id", "without_gate", "WithoutGate")]),
        ("I7 V string", 'const A: &str = "x-skip-csrf";', [("V", "str", "skip_", "-")]),
        ("I7 comment ignored", "// disable bypass\nfn a() {}", []),
        ("I7 L", "fn TestLogin() {}", [("L", "id", "test_login", "TestLogin"), ("L", "id", "testlogin", "TestLogin")]),
        ("I7 S", "struct AutoLogin;", [("S", "id", "auto_login", "AutoLogin")]),
        ("I7 multi", "fn skip_login() {}", [("S", "id", "skip_login", "skip_login"), ("V", "id", "skip_", "skip_login")]),
        ("I7 skip_ws kept", "fn skip_ws() {}", [("V", "id", "skip_", "skip_ws")]),
        ("I7 no hit", "enum RpProfile { Development } fn enabled() {} fn checked() {}", []),
    ):
        chk(label, i7_rows(src) == sorted(want))
    for _c, _w in I7_WORDS:
        if _c == "V":
            chk("I7 V word " + _w, any(r[2] == _w for r in i7_rows("fn " + _w + "x() {}")))

    for label, src, want in (
        ("E1 env::var path", 'fn a() { let _ = std::env::var("X"); }', {"E1"}),
        ("E1 use group alias", "use std::{env as e, fs};", {"E1", "E2"}),
        ("E1 glob", "use std::env::*;", {"E1"}),
        ("E3 args", "fn a() { for _x in std::env::args() {} }", {"E3"}),
        ("E2 File::open", "fn a() { let _ = File::open(p); }", {"E2"}),
        ("E2 crate", "fn a() { let _ = config::Config::builder(); }", {"E2"}),
        ("E4 header literal", 'fn a() { let _ = "X-Forwarded-For"; }', {"E4"}),
        ("E4 header type", "fn a(_h: HeaderMap) {}", {"E4"}),
        ("E5 env!", 'const A: &str = env!("X");', {"E5"}),
        ("E5 include_str", 'const A: &str = include_str!("x");', {"E5"}),
        ("E6 stdin", "fn a() { let _ = std::io::stdin(); }", {"E6"}),
        ("E6 socket", "fn a(_s: TcpStream) {}", {"E6"}),
        ("E6 use std glob", "use std::*;", {"E6"}),
        ("E6 io glob", "use std::io::*;", {"E6"}),
        ("E6 aliased std::io", "use std::io as sio;\nfn a() { let _ = sio::stdin(); }", {"E6"}),
        ("E6 aliased io in group", "use std::{io::{self as sio}};\nfn a() { let _ = sio::stdin(); }", {"E6"}),
        ("E6 chained alias", "use std::io as a;\nuse a as b;\nfn f() { let _ = b::stdin(); }", {"E6"}),
        ("E6 alias cycle no hang", "use a as b;\nuse b as a;\nfn f() { let _ = a::x(); }", set()),
        ("E1 test-mod alias std does not hide prod std::env::var", "#[cfg(test)]\nmod t { use std::path as std; }\nfn f() { let _ = std::env::var(\"X\"); }", {"E1"}),
        ("E6 same alias in test mod", "use std::io as a;\n#[cfg(test)]\nmod t { use std::path as a; }\nfn f() { let _ = a::stdin(); }", {"E6"}),
        ("E1 aliased crate", "use dotenvy as d;\nfn a() { d::dotenv().ok(); }", {"E1"}),
        ("E6 extern crate", "extern crate std as s;", {"E6"}),
        ("E6 Command", "fn a() { let _ = std::process::Command::new(x); }", {"E6"}),
        ("not(test) is production", "#[cfg(not(test))]\nfn a() { let _ = std::env::var(x); }", {"E1"}),
        ("any(test, x) is production", '#[cfg(any(test, feature = "serde"))]\nfn a() { let _ = std::fs::read(x); }', {"E2"}),
        ("field attr does not hide later read", "struct S {\n    #[cfg(test)]\n    a: u8,\n    b: u8,\n}\nfn r() { let _ = std::env::var(x); }", {"E1"}),
        ("match arm attr does not hide later read", "fn r(x: u8) { match x {\n #[cfg(test)]\n 1 => {}\n _ => { let _ = std::env::var(y); } } }", {"E1"}),
    ):
        chk(label, e_rules(src) == want)
    for label, src in (
        ("test mod hidden", "#[cfg(test)]\nmod t { fn a() { let _ = std::env::var(x); } }"),
        ("pub test fn hidden", "#[cfg(test)]\npub fn a() { let _ = std::fs::read(x); }"),
        ("all(test, os) hidden", '#[cfg(all(test, target_os = "linux"))]\nfn a() { let _ = std::fs::read(x); }'),
        ("inner cfg(test) file hidden", "#![cfg(test)]\nfn a() { let _ = std::fs::read(x); }"),
        ("stacked attrs hidden", "#[cfg(test)]\n#[allow(dead_code)]\nconst fn a() { let _ = std::fs::read(x); }"),
        ("response header and ip type", 'const H: &str = "X-Frame-Options";\nfn a(_i: std::net::IpAddr) {}'),
        ("inner cfg(test) in inline mod hidden", "mod t {\n    #![cfg(test)]\n    fn a() { let _ = std::env::var(x); }\n    mod u { fn b() { let _ = std::fs::read(x); } }\n}"),
        ("env as a name", "fn a(env: &str) -> bool { env == \"x\" }"),
        ("comment and string", '// std::env::var(x)\nconst S: &str = "std::env::var";'),
        ("field named like a crate", "fn a(s: S) { let _ = s.config.get(); let _ = s.fs; }"),
        ("not-equal on env name", "fn a(env: u8) -> bool { env != 1 }"),
    ):
        chk(label, e_rules(src) == set())
    for label, src, want in (
        ("mod test-only", "#[cfg(test)]\nmod t;", True),
    ):
        toks = lex(src)
        chk(label, in_ranges(regions(toks, match_map(toks))[1], 0) == want)
    f = E4_SENDER_FILE
    for name in ("content-type", "accept", "authorization"):
        chk("E4 exception " + name, e4_exempt(f, "E4", ("str", Plain(name), 1)))
        for other in ("crates/plugin-oidc/src/lib.rs", "crates/core/src/outbound.rs", f + ".bak", "x/" + f):
            chk("E4 exception elsewhere " + other, not e4_exempt(other, "E4", ("str", Plain(name), 1)))
        chk("E4 exception other rule", not e4_exempt(f, "E1", ("str", Plain(name), 1)))
    for name in ("cookie", "x-forwarded-for", "x-prefixed", "host", "Authorization", "Content-Type"):
        chk("E4 exception other name " + name, not e4_exempt(f, "E4", ("str", Plain(name), 1)))
    chk("E4 exception not a type", not e4_exempt(f, "E4", ("id", "HeaderMap", 1)))
    chk("E4 exception plain literal", e4_exempt(f, "E4", lex('"authorization"')[0]))
    for src in ('b"authorization"', 'c"authorization"', 'r"authorization"', 'r#"authorization"#', '"\\x61uthorization"'):
        chk("E4 exception not a plain literal " + src, not e4_exempt(f, "E4", lex(src)[0]))
    toks = lex('pub struct AuthConfig { pub strict: bool }\npub fn f(dev: bool) {}\npub(crate) struct XConfig;')
    chk("I4 list", [(k, nm) for _i, _l, k, nm in list_i4(toks, match_map(toks))] == [("type", "AuthConfig"), ("bool-field", "strict"), ("bool-arg", "f.dev")])
    for label, src in (("bad use", "use std::{env"), ("bad use 2", "use ;")):
        try:
            t2 = lex(src)
            scan_e(t2, match_map(t2))
            chk(label, False)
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
    cache, i4_lines = {}, []
    i5_p, i5_t, i5_tb = [], [], {}
    i6_p, i6_t = [], 0
    exempted = []
    i7_p, i7_t = [], 0
    i7_w = {(c, w): [0, 0] for c, w in I7_WORDS}

    def get_toks(rel):
        if rel not in cache:
            tk = lex(read_text(os.path.join(root, rel)))
            cache[rel] = (tk, match_map(tk))
        return cache[rel]

    def add_err(msg):
        if msg not in errors:
            errors.append(msg)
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
    # 本番メンバーの mod の木（`mod x;` を追い、cfg(test) の先は試験専用）。木に無い src の .rs は検査不能
    prod_reached, test_reached, seen_mod = set(), set(), set()

    def walk_range(rel, toks, mp, ranges, lo, hi, cdir, ptest):
        i = lo
        while i < hi:
            if toks[i][0] == "id" and toks[i][1] == "mod" and i + 1 < hi and toks[i + 1][0] == "id":
                name, nx = toks[i + 1][1], i + 2
                t = ptest or in_ranges(ranges, i)
                if is_p(toks, nx, ";"):
                    cands = [q for q in (os.path.join(cdir, name + ".rs"), os.path.join(cdir, name, "mod.rs")) if q in fileset]
                    if len(cands) != 1:
                        add_err("%s: %s-mod" % (rel, "ambiguous" if cands else "unresolved"))
                    else:
                        mod_walk(cands[0], t, False)
                    i = nx + 1
                    continue
                if is_p(toks, nx, "{"):
                    walk_range(rel, toks, mp, ranges, nx + 1, mp[nx], os.path.join(cdir, name), t)
                    i = mp[nx] + 1
                    continue
            i += 1

    def mod_walk(rel, ptest, is_root):
        try:
            toks, mp = get_toks(rel)
            whole, ranges = regions(toks, mp)
        except Insp:
            return
        ptest = ptest or whole
        if (rel, ptest) in seen_mod:
            return
        seen_mod.add((rel, ptest))
        (test_reached if ptest else prod_reached).add(rel)
        d = os.path.dirname(rel)
        cdir = d if is_root or os.path.basename(rel) == "mod.rs" else os.path.join(d, os.path.splitext(os.path.basename(rel))[0])
        walk_range(rel, toks, mp, ranges, 0, len(toks), cdir, ptest)

    for d in prod:
        mrel = "crates/%s/Cargo.toml" % d
        if mrel not in fileset:
            continue
        try:
            doc = tomllib.loads(read_text(os.path.join(root, mrel)))
        except (Insp, tomllib.TOMLDecodeError):
            continue
        base = "crates/" + d
        roots = []
        lib = doc.get("lib") if isinstance(doc.get("lib"), dict) else {}
        roots.append(os.path.normpath(os.path.join(base, lib["path"])) if isinstance(lib.get("path"), str) else base + "/src/lib.rs")
        roots.append(base + "/src/main.rs")
        for b in doc.get("bin", []) if isinstance(doc.get("bin"), list) else []:
            if isinstance(b, dict) and isinstance(b.get("path"), str):
                roots.append(os.path.normpath(os.path.join(base, b["path"])))
        # 明示した lib・bin の path が走査対象の外を指す場合は走査できない（DPOL-28・DPOL-30）。検査不能にする
        for ex in ([lib.get("path")] + [b.get("path") for b in doc.get("bin", []) if isinstance(b, dict)] if isinstance(doc.get("bin"), list) else [lib.get("path")]):
            if isinstance(ex, str) and os.path.normpath(os.path.join(base, ex)) not in fileset:
                add_err("%s: manifest-path-outside-scan" % mrel)
        for f in files:
            if re.fullmatch(re.escape(base) + r"/src/bin/([^/]+\.rs|[^/]+/main\.rs)", f):
                roots.append(f)
        for r in roots:
            if r in fileset:
                mod_walk(r, False, True)
    for f in files:
        m = re.match(r"crates/([^/]+)/src/.*\.rs$", f)
        if m and m.group(1) in prod and f not in prod_reached and f not in test_reached:
            add_err("%s: unreachable-source" % f)

    def e_class(rel, cl, member):
        if rel in prod_build:
            return "B"
        if cl == "T":
            return "T"
        if rel == "crates/%s/build.rs" % member:
            return "B"
        if rel in prod_reached:
            return "P"
        if rel in test_reached or re.match(r"crates/[^/]+/(tests|benches|examples)/", rel):
            return "T"
        return None

    sentinel_src = 0
    for rel in sorted(files):
        base = os.path.basename(rel)
        if base != "Cargo.toml" and not rel.endswith(".rs") and rel not in build_scripts:
            continue
        cl, member = klass(rel)
        if rel in prod_build or rel in prod_reached:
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
            toks, mp = get_toks(rel)
            preds = find_cfgs_t(toks, mp)
            whole, ranges = regions(toks, mp)
            ehits = scan_e(toks, mp)
            if (rel in prod_reached or rel in test_reached or (cl == "G" and member in prod and re.match(r"crates/[^/]+/src/", rel))) and path_attr(toks, mp):
                raise Insp("path-attribute")
            i4 = list_i4(toks, mp)
            i5 = list_i5(toks, mp, ehits)
            i6 = list_i6(toks)
            i7 = list_i7(toks)
        except Insp as e:
            add_err("%s: %s" % (rel, e))
            continue
        ec = e_class(rel, cl, member)
        if ec is None and rel not in prod_reached and rel not in test_reached and not re.match(r"crates/[^/]+/src/", rel):
            add_err("%s: unclassified-source" % rel)
        if ec is not None:
            for idx, ln, r, nm in ehits:
                if ec == "B" and r == "E1":
                    r = "E5"
                if ec == "T" or whole or in_ranges(ranges, idx):
                    counts[("T", r)] += 1
                elif e4_exempt(rel, r, toks[idx]):
                    exempted.append((rel, ln, toks[idx][1]))
                else:
                    emit("G", r, rel, ln, nm)
            is_b = rel in build_scripts or base == "build.rs"
            for idx, ln, kind, nm in i5:
                if is_b and kind in ("read", "read-all", "other"):
                    kind = "build"
                if ec == "T" or whole or in_ranges(ranges, idx):
                    if kind == "build":
                        i5_tb[nm] = i5_tb.get(nm, 0) + 1
                    else:
                        i5_t.append("list I5 T %s %s:%d %s" % (kind, rel, ln, nm))
                else:
                    i5_p.append("list I5 P %s %s:%d %s" % (kind, rel, ln, nm))
            for idx, ln, kind, nm in i6:
                if ec == "T" or whole or in_ranges(ranges, idx):
                    i6_t += 1
                else:
                    i6_p.append("list I6 P %s %s:%d %s" % (kind, rel, ln, nm))
            for idx, ln, c, kind, w, nm in i7:
                if ec == "T" or whole or in_ranges(ranges, idx):
                    i7_t += 1
                    i7_w[(c, w)][1] += 1
                else:
                    i7_w[(c, w)][0] += 1
                    i7_p.append((c, kind, "%s:%d" % (rel, ln), nm, w))
            if ec in ("P", "B") and not whole:
                for idx, ln, kind, nm in i4:
                    if not in_ranges(ranges, idx):
                        i4_lines.append("list I4 %s %s:%d %s" % (kind, rel, ln, nm))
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
    out.extend(i4_lines)
    out.append("list I5 production %d" % len(i5_p))
    out.append("list I5 test-only %d" % (len(i5_t) + sum(i5_tb.values())))
    out.extend(sorted(i5_p))
    out.extend(sorted(i5_t))
    for k, v in sorted(i5_tb.items()):
        out.append("list I5 T build %s x%d" % (k, v))
    out.append("list I6 production %d" % len(i6_p))
    out.append("list I6 test-only %d" % i6_t)
    out.extend(sorted(i6_p))
    i7_g = {}
    for c, kind, loc, nm, w in i7_p:
        i7_g.setdefault((c, kind, loc, nm), set()).add(w)
    out.append("list I7 production %d" % len(i7_p))
    out.append("list I7 test-only %d" % i7_t)
    for (c, w), (np_, nt) in sorted(i7_w.items()):
        out.append("list I7 word %s %s %d %d" % (c, w, np_, nt))
    out.extend(sorted("list I7 P %s %s %s %s %s" % (c, kind, loc, ",".join(sorted(ws)), nm) for (c, kind, loc, nm), ws in i7_g.items()))
    # 例外の項目が実体に無くなったら、残った例外に気づけるように検査不能にする
    for name in E4_SENDER_NAMES:
        if not any(n == name for _r, _l, n in exempted):
            errors.append("%s: e4-exception-unused %s" % (E4_SENDER_FILE, name))
    for rel, ln, name in sorted(exempted):
        out.append("exempt: E4 %s:%d %s" % (rel, ln, name))
    out.append("E4 exempted: %d" % len(exempted))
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
    0) log "ok: no test-path feature/cfg or input path in production members (informational; DPOL-28, DPOL-30, DPOL-32)" ;;
    1) log "FAIL: test-path feature/cfg or input path found in production members (DPOL-28, DPOL-30, DPOL-32)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
