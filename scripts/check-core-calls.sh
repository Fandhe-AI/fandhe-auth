#!/usr/bin/env bash
# fandhe-auth-core の本番のソースに、時刻・乱数・ファイル・ネットワークの直接の呼び出しが 0 件であることを走査する
# （TASK-659 (3/8)・DPOL-1。DPOL-2・DPOL-3 は関連。手順と未決は docs/records/task-659-purity-scan.md、全体は docs/records/task-659-core-purity.md）。
# 規則 K1 時刻 / K2 乱数 / K3 ファイル / K4 ネットワーク / K5 外部 crate（Cargo.toml）/ K6 分類外の std・glob・モジュールの別名 /
# K7 検索・LLM・回答検索（SECR-28・TASK-521 2/4。scripts/search-llm-deny.txt の表。依存・パスの根・API の文字列。表が壊れていれば検査不能）。
# 規則 ID・分類の表・名前は〔提案〕で暫定（Claude の案。決めるのは人。ACPT-7）。外す引数・環境変数・個別ファイルの除外は作らない（DPOL-30〜32）。
# 試験の範囲は正確に cfg(test)・cfg(all(test, ...)) の付いた項目だけを除き、lib.rs から mod をたどって試験専用のファイルも決める。
# std::path の型のファイルを読む関連関数（PATH_FS）は、関数名を起点に `::` の前の修飾子を分類する（`<T>::f`・`<T as Tr>::f`・先頭 `::`・crate／self 経由の別名を含む）。
# 修飾子が別名・std の根に解けない形（super・Self・型の別名・自分の型・ジェネリクス・射影・参照・配列・タプル・マクロ変数）は、合格にせず検査不能にする（〔提案〕。決めるのは人）。
# マクロ変数・繰り返し `$( … )` がパスの区切りと隣り合う形（`::$x`・`.$x`・`$x::`・`::$( … )*`・`$( … )*::`・区切り語が `::`／`.` の `$( … )::*`。根・別名・crate／self の別によらない）と、
# マクロ変数を `!` で呼ぶ形（`$n!(…)`。走査しないファイルを取り込める）も検査不能にする。`$crate::` と関数名が固定の `<$t as Tr>::名前` は除く。
# マクロの展開は字句の走査では追えないので、走査対象の本番コードの macro_rules! の定義を許可表（scripts/check-core-calls-macros.allow。ファイル・名前・定義の語の指紋）で縛る。
# 許可表に無い定義・定義の中身の変更・件数の増加・実体の無い行・decl_macro（`macro`）・定義の形でない macro_rules・cfg_attr で隠した path／macro 系の属性は検査不能（rc=2）。
# 新しいマクロは人が許可表に足すまで通らない（〔提案〕）。試験の範囲の定義は対象にしない（本番に入らない）。下の形ごとの検査（`$` の隣り合い・PATH_FS の修飾子）は多層として残す。
# 限界: 依存の中の読み取り・外部マクロの展開・型の解決が要るメソッド・build.rs・組込み先の実装は見えない。発見的な走査で、
# 人のレビュー（TASK-83）の代わりにならず、DPOL-1 を確定にしない（CG-2・ACPT-7）。毎回、先に自己試験を流す。
# 出力は規則 ID・件数・相対パス:行・当たったパス名だけ（ソースの行の中身・絶対パスは出さない）。
# 参考の crate（secret）で誤りがあれば走査していないので、件数の行を出さず `I:<名>: not scanned` と note を出す（終了コードは変えない。#7226）。
# 呼び出し元: make core-calls・make check（scripts/check.sh。#1672）。CI は check ジョブ経由。lint.sh・CI の確かめは #1673。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（到達しない・読めない・番兵の欠け・python3 3.11 未満）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

WORK=""
cleanup() { [ -n "${WORK}" ] && rm -rf "${WORK}" 2>/dev/null || true; }

write_judge() {
  cat >"${WORK}/judge.py" <<'PY'
import hashlib, os, re, sys, tomllib


class Insp(Exception):
    pass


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
                toks.append(("chr", src[i:j + 1], line))
                i = j + 1
            elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "'":
                toks.append(("chr", src[i:i + 3], line))
                i += 3
            else:
                m = IDS.match(src, i + 1)
                e = m.end() if m else i + 1
                if m and m.group() == "r" and src.startswith("#", e):
                    m3 = IDS.match(src, e + 1)
                    if m3:
                        e = m3.end()
                toks.append(("life", src[i:e] if m else "'", line))
                i = e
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
                    # raw 識別子（r#fn など）は語の値を揃えたまま、4 つ目の要素で印を付ける（キーワードとして読まない。識別子としては同じ）
                    toks.append(("id", m2.group(), line, "raw"))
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
                toks.append(("chr", src[i:k + 1], line))
                i = k + 1
                continue
            toks.append(("id", w, line))
            i = j
        else:
            toks.append(("p", c, line))
            i += 1
    return toks



# ---- 分類の表（〔提案〕で暫定。決めるのは人） ----
STD_ROOTS = ("std", "core", "alloc")
# 全体が純粋（時刻・乱数・ファイル・ネットワークを読まない）と分類した std のモジュール
PURE = set("""borrow cmp error fmt future hint iter mem num sync any array char convert marker ops option result slice str
string vec boxed rc cell pin task default clone ascii primitive ptr prelude f32 f64 i8 i16 i32 i64 i128 isize u8 u16
u32 u64 u128 usize""".split())
TIME_OK = {"Duration", "TryFromFloatSecsError"}
ADDR_OK = {"IpAddr", "Ipv4Addr", "Ipv6Addr", "SocketAddr", "SocketAddrV4", "SocketAddrV6", "AddrParseError",
    "SocketAddrParseError", "Ipv6MulticastScope"}
COLL_OK = {"BTreeMap", "BTreeSet", "VecDeque", "BinaryHeap", "LinkedList", "TryReserveError", "TryReserveErrorKind",
    "Bound", "btree_map", "btree_set", "vec_deque", "binary_heap", "linked_list"}
HASH_OK = {"Hash", "Hasher", "BuildHasher", "BuildHasherDefault", "DefaultHasher"}
# 時刻・乱数・ファイル・ネットワークの外部 crate（`-` は `_` に揃えて照合）
K5_TABLE = set("""rand rand_core getrandom fastrand oorandom nanorand chrono time uuid tempfile reqwest hyper ureq curl
socket2 mio walkdir glob dirs directories home nix libc rustix jiff humantime quanta instant web_time cap_std fs_err
async_std smol""".split())
CONFIRMED = {"fandhe_auth_secret", "psl", "subtle"}
# 直後の先頭 `::` が式・パスの始まりになる語（途中の区切りとは読まない）
EXPR_KW = {"return", "else", "in", "match", "if", "while", "break", "continue", "move", "as", "mut", "ref", "let", "yield",
    "await", "loop", "unsafe", "async", "where", "for", "impl", "dyn", "pub", "use"}
# std::path の型の関連関数のうちファイルを読むもの（完全修飾・別名経由の呼び出しを K3 にする）
PATH_FS = {"metadata", "canonicalize", "read_dir", "read_link", "symlink_metadata", "try_exists", "exists", "is_file",
    "is_dir", "is_symlink"}
K3_METHODS = {"canonicalize", "read_dir", "read_link", "symlink_metadata", "try_exists"}
INFO_MACROS = {"println", "eprintln", "print", "eprint", "dbg", "include_str", "include_bytes", "include", "env", "option_env"}
CFG_ATTR_HIDE = {"path", "macro_rules", "macro", "macro_export", "macro_use", "include"}
RULES = ("K1", "K2", "K3", "K4", "K5", "K6", "K7")
DENY_PATH = "scripts/search-llm-deny.txt"
DENY_NAME_CATS = ("llm-api", "local-inference", "llm-framework", "vector", "fulltext", "answer-search")
DENY = []
# workspace の member の分類（SECR-28）。表に無い member は検査不能。足すのは人が分類を確かめてから（ACPT-7。Provider 層に当たるかは未決）
MEMBER_CLASS = {"crates/core": "gate", **{"crates/" + m: "outside-gate" for m in (
    "secret", "db-tests", "client", "plugin-oidc", "rp-stub", "console-stub", "it-harness", "e2e-harness", "load-harness",
    "backend", "trial-deps", "minimal-host", "adapter-pg", "third-party-host")}}


def deny_norm(name):
    return name.lower().replace("_", "-")


def deny_match(name):
    """SECR-28 の表で名前を照合する（表の行順の先勝ち）。当たれば区分、無ければ None。"""
    n = deny_norm(name)
    for cat, kind, val in DENY:
        if kind == "exact" and n == val:
            return cat
        if kind == "word" and val in n:
            return cat
        if kind == "token" and val in n.split("-"):
            return cat
    return None


def deny_literal(text):
    """文字列リテラルに API のホスト・パスの語（literal の行）が含まれれば、その値。"""
    low = text.lower()
    for cat, kind, val in DENY:
        if kind == "literal" and val in low:
            return val
    return None


def parse_deny(text):
    """表の本文を [(区分, kind, 値)] にする。形が違う・区分の欠け・literal が 0 行なら検査不能。"""
    out = []
    for ln in text.split("\n"):
        if not ln.strip() or ln.startswith("#"):
            continue
        parts = ln.split("|")
        if len(parts) != 3:
            raise Insp("deny-table-malformed")
        cat, kind, val = parts
        if cat in DENY_NAME_CATS and kind in ("exact", "word", "token") and re.fullmatch(r"[a-z0-9_-]+", val):
            val = deny_norm(val)
        elif cat == "api-endpoint" and kind == "literal" and re.fullmatch(r"[a-z0-9._/-]+", val):
            pass
        else:
            raise Insp("deny-table-malformed")
        out.append((cat, kind, deny_norm(val) if kind != "literal" else val))
    if any(not [r for r in out if r[0] == c] for c in DENY_NAME_CATS) or not [r for r in out if r[1] == "literal"]:
        raise Insp("deny-table-incomplete")
    return out


def read_deny(root, listed):
    """SECR-28 の表を追跡対象から読む（一覧に無い・シンボリックリンク・読めない・形が違えば検査不能）。"""
    full = os.path.join(root, DENY_PATH)
    if DENY_PATH not in listed or os.path.islink(full):
        raise Insp("deny-table-missing")
    try:
        with open(full, "rb") as fh:
            text = fh.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise Insp("deny-table-unreadable")
    return parse_deny(text)


def judge(p, glob=False):
    """完全パスを分類する。違反なら (規則, 名前)、そうでなければ None。"""
    r = p[0]
    if r in STD_ROOTS:
        name = "::".join(p)
        if len(p) == 1:
            return ("K6", name)
        m, rest = p[1], p[2:]
        if glob and m not in PURE:
            return ("K6", name + "::*")
        if m == "path":
            if not glob and len(rest) >= 2 and rest[0] in ("Path", "PathBuf") and rest[1] in PATH_FS:
                return ("K3", name)
            return None
        if glob:
            return None if m in PURE else ("K6", name + "::*")
        if m == "time":
            return None if (not rest or rest[0] in TIME_OK) else ("K1", name)
        if m == "net":
            return None if (not rest or rest[0] in ADDR_OK) else ("K4", name)
        if m in ("fs", "os"):
            return ("K3", name)
        if m == "hash":
            if not rest or rest[0] in HASH_OK:
                return None
            return ("K2", name) if rest[0] == "RandomState" else ("K6", name)
        if m == "collections":
            if not rest or rest[0] in COLL_OK:
                return None
            return ("K2", name) if rest[0] in ("HashMap", "HashSet", "hash_map", "hash_set") else ("K6", name)
        return None if m in PURE else ("K6", name)
    if r.replace("-", "_") in K5_TABLE:
        return ("K5", r)
    if deny_match(r):
        return ("K7", r)
    return None


def isp(toks, i, ch):
    return 0 <= i < len(toks) and toks[i][0] == "p" and toks[i][1] == ch


def isid(toks, i, w=None):
    """識別子か。w を渡したときはキーワード・固定の語の照合なので、raw 識別子（r#fn）は当てない。"""
    return 0 <= i < len(toks) and toks[i][0] == "id" and (w is None or (toks[i][1] == w and len(toks[i]) == 3))


def kwid(toks, i):
    """キーワードになり得る識別子か（raw 識別子を除く）。"""
    return isid(toks, i) and len(toks[i]) == 3


def cfg_kind(vals):
    """属性の中身が cfg(test) か cfg(all(test, ...)) のときだけ True（any・not・cfg_attr・doctest は試験の範囲にしない）。"""
    if vals == ["cfg", "(", "test", ")"]:
        return True
    return vals[:5] == ["cfg", "(", "all", "(", "test"] and len(vals) > 5 and vals[5] in (",", ")")


def attr_end(toks, i):
    """toks[i] が `#` の属性の終わり（`]` の次）と、中身の語の並びを返す。"""
    j = i + 1
    if isp(toks, j, "!"):
        j += 1
    if not isp(toks, j, "["):
        return None
    depth, k = 0, j
    while k < len(toks):
        if isp(toks, k, "["):
            depth += 1
        elif isp(toks, k, "]"):
            depth -= 1
            if depth == 0:
                vals = [t[1] if t[0] in ("id", "p") else "\0" + t[0] for t in toks[j + 1:k]]
                return k + 1, vals
        k += 1
    raise Insp("unclosed-attribute")


def skip_mods(toks, k):
    """項目の先頭の可視性・修飾子（pub・pub(..)・async・unsafe・default・safe・extern "abi"）を飛ばした位置と、extern を飛ばしたかを返す。"""
    n, j, ext = len(toks), k, False
    while j < n:
        if isid(toks, j, "pub"):
            j += 1
            if isp(toks, j, "("):
                d = 0
                while j < n:
                    if isp(toks, j, "("):
                        d += 1
                    elif isp(toks, j, ")"):
                        d -= 1
                        if d == 0:
                            j += 1
                            break
                    j += 1
        elif kwid(toks, j) and toks[j][1] in ("async", "unsafe", "default", "safe"):
            j += 1
        elif isid(toks, j, "extern"):
            ext = True
            j += 1
            if j < n and toks[j][0] == "str":
                j += 1
        else:
            break
    return j, ext


def item_form_ok(toks, k):
    """cfg(test) の後ろが、試験の範囲にしてよい項目か `let` の形か。許す形だけを True にする（それ以外は呼び出し側が検査不能にする）。"""
    j, ext = skip_mods(toks, k)
    if not isid(toks, j):
        return ext and isp(toks, j, "{")
    if not kwid(toks, j):
        return False
    w = toks[j][1]
    if w in ("fn", "mod", "struct", "enum", "impl", "trait", "use", "type", "let"):
        return True
    if w == "const":
        return isid(toks, j + 1) and ((kwid(toks, j + 1) and toks[j + 1][1] in ("fn", "unsafe", "async", "extern")) or isp(toks, j + 2, ":"))
    if w == "static":
        return (isid(toks, j + 1, "mut") and isid(toks, j + 2)) or (isid(toks, j + 1) and isp(toks, j + 2, ":"))
    if w == "union":
        return isid(toks, j + 1) and (isp(toks, j + 2, "{") or isp(toks, j + 2, "<"))
    if w == "macro_rules":
        return isp(toks, j + 1, "!") and isid(toks, j + 2)
    return False


def item_is_semi(toks, k):
    """項目の先頭（可視性・修飾子の後）の 1 語だけで `;` 終わりかを決める（const fn・ジェネリクスの const は波括弧終わり）。"""
    j, _ = skip_mods(toks, k)
    if not kwid(toks, j):
        return False
    w = toks[j][1]
    # `;` 終わりか `{}` 終わりかを決められない形（const { … }・static の閉包など）は、試験の範囲を誤って広げないよう検査不能にする
    if w == "const":
        if isid(toks, j + 1):
            return not (kwid(toks, j + 1) and toks[j + 1][1] in ("fn", "unsafe", "async", "extern"))
        raise Insp("cfg-test-item-end")
    if w == "static":
        if isid(toks, j + 1):
            return True
        raise Insp("cfg-test-item-end")
    return w in ("type", "use", "let")


def item_end(toks, k):
    """属性の後の項目の終わり（次の位置）。`;` か、波括弧の対の閉じ（const・static・type・use・let は `;`）。"""
    n, depth = len(toks), 0
    semi = item_is_semi(toks, k)
    j = k
    while j < n:
        t = toks[j]
        if t[0] == "p":
            c = t[1]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    raise Insp("unbalanced-bracket")
                if depth == 0 and c == "}" and not semi:
                    return j + 1
            elif c == ";" and depth == 0:
                return j + 1
        j += 1
    raise Insp("item-end")


def split_tokens(toks):
    """(本番の語, 試験の範囲の語) に分ける。正確に cfg(test)・cfg(all(test, ...)) の付いた項目だけを試験側へ。"""
    n = len(toks)
    prod, rem = [], []
    i, bd = 0, 0
    while i < n:
        t = toks[i]
        if t[0] == "p" and t[1] == "#":
            ae = attr_end(toks, i)
            if ae is not None:
                j, testy, jumped = i, False, False
                while j < n and isp(toks, j, "#"):
                    e = attr_end(toks, j)
                    if e is None:
                        break
                    inner = isp(toks, j + 1, "!")
                    if cfg_kind(e[1]):
                        # 試験の範囲にしてよいのは、`#` の直前がファイル先頭・`;`・`{`・`}`・`]` で、後ろが項目か let の形のときだけ。
                        # match の腕・構造体式の欄・ジェネリクス・閉包の引数・配列の要素などに付いた cfg(test) は、範囲が決まらないので検査不能
                        if not (i == 0 or (toks[i - 1][0] == "p" and toks[i - 1][1] in (("{", "]") if inner else (";", "{", "}", "]")))):
                            raise Insp("cfg-test-item-end")
                        if inner:
                            if bd == 0:
                                rem.extend(toks[i:])
                                return prod, rem
                            d, q = 0, e[0]
                            while q < n:
                                if isp(toks, q, "{"):
                                    d += 1
                                elif isp(toks, q, "}"):
                                    if d == 0:
                                        break
                                    d -= 1
                                q += 1
                            if q >= n:
                                raise Insp("unclosed-bracket")
                            rem.extend(toks[i:q])
                            i, jumped = q, True
                            break
                        testy = True
                    j = e[0]
                if jumped:
                    continue
                if testy:
                    if not item_form_ok(toks, j):
                        raise Insp("cfg-test-item-end")
                    k = item_end(toks, j)
                    rem.extend(toks[i:k])
                    i = k
                else:
                    prod.extend(toks[i:j])
                    i = j
                continue
        if t[0] == "p" and t[1] == "{":
            bd += 1
        elif t[0] == "p" and t[1] == "}":
            bd -= 1
        prod.append(t)
        i += 1
    return prod, rem


def find_mods(toks):
    """`mod x;` の宣言を (入れ子のインラインのモジュール名の並び, 名前) で返す。"""
    stack, out, i, n = [], [], 0, len(toks)
    mstack = []  # 開いた括弧ごとに「マクロ呼び出しの引数・macro_rules! の本体か」
    while i < n:
        t = toks[i]
        # DPOL-1: `mod $x;`（マクロ変数の名前のモジュール）は、どのファイルを取り込むか追えない。宣言を数えないまま
        # 別の経路（#[cfg(test)] mod x; など）で同じファイルが試験専用と分類されうるので、検査不能にする
        if (t[0] == "id" and t[1] == "mod" and len(t) == 3 and isp(toks, i + 1, "$")
                and not isp(toks, i - 1, ".") and not (isp(toks, i - 1, ":") and isp(toks, i - 2, ":"))):
            raise Insp("mod-macro-variable")
        # DPOL-1: `mod` の直後が「識別子」でない形（マクロの引数として渡した `m!(mod, x)` が `$k $n;` に入る形など）は、
        # 宣言を数えないまま同じファイルが試験専用と分類されうるので、検査不能にする
        if (t[0] == "id" and t[1] == "mod" and len(t) == 3 and not isid(toks, i + 1)
                and not isp(toks, i - 1, ".") and not (isp(toks, i - 1, ":") and isp(toks, i - 2, ":"))):
            raise Insp("mod-form")
        # DPOL-1: マクロ呼び出しの引数（`名前!` の直後の括弧の中）と macro_rules! の本体の中の `mod` は、形によらず検査不能にする。
        # 引数の中の `mod x {}`・`mod x;` を宣言と読むと、マクロが組み立てる宣言（`m!(mod x {} y)` が `$k $b;` に入る形など）と
        # 別の経路で同じファイルが試験専用に分類されうる
        if t[0] == "id" and t[1] == "mod" and len(t) == 3 and any(mstack):
            raise Insp("mod-in-macro")
        if t[0] == "id" and t[1] == "mod" and len(t) == 3 and isid(toks, i + 1) and not isp(toks, i - 1, ".") and not (isp(toks, i - 1, ":") and isp(toks, i - 2, ":")):
            name = toks[i + 1][1]
            if isp(toks, i + 2, ";"):
                out.append((tuple(x for x in stack if x), name))
                i += 3
                continue
            if isp(toks, i + 2, "{"):
                stack.append(name)
                mstack.append(False)
                i += 3
                continue
            raise Insp("mod-syntax")
        if t[0] == "p" and t[1] in "([{":
            mstack.append((isp(toks, i - 1, "!") and isid(toks, i - 2))
                          or (isid(toks, i - 1) and isp(toks, i - 2, "!") and isid(toks, i - 3, "macro_rules")))
        elif t[0] == "p" and t[1] in ")]}" and mstack:
            mstack.pop()
        if t[0] == "p" and t[1] == "{":
            stack.append(None)
        elif t[0] == "p" and t[1] == "}":
            if not stack:
                raise Insp("unbalanced-bracket")
            stack.pop()
        i += 1
    if stack:
        raise Insp("unclosed-bracket")
    return out


def forbidden_forms(toks):
    """#[path]・include!・extern crate は追えないので検査不能にする。"""
    for i, t in enumerate(toks):
        if t[0] == "id":
            if t[1] == "path" and isp(toks, i - 1, "[") and isp(toks, i + 1, "="):
                return "path-attribute"
            if t[1] == "include" and isp(toks, i + 1, "!"):
                return "include-macro"
            if t[1] == "extern" and isid(toks, i + 1, "crate"):
                return "extern-crate"
            if t[1] == "cfg_attr" and isp(toks, i - 1, "["):
                d, k = 0, i - 1
                while k < len(toks):
                    if isp(toks, k, "["):
                        d += 1
                    elif isp(toks, k, "]"):
                        d -= 1
                        if d == 0:
                            break
                    elif toks[k][0] == "id" and toks[k][1] in CFG_ATTR_HIDE:
                        return "cfg-attr-hidden-form"
                    k += 1
    return None


def macro_defs(toks):
    """本番の語の並びにある macro_rules! の定義を (名前, 定義の語の指紋, 行) の並びで返す。
    定義の形でない macro_rules・decl_macro（`macro`）は検査不能。定義の中は指紋に含め、中の入れ子は別に数えない。"""
    out, n, i = [], len(toks), 0
    while i < n:
        t = toks[i]
        if t[0] == "id" and t[1] == "macro":
            raise Insp("macro-decl-form")
        if t[0] == "id" and t[1] == "macro_rules":
            if not (isp(toks, i + 1, "!") and isid(toks, i + 2) and i + 3 < n and toks[i + 3][0] == "p"
                    and toks[i + 3][1] in "([{") or isp(toks, i - 1, ".") or isp(toks, i - 1, ":"):
                raise Insp("macro-rules-form")
            d, k = 0, i + 3
            while k < n:
                if toks[k][0] == "p" and toks[k][1] in "([{":
                    d += 1
                elif toks[k][0] == "p" and toks[k][1] in ")]}":
                    d -= 1
                    if d == 0:
                        break
                k += 1
            if k >= n:
                raise Insp("unclosed-bracket")
            b = i
            while isp(toks, b - 1, "]"):
                dd, q = 0, b - 1
                while q >= 0:
                    if isp(toks, q, "]"):
                        dd += 1
                    elif isp(toks, q, "["):
                        dd -= 1
                        if dd == 0:
                            break
                    q -= 1
                if q < 1 or not isp(toks, q - 1, "#"):
                    break
                b = q - 1
            h = hashlib.sha256()
            for x in toks[b:k + 1]:
                # 要素の並びは repr で曖昧さなく書く（値に改行・NUL を含む文字列でも、別の語の並びと同じ指紋にならない）
                h.update((repr((x[0], x[1], len(x) > 3)) + "\n").encode("utf-8", "surrogatepass"))
            out.append((toks[i + 2][1], h.hexdigest(), t[2]))
            i = k + 1
            continue
        i += 1
    return out


def check_macros(prodtok, prod, allow):
    """走査対象の本番コードの macro_rules! の定義を許可表（(ファイル, 名前, 指紋) の多重集合）と照合する。
    マクロの展開は字句の走査では追えないので、定義を許可表で縛る。許可表に無い定義・指紋の変化・件数の増加・
    実体の無い許可表の行は、すべて検査不能（終了コード 2）。"""
    errs, left = [], {}
    for row in allow:
        left[row] = left.get(row, 0) + 1
    for f in sorted(prod):
        try:
            defs = macro_defs(prodtok[f])
        except Insp as e:
            errs.append("%s: %s" % (f, e))
            continue
        for name, dig, _ in defs:
            key = (f, name, dig)
            if left.get(key, 0) > 0:
                left[key] -= 1
            else:
                errs.append("%s: macro-rules-not-allowlisted %s %s" % (f, name, dig))
    for (f, name, dig), c in sorted(left.items()):
        if c > 0:
            errs.append("%s: macro-rules-allowlist-row-missing %s %s" % (f, name, dig))
    return errs


def parse_use(toks, i):
    """`use` の次の位置から木を平らにする。(項目 [(パス, 別名, glob, 行)], `;` の次の位置)。"""
    n, entries = len(toks), []

    def tree(i, prefix):
        if isp(toks, i, ":") and isp(toks, i + 1, ":"):
            i += 2
        if isp(toks, i, "{"):
            return group(i, prefix)
        path, line = list(prefix), toks[i][2] if i < n else 0
        while True:
            if isp(toks, i, "*"):
                entries.append((path, None, True, line))
                return i + 1
            if not isid(toks, i):
                raise Insp("use-syntax")
            path.append(toks[i][1])
            i += 1
            if isp(toks, i, ":") and isp(toks, i + 1, ":"):
                i += 2
                if isp(toks, i, "{"):
                    return group(i, path)
                continue
            break
        alias = None
        if isid(toks, i, "as"):
            if i + 1 >= n or toks[i + 1][0] != "id":
                raise Insp("use-syntax")
            alias = toks[i + 1][1]
            i += 2
        if path[-1] == "self" and len(path) > 1:
            path = path[:-1]
        entries.append((path, alias or path[-1], False, line))
        return i

    def group(i, prefix):
        i += 1
        while not isp(toks, i, "}"):
            if i >= n:
                raise Insp("unclosed-use")
            i = tree(i, prefix)
            if isp(toks, i, ","):
                i += 1
        return i + 1

    i = tree(i, [])
    if not isp(toks, i, ";"):
        raise Insp("use-syntax")
    return entries, i + 1


def is_pub_use(toks, i):
    """`use` の直前が pub・pub(...) か。"""
    j = i - 1
    if isp(toks, j, ")"):
        while j >= 0 and not isp(toks, j, "("):
            j -= 1
        j -= 1
    return isid(toks, j, "pub")


def expand(path, aliases, depth=0):
    """先頭の別名を推移的に解く（use の順序によらない）。std 系の根・解けない先頭はそのまま返す。循環は検査不能。"""
    if depth > 16:
        raise Insp("alias-cycle")
    h = path[0]
    if h in STD_ROOTS or h not in aliases:
        return [path]
    out = []
    for e in aliases[h]:
        out.extend(expand(e + path[1:], aliases, depth + 1))
    return out


def rules(toks):
    """語の並びから (規則, 行, 名前) と、参考の語の数（出力・コンパイル時の読み取りのマクロ）を返す。"""
    hits, info, n = [], {}, len(toks)
    aliases, skip, i, allents, selfents = {}, [], 0, [], []
    pend = []
    while i < n:
        if isid(toks, i, "use") and not isp(toks, i + 1, "<") and not isp(toks, i - 1, ".") and not (isp(toks, i - 1, ":") and isp(toks, i - 2, ":")):
            ents, j = parse_use(toks, i + 1)
            skip.append((i, j))
            for path, alias, glob, line in ents:
                if path[0] == "self" and len(path) > 1:
                    selfents.append((path[1:], alias, glob, line, is_pub_use(toks, i)))
                    continue
                if path[0] in ("crate", "self", "super"):
                    continue
                allents.append((path, glob, line, is_pub_use(toks, i)))
                if alias and alias != "_" and not glob and path != [alias]:
                    aliases.setdefault(alias, []).append(path)
            i = j
        else:
            i += 1
    # DPOL-1: self:: 経由の import は、先頭が（use で取り込んだ）別名なら別名として解く。局所の項目は従来どおり追わない
    for _ in range(4):
        for path, alias, glob, line, pub in selfents:
            if path[0] not in aliases or path[0] in STD_ROOTS:
                continue
            ent = (path, glob, line, pub)
            if ent not in allents:
                allents.append(ent)
            if alias and alias != "_" and not glob and path != [alias] and path not in aliases.get(alias, []):
                aliases.setdefault(alias, []).append(path)
    late = []
    has_mod = any(isid(toks, k, "mod") and isid(toks, k + 1) for k in range(n))
    for path, glob, line, is_pub in allents:
        for e in expand(path, aliases):
            # DPOL-1: 別名を解いた後の std のモジュールの再公開、および子モジュールを持つファイルでの
            # std のモジュールの取り込み（子が super 経由で呼べる）は追わず、検査不能にする
            if e[0] in STD_ROOTS and is_pub and (glob or len(e) <= 2):
                raise Insp("std-module-reexport")
            v = judge(e, glob)
            if v:
                hits.append((v[0], line, v[1]))
            elif has_mod and e[0] in STD_ROOTS and not glob and len(e) == 2 and e[1] not in PURE:
                late.append("std-module-import-with-child-mods")
    if late and not hits:
        raise Insp(late[0])
    skipset = set()
    for a, b in skip:
        skipset.update(range(a, b))
    for i, t in enumerate(toks):
        if i in skipset:
            continue
        if t[0] == "id":
            if isp(toks, i + 1, "!") and t[1] in INFO_MACROS:
                info[t[1]] = info.get(t[1], 0) + 1
            if isp(toks, i - 1, ".") and t[1] in K3_METHODS and isp(toks, i + 1, "("):
                hits.append(("K3", t[2], "." + t[1] + "()"))
            if not (isp(toks, i + 1, ":") and isp(toks, i + 2, ":")):
                continue
            if isp(toks, i - 1, "."):
                continue
            if isp(toks, i - 1, ":") and isp(toks, i - 2, ":") and (
                    (isid(toks, i - 3) and toks[i - 3][1] not in EXPR_KW)
                    or (isp(toks, i - 3, ">") and t[1] not in STD_ROOTS)):
                continue
            segs, j = [], i
            while isid(toks, j):
                segs.append(toks[j][1])
                if isp(toks, j + 1, ":") and isp(toks, j + 2, ":"):
                    j += 3
                else:
                    break
            if len(segs) < 2:
                continue
            # DPOL-1: self::別名::… / crate::別名::… は別名を展開して判定する
            if segs[0] in ("self", "crate") and len(segs) >= 3 and segs[1] in aliases:
                segs = segs[1:]
            if segs[0] in aliases:
                for e in [x for a in aliases[segs[0]] for x in expand(a, aliases)]:
                    if e[0] in ("crate", "self", "super") or judge(e) is not None:
                        continue
                    v = judge(e + segs[1:])
                    if v:
                        hits.append((v[0], t[2], v[1]))
            elif segs[0] in STD_ROOTS:
                v = judge(segs)
                if v:
                    hits.append((v[0], t[2], v[1]))
            elif segs[0] not in ("crate", "self", "super", "Self") and deny_match(segs[0]):
                hits.append(("K7", t[2], segs[0]))
    # SECR-28: API のホスト・パスの語を含む文字列（本文は出さず、当たった語だけ報告する）
    for i, t in enumerate(toks):
        if t[0] == "str":
            lit = deny_literal(t[1])
            if lit:
                hits.append(("K7", t[2], lit))
    # DPOL-1: ファイルを読む関連関数の名前（PATH_FS）を起点に、`::` の前の修飾子を後ろ向きに取って分類する。
    # 山括弧付き（<T>::f・<T as Tr>::f・<::std::path::Path>::f）は型の名指しの形に依らず、ここで関数名まで含めて判定する。
    # 修飾子が追えない形（別名に無い先頭・super・自分の型・型の別名・ジェネリクス・射影・参照・配列・タプル）は合格にせず検査不能にする。
    # DPOL-1: マクロ変数がパスの区切りと隣り合う形は、根・別名・crate／self の別によらず、展開後の名前を追えないので検査不能にする
    # （`::$x`・`.$x`・`$x::`。`$crate::` は自分の crate の根で、std へは出ないので除く）。山括弧の `<$t as Tr>::固定の名前` は
    # 関数名が固定で PATH_FS に無ければ追う必要が無く（PATH_FS なら下の走査が、`>::$f` なら `::$x` が検査不能にする）、実コードにあるので通す。
    # 違反が既にあれば、その違反が失敗として出る
    for i, t in enumerate(toks):
        if i in skipset or not (t[0] == "p" and t[1] == "$"):
            continue
        if sep_adjacent(toks, i):
            pend.append(Insp("macro-variable-in-path"))
    for i, t in enumerate(toks):
        if i in skipset or t[0] != "id" or t[1] not in PATH_FS:
            continue
        if not (isp(toks, i - 1, ":") and isp(toks, i - 2, ":")):
            continue
        if isp(toks, i + 1, "!") and not isp(toks, i + 2, "="):
            continue
        try:
            kind, segs = qual_before(toks, i)
            if kind == "angle":
                for v in fs_classify(segs, t[1], aliases, "qualified-path-unresolved"):
                    hits.append((v[0], t[2], v[1]))
            else:
                # 山括弧でない修飾子の違反は上の走査が数える（二重に数えない）。ここは検査不能の判定だけ
                fs_classify(segs, t[1], aliases, "path-fs-qualifier-unresolved")
        except Insp as e:
            pend.append(e)
    # 違反が既にあれば（use std::path::* の K6 など）その違反が失敗として出る。違反が無いときだけ検査不能にする
    if pend and not hits:
        raise pend[0]
    return hits, info


def sep_adjacent(toks, i):
    """toks[i] が `$` のとき、マクロ変数・繰り返しがパスの区切り（`::`・`.`）と隣り合う、または名前を `!` で呼ぶ形か。
    `$x`・`$( … )` ＋ 区切り語 ＋ `*`／`+`／`?` の前後、区切り語そのものが `::`・`.` の形を含む。`$crate::` は自分の crate の根なので除く。"""
    if isp(toks, i - 1, ".") or (isp(toks, i - 1, ":") and isp(toks, i - 2, ":")):
        return True
    if isid(toks, i + 1):
        if isp(toks, i + 2, ":") and isp(toks, i + 3, ":") and toks[i + 1][1] != "crate":
            return True
        return isp(toks, i + 2, "!") and not isp(toks, i + 3, "=")
    if isp(toks, i + 1, "{"):
        return True
    if not isp(toks, i + 1, "("):
        return False
    d, k = 0, i + 1
    while k < len(toks):
        if isp(toks, k, "("):
            d += 1
        elif isp(toks, k, ")"):
            d -= 1
            if d == 0:
                break
        k += 1
    if k >= len(toks):
        return True

    def at_sep(e):
        return isp(toks, e, ".") or (isp(toks, e, ":") and isp(toks, e + 1, ":"))

    e = k + 1
    if at_sep(e):
        return True

    def isop(x):
        return x < len(toks) and toks[x][0] == "p" and toks[x][1] in ("*", "+", "?")

    if isop(e) and not isop(e + 1):
        e += 1
    else:
        e += 1
        if isop(e):
            e += 1
    return at_sep(e)


def qual_before(toks, i):
    """toks[i]（`::` の直後の関数名）の修飾子を ("angle", 型のパス) か ("path", 識別子の並び) で返す。追えない形は検査不能。"""
    j = i - 3
    if isp(toks, j, ">") and not (isp(toks, j - 1, "-") or isp(toks, j - 1, "=")):
        d, k = 0, j
        while k >= 0:
            if isp(toks, k, ">") and not (isp(toks, k - 1, "-") or isp(toks, k - 1, "=")):
                d += 1
            elif isp(toks, k, "<"):
                d -= 1
                if d == 0:
                    break
            elif toks[k][0] == "p" and toks[k][1] in ";{}":
                raise Insp("qualified-path-form")
            k -= 1
        if k < 0:
            raise Insp("qualified-path-form")
        # 型の後の山括弧（Foo<T>::f）・turbofish（f::<T>::g）は修飾付きパスの始まりではない
        if (isid(toks, k - 1) and not (kwid(toks, k - 1) and toks[k - 1][1] in EXPR_KW)) or (isp(toks, k - 1, ":") and isp(toks, k - 2, ":")):
            raise Insp("qualified-path-form")
        c, segs = k + 1, []
        if isp(toks, c, ":") and isp(toks, c + 1, ":"):
            c += 2
        while isid(toks, c) and toks[c][1] != "as":
            segs.append(toks[c][1])
            if isp(toks, c + 1, ":") and isp(toks, c + 2, ":"):
                c += 3
            else:
                c += 1
                break
        if not segs or not (c == j or isid(toks, c, "as")):
            raise Insp("qualified-path-form")
        return "angle", segs
    segs, c = [], j
    while isid(toks, c):
        segs.insert(0, toks[c][1])
        if isp(toks, c - 1, ":") and isp(toks, c - 2, ":"):
            c -= 3
        else:
            break
    else:
        # 先頭の `::`（大域のパス）の前が `>` なら、<T>::関連型::f の射影（比較・=> との区別は付けず検査不能に倒す）
        if isp(toks, c, ">") and not (isp(toks, c - 1, "-") or isp(toks, c - 1, "=")):
            raise Insp("qualified-path-form")
    if not segs:
        raise Insp("path-fs-qualifier-unresolved")
    return "path", segs


def fs_classify(segs, f, aliases, why):
    """修飾子 + 関数名（PATH_FS）を分類し、新しい違反の並びを返す。違反か検査不能の 2 値にする。
    先頭が別名・std の根に解けない形、および解いた先が違反にならない形（use … as P と同名の type P = … の食い違いなど）は why で検査不能にする。"""
    full = segs + [f]
    h = segs[0]
    if h in ("self", "crate") and len(segs) >= 2 and segs[1] in aliases:
        full = full[1:]
        h = full[0]
    out, bad = [], False
    if h in STD_ROOTS:
        v = judge(full)
        if v:
            out.append(v)
        else:
            bad = True
    elif h in aliases:
        for e in [x for a in aliases[h] for x in expand(a, aliases)]:
            if judge(e) is not None:
                continue
            v = judge(e + full[1:])
            if v:
                out.append(v)
            else:
                bad = True
    else:
        bad = True
    if bad:
        raise Insp(why)
    return out


def mod_dir(f):
    d, b = os.path.split(f)
    return d if b in ("lib.rs", "main.rs", "mod.rs") else os.path.join(d, b[:-3])


def reach(files, lexed, pick):
    """lib.rs から mod をたどった到達集合。pick(語の並び) は走査に使う語。"""
    seen, work, errs = {"src/lib.rs"}, ["src/lib.rs"], []
    while work:
        f = work.pop()
        try:
            mods = find_mods(pick(lexed[f]))
        except Insp as e:
            errs.append("%s: %s" % (f, e))
            continue
        for stack, name in mods:
            base = os.path.join(mod_dir(f), *stack)
            cands = [c for c in (os.path.join(base, name + ".rs"), os.path.join(base, name, "mod.rs")) if c in files]
            if len(cands) != 1:
                errs.append("%s: mod-%s %s" % (f, "ambiguous" if cands else "not-found", name))
                continue
            if cands[0] not in seen:
                seen.add(cands[0])
                work.append(cands[0])
    return seen, errs


def dep_names(doc, ws=None):
    """依存の実体の package 名。workspace 継承は [workspace.dependencies] の実体を引く（解けなければ検査不能）。"""
    out = []
    wsd = ((ws or {}).get("workspace") or {}).get("dependencies") or {}

    def real(k, v):
        if isinstance(v, dict) and v.get("workspace") is True:
            w = wsd.get(k)
            if w is None:
                raise Insp("unresolved-workspace-dependency %s" % k)
            return w["package"] if isinstance(w, dict) and isinstance(w.get("package"), str) else k
        return v["package"] if isinstance(v, dict) and isinstance(v.get("package"), str) else k

    def tables(d):
        for key in ("dependencies", "build-dependencies", "build_dependencies"):
            t = d.get(key)
            if isinstance(t, dict):
                for k, v in t.items():
                    out.append(real(k, v))
    tables(doc)
    for sub in (doc.get("target") or {}).values():
        if isinstance(sub, dict):
            tables(sub)
    return out


def scan_crate(files, manifest, sentinel=None, ws_manifest="", macro_allow=None):
    """files: crate 内の相対パス -> 本文（src/ の *.rs）。戻り値は辞書（hits・thits・errors・counts・info）。"""
    res = {"hits": [], "thits": [], "errors": [], "nprod": 0, "ntest": 0, "info": {}, "tinsp": 0}
    err = res["errors"]
    if "src/lib.rs" not in files:
        err.append("src/lib.rs: missing")
        return res
    try:
        doc = tomllib.loads(manifest)
    except tomllib.TOMLDecodeError:
        err.append("Cargo.toml: toml")
        return res
    if isinstance((doc.get("lib") or {}).get("path"), str):
        err.append("Cargo.toml: lib-path")
    try:
        wsdoc = tomllib.loads(ws_manifest) if ws_manifest else {}
        names = dep_names(doc, wsdoc)
    except tomllib.TOMLDecodeError:
        err.append("Cargo.toml: workspace-toml")
        return res
    except Insp as e:
        err.append("Cargo.toml: %s" % e)
        return res
    for name in names:
        norm = name.replace("-", "_")
        if deny_match(name):
            res["hits"].append(("K7", "Cargo.toml", 0, name))
        elif norm in K5_TABLE:
            res["hits"].append(("K5", "Cargo.toml", 0, name))
        elif norm not in CONFIRMED:
            err.append("Cargo.toml: unclassified-dependency %s" % name)
    lexed, prodtok, remtok = {}, {}, {}
    for f, text in sorted(files.items()):
        try:
            lexed[f] = lex(text)
            prodtok[f], remtok[f] = split_tokens(lexed[f])
            bad = forbidden_forms(lexed[f])
            if bad:
                err.append("%s: %s" % (f, bad))
        except Insp as e:
            err.append("%s: %s" % (f, e))
    if err:
        return res
    prod, e1 = reach(files, lexed, lambda t: split_tokens(t)[0])
    full, e2 = reach(files, lexed, lambda t: t)
    err.extend(e1 + e2)
    for f in sorted(files):
        if f not in full and f not in prod:
            err.append("%s: unreachable" % f)
    if err:
        return res
    # 許可表の照合は個別の形の検査と重ねる（多層）。どちらの理由も出す
    merr = check_macros(prodtok, prod, macro_allow) if macro_allow is not None else []
    for f in sorted(files):
        try:
            if f in prod:
                res["nprod"] += 1
                h, inf = rules(prodtok[f])
                res["hits"].extend((r, f, ln, nm) for r, ln, nm in h)
                ttoks = remtok[f]
            else:
                res["ntest"] += 1
                inf = {}
                ttoks = lexed[f]
            for k, v in inf.items():
                res["info"][k] = res["info"].get(k, 0) + v
        except Insp as e:
            err.append("%s: %s" % (f, e))
            continue
        # 試験の範囲の走査は参考。ここで追えない形は合否に入れず件数だけ数える（試験を合否から除く契約）。
        # 試験の範囲の境界そのものを決められない形（cfg-test-item-end など）は、上の語の分割・走査で検査不能になる
        try:
            th, _ = rules(ttoks) if ttoks else ([], {})
            res["thits"].extend((r, f, ln, nm) for r, ln, nm in th)
        except Insp:
            res["tinsp"] += 1
    err.extend(merr)
    if sentinel:
        sf, words = sentinel
        t = prodtok.get(sf, [])
        got = {t[i + 1][1] for i in range(len(t) - 1) if (t[i][0] == "id" and t[i][1] == "trait" and len(t[i]) == 3 and t[i + 1][0] == "id")}
        if not set(words) <= got:
            err.append("sentinel: %s lacks trait %s" % (sf, "/".join(sorted(set(words) - got))))
    return res


def selftest(table=None):
    global DENY
    bad = []
    DENY = table
    LIB = "src/lib.rs"

    def run(files, manifest="[package]\nname = \"x\"\n", sentinel=None, ws=""):
        return scan_crate(files, manifest, sentinel, ws)

    def rules_of(src, extra=None):
        d = {LIB: src}
        d.update(extra or {})
        r = run(d)
        return sorted(h[0] for h in r["hits"]), r

    pos = {
        "K1": "fn f() { let _ = std::time::SystemTime::now(); }",
        "K1-instant": "use std::time::Instant;",
        "K1-nested": "use std::{fmt, time::{Duration, UNIX_EPOCH}};",
        "K1-alias": "use std::time::SystemTime as T;",
        "K1-mod": "use std::time;\nfn f() { let _ = time::Instant::now(); }",
        "K1-macro": "macro_rules! m { () => { std::time::Instant::now() } }",
        "K1-multi": "use std::time::{\n    Duration,\n    Instant,\n};",
        "K2": "use std::collections::HashMap;",
        "K2-hasher": "use std::hash::RandomState;",
        "K3": "use std::fs::File;",
        "K3-method": "fn f(p: &Path) { let _ = p.canonicalize(); }",
        "K4": "use std::net::TcpStream;",
        "K4-path": "fn f() { let _ = core::net::UdpSocket::bind(a); }",
        "K6": "use std::env;",
        "K6-glob": "use std::time::*;",
        "K6-glob-path": "use std::path::*;\nfn f(p: &Path) { let _ = Path::metadata(p); }",
        "K6-rootalias": "use std as s;",
    }
    want = {"K1": "K1", "K1-instant": "K1", "K1-nested": "K1", "K1-alias": "K1", "K1-mod": "K1", "K1-macro": "K1",
            "K1-multi": "K1", "K2": "K2", "K2-hasher": "K2", "K3": "K3", "K3-method": "K3", "K4": "K4", "K4-path": "K4", "K6": "K6",
            "K6-glob": "K6", "K6-glob-path": "K6", "K6-rootalias": "K6"}
    for k, src in pos.items():
        got, _ = rules_of(src)
        if got != [want[k]]:
            bad.append("positive %s: %s" % (k, got))
    got, _ = rules_of("", None)
    r = run({LIB: ""}, "[package]\nname=\"x\"\n[dependencies]\nrand = \"1\"\n")
    if [h[0] for h in r["hits"]] != ["K5"]:
        bad.append("positive K5")
    r = run({LIB: ""}, "[package]\nname=\"x\"\n[target.'cfg(unix)'.dependencies]\nalias = { package = \"getrandom\", version = \"1\" }\n")
    if [h[0] for h in r["hits"]] != ["K5"]:
        bad.append("positive K5 alias package")
    r = run({LIB: ""}, "[package]\nname=\"x\"\n[dependencies]\nunknown-crate = \"1\"\n")
    if not r["errors"]:
        bad.append("unclassified dependency is not an error")

    wsm = "[workspace.dependencies]\npsl = { package = \"rand\", version = \"1\" }\n"
    r = run({LIB: ""}, "[package]\nname=\"x\"\n[dependencies]\npsl = { workspace = true }\n", ws=wsm)
    if [h[0] for h in r["hits"]] != ["K5"]:
        bad.append("positive K5 workspace package")
    r = run({LIB: ""}, "[package]\nname=\"x\"\n[dependencies]\npsl = { workspace = true }\n", ws="")
    if not r["errors"]:
        bad.append("unresolved workspace dependency is not an error")
    for k, src in {
        "K1-leading-return": "fn f() { return ::std::time::SystemTime::now(); }",
        "K1-leading-else": "fn f(a: bool) { if a { 1 } else ::std::time::Instant::now() }",
        "K1-chain-alias": "use std::time as t;\nuse t::Instant as I;\nfn f() { let _ = I::now(); }",
        "K1-chain-alias-rev": "use t::Instant;\nuse std::time as t;",
        "K1-self-import-alias": "use std::time as t;\nuse self::t::Instant;\nfn f() { let _ = Instant::now(); }",
        "K1-self-import-alias-rev": "use self::t::Instant;\nuse std::time as t;\nfn f() { let _ = Instant::now(); }",
        "K1-self-expr-alias": "use std::time as t;\nfn f() { let _ = self::t::Instant::now(); }",
        "K1-crate-expr-alias": "use std::time as t;\nfn f() { let _ = crate::t::Instant::now(); }",
        "K1-self-import-external": "use subtle::{self, ConstantTimeEq};\nfn f() { let _ = std::time::Instant::now(); }",
        "K1-const-generic-cfg-test": "#[cfg(test)]\nfn f<const N: usize>() {}\nfn g() { let _ = std::time::Instant::now(); }",
        "K1-inner-cfg-test-block": "mod m { #![cfg(test)]\n fn t() {} }\nfn g() { let _ = std::time::Instant::now(); }",
    }.items():
        got, r = rules_of(src)
        if got != ["K1"] or r["errors"]:
            bad.append("positive %s: %s %s" % (k, got, r["errors"]))

    # DPOL-1: 山括弧付き完全修飾（<T>::f・<T as Tr>::f）は、型の名指し方（単一の識別子・別名・先頭 ::・crate／self 経由）に依らず分類する
    pimp = "use std::path::Path;\nuse std::path::Path as P;\nuse std::path as q;\nuse std::path::PathBuf;\n"
    for k, body in {
        "K3-angle-single-ident": "<Path>::metadata(p)",
        "K3-angle-alias": "<P>::metadata(p)",
        "K3-angle-leading-colons": "<::std::path::Path>::metadata(p)",
        "K3-angle-core-root": "<::core::path::Path>::metadata(p)",
        "K3-angle-module-alias": "<q::Path>::exists(p)",
        "K3-angle-self-alias": "<self::P>::metadata(p)",
        "K3-angle-crate-alias": "<crate::P>::is_file(p)",
        "K3-angle-as-trait": "<Path as AsRef<OsStr>>::metadata(p)",
        "K3-angle-as-trait-leading": "<::std::path::Path as Tr>::canonicalize(p)",
        "K3-angle-as-alias-trait": "<P as Tr>::read_dir(p)",
        "K3-angle-pathbuf": "<PathBuf>::try_exists(p)",
        "K3-angle-fn-pointer": "<Path>::symlink_metadata",
        "K3-angle-after-return": "return <Path>::exists(p)",
        "K3-angle-after-arrow": "match 1 { _ => <Path>::is_dir(p), }",
    }.items():
        src = pimp + "fn f(p: &Path) { let _ = %s; }" % body
        got, r = rules_of(src)
        if got != ["K3"] or r["errors"]:
            bad.append("positive %s: %s %s" % (k, got, r["errors"]))
    # 解決できない修飾子は合格にせず、理由名つきの検査不能にする（構文の誤りと区別するため理由名まで確かめる）
    for k, (src, why) in {
        "angle-super": ("use std::path::Path;\nfn f(p: &Path) { let _ = <super::Path>::metadata(p); }", "qualified-path-unresolved"),
        "angle-local": ("fn f(p: &Foo) { let _ = <Foo>::exists(p); }", "qualified-path-unresolved"),
        "angle-self-type": ("fn f(p: &Foo) { let _ = <Self>::exists(p); }", "qualified-path-unresolved"),
        "angle-crate-local": ("fn f(p: &Foo) { let _ = <crate::Foo as Tr>::metadata(p); }", "qualified-path-unresolved"),
        "angle-ref": ("use std::path::Path;\nfn f(p: &Path) { let _ = <&Path>::metadata(p); }", "qualified-path-form"),
        "angle-tuple": ("fn f() { let _ = <(Path)>::exists(p); }", "qualified-path-form"),
        "angle-slice": ("fn f() { let _ = <[Path]>::exists(p); }", "qualified-path-form"),
        "angle-generic": ("use std::path::Path;\nfn f() { let _ = <Foo<Path>>::exists(p); }", "qualified-path-form"),
        "angle-nested": ("use std::path::Path;\nfn f() { let _ = <<Path as Tr>::Out>::exists(p); }", "qualified-path-form"),
        "angle-projection": ("use std::path::Path;\nfn f() { let _ = <Path as Tr>::Out::exists(p); }", "qualified-path-form"),
        "angle-dyn": ("fn f() { let _ = <dyn Tr>::exists(p); }", "qualified-path-form"),
        "angle-macro-var": ("macro_rules! m { ($t:ty) => { <$t>::metadata(p) } }", "qualified-path-form"),
        "angle-generic-after-type": ("fn f() { let _ = Foo<Bar>::exists(p); }", "qualified-path-form"),
        "plain-type-alias": ("type P = std::path::Path;\nfn f(p: &P) { let _ = P::metadata(p); }", "path-fs-qualifier-unresolved"),
        "plain-self": ("impl Tr for std::path::Path { fn g(&self) { let _ = Self::metadata(self); } }", "path-fs-qualifier-unresolved"),
        "plain-super": ("fn f(p: &Path) { let _ = super::Path::metadata(p); }", "path-fs-qualifier-unresolved"),
        "plain-crate-local": ("fn f(p: &Path) { let _ = crate::util::exists(p); }", "path-fs-qualifier-unresolved"),
        "plain-macro-var": ("macro_rules! m { ($t:ty) => { $t::metadata(p) } }", "macro-variable-in-path"),
        "shadow-use-then-type-plain": ("use subtle::Choice as P;\nfn f(p: &std::path::Path) { type P = std::path::Path; let _ = P::metadata(p); }", "path-fs-qualifier-unresolved"),
        "shadow-use-then-type-angle": ("use subtle::Choice as P;\nfn f(p: &std::path::Path) { type P = std::path::Path; let _ = <P>::metadata(p); }", "qualified-path-unresolved"),
        "shadow-use-then-type-angle-trait": ("use subtle::Choice as P;\nfn f(p: &std::path::Path) { type P = std::path::Path; let _ = <P as Tr>::exists(p); }", "qualified-path-unresolved"),
        "shadow-inline-mod": ("use subtle::Choice as P;\nmod b { type P = std::path::Path; fn f(p: &P) { let _ = P::metadata(p); } }", "path-fs-qualifier-unresolved"),
        "shadow-std-pure-alias": ("use std::time::Duration as P;\nfn f(p: &std::path::Path) { type P = std::path::Path; let _ = <P>::metadata(p); }", "qualified-path-unresolved"),
        "macro-var-fn-name": ("macro_rules! m { ($f:ident) => { std::path::Path::$f(p) } }", "macro-variable-in-path"),
        "macro-var-module": ("macro_rules! m { ($m:ident) => { std::$m::read(p) } }", "macro-variable-in-path"),
        "macro-var-crate-alias": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { crate::Path::$f(p) } }", "macro-variable-in-path"),
        "macro-var-self-alias": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { self::Path::$f(p) } }", "macro-variable-in-path"),
        "macro-var-dollar-crate-alias": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { $crate::Path::$f(p) } }", "macro-variable-in-path"),
        "macro-var-angle-std-fn": ("macro_rules! m { ($f:ident) => { <std::path::Path>::$f(p) } }", "macro-variable-in-path"),
        "macro-var-angle-alias-fn": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { <Path>::$f(p) } }", "macro-variable-in-path"),
        "macro-var-angle-trait-fn": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { <Path as Tr>::$f(p) } }", "macro-variable-in-path"),
        "macro-var-root": ("macro_rules! m { ($r:ident) => { $r::fs::read(p) } }", "macro-variable-in-path"),
        "macro-var-angle-type-and-fn": ("macro_rules! m { ($t:ty, $f:ident) => { <$t>::$f(p) } }", "macro-variable-in-path"),
        "macro-var-method": ("macro_rules! m { ($f:ident) => { p.$f() } }", "macro-variable-in-path"),
        "macro-var-dollar-crate-fn": ("macro_rules! m { ($f:ident) => { $crate::util::$f(p) } }", "macro-variable-in-path"),
        "macro-rep-module": ("macro_rules! m { ($($s:ident)*) => { std::$($s)*::read(p) } }", "macro-variable-in-path"),
        "macro-rep-fn-name": ("macro_rules! m { ($($f:ident)*) => { std::path::Path::$($f)*(p) } }", "macro-variable-in-path"),
        "macro-rep-dollar-crate": ("macro_rules! m { ($($f:ident)*) => { $crate::$($f)*(p) } }", "macro-variable-in-path"),
        "macro-rep-sep-colons": ("macro_rules! m { ($($s:ident)::*) => { $($s)::*::read(p) } }", "macro-variable-in-path"),
        "macro-rep-sep-colons-after-std": ("macro_rules! m { ($($s:ident)::*) => { std::$($s)::*(p) } }", "macro-variable-in-path"),
        "macro-rep-sep-dot": ("macro_rules! m { ($($s:ident).*) => { $($s).*(p) } }", "macro-variable-in-path"),
        "macro-rep-before-colons": ("macro_rules! m { ($($s:ident)*) => { $($s)*::read(p) } }", "macro-variable-in-path"),
        "macro-rep-before-dot": ("macro_rules! m { ($($s:ident)*) => { p.$($s)*() } }", "macro-variable-in-path"),
        "macro-rep-sep-then-colons": ("macro_rules! m { ($($s:ident),*) => { $($s),*::read(p) } }", "macro-variable-in-path"),
        "macro-rep-unclosed": ("macro_rules! m { () => { $(x } }", "macro-variable-in-path"),
        "macro-var-bang-include": ("macro_rules! m { ($n:ident) => { $n!(\"x.rs\") } }", "macro-variable-in-path"),
        "macro-var-alias-root": ("use std::path::Path;\nmacro_rules! m { ($f:ident) => { Path::$f(p) } }", "macro-variable-in-path"),
        "plain-projection": ("fn f() { let _ = <Path as Tr>::Out::exists(p); }", "qualified-path-form"),
    }.items():
        got, r = rules_of(src)
        if not any(why in e for e in r["errors"]):
            bad.append("cannot-inspect %s: want %s, got %s %s" % (k, why, got, r["errors"]))

    for k, src in {
        "K3-path-qualified": "fn f(p: &std::path::Path) { let _ = std::path::Path::metadata(p); }",
        "K3-path-alias": "use std::path as q;\nfn f(p: &q::Path) { let _ = q::Path::exists(p); }",
        "K3-path-angle": "fn f(p: &std::path::Path) { let _ = <std::path::Path>::metadata(p); }",
        "K3-path-type-alias": "use std::path::Path as P;\nfn f(p: &P) { let _ = P::metadata(p); }",
    }.items():
        got, r = rules_of(src)
        if got != ["K3"] or r["errors"]:
            bad.append("positive %s: %s %s" % (k, got, r["errors"]))

    for k, src in {
        "reexport-mod": "mod m { pub use std::time as t; }\nfn f() { let _ = m::t::Instant::now(); }",
        "reexport-crate-vis": "mod m { pub(crate) use std::time; }",
    }.items():
        got, r = rules_of(src)
        if not r["errors"]:
            bad.append("std module re-export is not an error: %s" % k)

    neg = [
        "use std::time::Duration;\nuse std::net::{IpAddr, Ipv6Addr};\nuse core::net::Ipv6Addr as A;\nuse std::future::Future;\nuse std::sync::Arc;",
        "use std::collections::{BTreeMap, VecDeque};\nfn f(c: &dyn Clock) { let _ = c.now(); }",
        "// std::time::SystemTime\n/// std::fs::File\nconst S: &str = \"std::time::SystemTime\";\nconst R: &str = r#\"use std::env;\"#;",
        "#[cfg(test)]\nuse std::time::SystemTime;\n#[cfg(test)]\nmod t { fn f() { std::fs::read(\"x\"); } }\nfn ok() {}",
        "#[cfg(all(test, unix))]\nfn t() { let _ = std::time::Instant::now(); }\nfn ok() {}",
        "pub use std::time::Duration;\nuse subtle::{self, ConstantTimeEq};\nfn f() {}",
        "mod local { pub fn time() {} }\nfn f() { local::time(); let _ = crate::local::time(); }",
        # 実コードの山括弧付き呼び出し（関数名が PATH_FS に無い）・比較・ジェネリクス・メソッド呼び出しは通す
        "use serde::Deserialize;\nfn f(d: D, p: &[u8]) { let _ = <&[u8; 4]>::try_from(p); let _ = <String as serde::Deserialize>::deserialize(d); }",
        "fn f<D: Tr>() { let _ = <D::Error as serde::de::Error>::custom(m); let _ = <D as Tr>::name(); }",
        "use std::path::Path;\nfn f(a: u8, b: u8, p: &Path) -> Vec<Vec<u8>> { let _ = a < b; let _ = a > b; let _ = Path::new(\"x\"); let _ = p.exists(); let _ = Vec::<u8>::new(); Vec::new() }",
        "macro_rules! m { ($n:expr) => { std::time::Duration::from_secs($n) }; () => { $crate::foo::bar() } }",
        # 実コードの形: `$crate::` の経路と、関数名が固定の `<$t as Tr<_>>::名前`
        "macro_rules! h { ($m:literal) => {{ struct M; impl $crate::ui_safety::Markup for M { const T: &'static str = $m; } $crate::ui_safety::SafeHtml::__from_markup::<M>() }}; }",
        # 繰り返しがパスの区切りと隣り合わない形（引数・境界・比較）は通す
        "macro_rules! r { ($($x:expr),*) => { foo($($x),*) }; ($t:ty: $($b:tt)+) => { impl<T: ?Sized + $($b)+> Tr for T {} }; ($a:expr) => { $a != 1 } }",
        "macro_rules! a { ($t:ty) => { let _ = <$t as AmbiguousIfImpl<_>>::some_item; let _ = <$t as AmbiguousIfImpl<_>>::probe; let _ = Y::<$t>(core::marker::PhantomData); } }",
        "use std::path::Path as P;\nfn f() { let _ = P::new(\"x\"); let _ = <P>::new(\"x\"); let _ = <P as AsRef<str>>::as_ref; }",
        "fn f() { let _ = Foo::existing(); let _ = a::b::metadata_of(); let _ = x.is_file(); }",
    ]
    for i, src in enumerate(neg):
        got, r = rules_of(src)
        if got or r["errors"]:
            bad.append("negative %d: %s %s" % (i, got, r["errors"]))
    # 除外の境界: 直後の項目は走査し、any・not は除かない。ファイル名では除かない
    got, _ = rules_of("#[cfg(test)]\nfn t() {}\nfn v() { let _ = std::time::Instant::now(); }")
    if got != ["K1"]:
        bad.append("boundary: item after cfg(test) item")
    for pred in ("any(test, unix)", "not(test)", "doctest"):
        got, _ = rules_of("#[cfg(%s)]\nfn v() { let _ = std::time::Instant::now(); }" % pred)
        if got != ["K1"]:
            bad.append("boundary: cfg(%s) must not be excluded" % pred)
    got, _ = rules_of("mod foo_tests;", {"src/foo_tests.rs": "fn v() { let _ = std::time::Instant::now(); }"})
    if got != ["K1"]:
        bad.append("boundary: _tests name without cfg(test)")
    got, r = rules_of("#[cfg(test)]\nmod foo_tests;", {"src/foo_tests.rs": "fn v() { let _ = std::time::Instant::now(); }"})
    if got or r["errors"] or r["ntest"] != 1 or len(r["thits"]) != 1:
        bad.append("boundary: cfg(test) mod file is test-only (%s %s)" % (got, r["errors"]))
    got, r = rules_of("mod inv;", {"src/inv.rs": "#[cfg(test)]\nmod tests { mod red; }", "src/inv/tests/red.rs": "use std::env;"})
    if got or r["errors"] or r["ntest"] != 1:
        bad.append("boundary: inline nested test module (%s %s)" % (got, r["errors"]))
    got, r = rules_of("mod a;\n#[cfg(test)]\nmod b;", {"src/a.rs": "", "src/b.rs": "use std::env;"})
    if r["errors"] or got or r["ntest"] != 1:
        bad.append("boundary: cfg(test) mod beside production mod")

    # DPOL-1: マクロの展開は字句の走査では追えないので、macro_rules! の定義を許可表（ファイル・名前・指紋）で縛る
    def digs(src):
        return [(LIB, n, d) for n, d, _ in macro_defs(lex(src))]

    def macro_errs(src, allow, extra=None):
        d = {LIB: src}
        d.update(extra or {})
        return run_allow(d, allow)["errors"]

    def run_allow(d, allow):
        return scan_crate(d, "[package]\nname = \"x\"\n", None, "", allow)

    m1 = "macro_rules! m { ($a:ident) => { $a() } }\nfn f() { m!(g); }"
    if macro_errs(m1, digs(m1)):
        bad.append("allowlisted macro_rules is rejected: %s" % macro_errs(m1, digs(m1)))
    if macro_errs("fn f() {}", []):
        bad.append("no macro with an empty allowlist is rejected")
    for k, (src, allow, why) in {
        "not-allowlisted": (m1, [], "macro-rules-not-allowlisted"),
        "body-changed": (m1.replace("$a()", "$a(1)"), digs(m1), "macro-rules-not-allowlisted"),
        "name-changed": (m1.replace("macro_rules! m ", "macro_rules! n ").replace("m!(g)", "n!(g)"), digs(m1), "macro-rules-not-allowlisted"),
        "count-increase": (m1 + "\n" + m1, digs(m1), "macro-rules-not-allowlisted"),
        "stale-row": ("fn f() {}", digs(m1), "macro-rules-allowlist-row-missing"),
        "concat-metavar": ("macro_rules! c { ($a:ident, $b:ident) => { ${concat($a, $b)}(p) } }\nfn f() { c!(a, b); }", [], "macro-rules-not-allowlisted"),
        "two-token-separator": ("macro_rules! m { ($($s:ident)=>*) => { std::$($s)=>*::fs::read(p) } }\nfn f() { m!(a); }", [], "macro-rules-not-allowlisted"),
        "path-passed-by-caller": ("macro_rules! n { ($($a:tt)*) => { $($a)* fs::read(p) } }\nfn f() { n!(std::); }", [], "macro-rules-not-allowlisted"),
        "macro-export": ("#[macro_export]\nmacro_rules! m { () => {} }", [], "macro-rules-not-allowlisted"),
        "nested-definition": ("macro_rules! o { () => { macro_rules! i { () => { std::fs::read(p) } } } }", [], "macro-rules-not-allowlisted"),
        "decl-macro": ("macro m() {}", [], "macro-decl-form"),
        "macro-rules-not-a-definition": ("fn f() { let _ = macro_rules; }", [], "macro-rules-form"),
        "macro-rules-path-qualified": ("fn f() { ::macro_rules!(x); }", [], "macro-rules-form"),
        "cfg-attr-path": ("#[cfg_attr(all(), path = \"x.rs\")]\nmod x;", [], "cfg-attr-hidden-form"),
        "cfg-attr-macro-export": ("#[cfg_attr(all(), macro_export)]\nmacro_rules! m { () => {} }", [], "cfg-attr-hidden-form"),
    }.items():
        if not any(why in e for e in macro_errs(src, allow, {"src/x.rs": ""} if k == "cfg-attr-path" else None)):
            bad.append("macro allowlist %s: want %s, got %s" % (k, why, macro_errs(src, allow)))
    # 指紋は文字リテラル・ライフタイム名・直前の属性も含める（中身の違いを見逃さない）
    f1 = "macro_rules! m { () => { let _ = 'a'; let _: &'a u8; } }"
    for k, v in {
        "char": f1.replace("'a'", "'b'"),
        "lifetime": f1.replace("&'a u8", "&'b u8"),
        "attribute": "#[macro_export]\n" + f1,
        "byte-char": f1.replace("'a'", "b'a'"),
    }.items():
        if digs(v)[0][2] == digs(f1)[0][2]:
            bad.append("macro fingerprint ignores %s" % k)
    if digs("#[macro_export]\n#[allow(unused)]\n" + f1)[0][2] == digs("#[macro_export]\n" + f1)[0][2]:
        bad.append("macro fingerprint ignores a second attribute")
    # cfg(test) を試験の範囲にするのは、直前が先頭・`;`・`{`・`}`・`]` で、後ろが項目か let の形のときだけ。それ以外の位置・形は、
    # 後ろの本番コードを飲み込まず検査不能にする（match の腕・構造体式の欄・ジェネリクス・閉包の引数・配列の要素など）
    rd = "std::fs::read(\"x\")"
    for k, src in {
        "match-arm": "fn f(x: u8) { match x { 0 => 0, #[cfg(test)] 1 => 0, 2 => { let _ = %s; 1 } _ => 0 }; }" % rd,
        "match-arm-all-test": "fn f(x: u8) { match x { 0 => 0, #[cfg(all(test, unix))] 1 => 0, 2 => { let _ = %s; 1 } _ => 0 }; }" % rd,
        "match-arm-macro": "fn f(x: u8) { match x { 0 => 0, #[cfg(test)] 1 => 0, 2 => { macro_rules! m { () => { %s } } 1 } _ => 0 }; }" % rd,
        "match-first-arm": "fn f(x: u8) { match x { #[cfg(test)] 1 => 0, 2 => { let _ = %s; 1 } _ => 0 }; }" % rd,
        "match-arm-union-binding": "fn f(x: u8) { match x { #[cfg(test)] union => 0, _ => { let _ = %s; 1 } }; }" % rd,
        "struct-field": "fn f() { let _ = S { #[cfg(test)] a: 1, b: { %s } }; }" % rd,
        "generic-const": "fn f<#[cfg(test)] const N: usize, T>(x: T) { let _ = %s; }" % rd,
        "generic-lifetime": "fn f<#[cfg(test)] 'a, T>(x: &'a T) { let _ = %s; }" % rd,
        "generic-type": "fn f<#[cfg(test)] U, T>(x: T) { let _ = %s; }" % rd,
        "closure-arg": "fn f() { let _ = |#[cfg(test)] _a: u8, _b: u8| { let _ = %s; }; }" % rd,
        "array-element": "fn f() { let _ = [#[cfg(test)] 1, { %s }, 3]; }" % rd,
        "expression-statement": "fn f() { #[cfg(test)] g(); let _ = %s; }" % rd,
        "raw-fn-arm": "pub fn f(x: u8) -> u8 { match x { #[cfg(test)] r#fn if false => 0, 2 => { let _ = %s; 1 } _ => 0 } }" % rd,
        "raw-struct-field": "#[derive(Default)] pub struct S { pub r#fn: u8, pub b: u8 }\npub fn g() -> u8 { let s = S { #[cfg(test)] r#fn: 1, b: { let _ = %s; 1 }, ..Default::default() }; s.b }" % rd,
        "raw-mod-second-arm": "pub fn f(x: u8) -> u8 { match x { 0 => { 0 } #[cfg(test)] r#mod if false => 0, 2 => { let _ = %s; 1 } _ => 0 } }" % rd,
        "inner-attr-mid-block": "fn f() { g(); #![cfg(test)] let _ = %s; }" % rd,
    }.items():
        if not any("cfg-test-item-end" in e for e in macro_errs(src, [])):
            bad.append("cfg(test) position/form %s: %s" % (k, macro_errs(src, [])))
    for w in ("impl", "struct", "enum", "trait", "mod", "fn", "use", "type", "let", "const", "static", "extern", "unsafe", "pub", "async", "union", "macro_rules"):
        src = "pub fn f(x: u8) -> u8 { match x { 0 => { 0 } #[cfg(test)] r#%s if false => 0, 2 => { let _ = %s; 1 } _ => 0 } }" % (w, rd)
        if not any("cfg-test-item-end" in e for e in macro_errs(src, [])):
            bad.append("raw identifier r#%s after cfg(test) is read as a keyword: %s" % (w, macro_errs(src, [])))
    # raw 識別子は識別子としては同じ（PATH_FS の名前・別名の解決・std の根は揃える）。指紋では区別する
    got, r = rules_of("use std::path::Path;\nfn f(p: &Path) { let _ = Path::r#metadata(p); let _ = <Path>::r#exists(p); }")
    if got != ["K3", "K3"] or r["errors"]:
        bad.append("raw identifier function name is not read as an identifier: %s %s" % (got, r["errors"]))
    got, r = rules_of("fn f() { let _ = r#std::fs::read(\"x\"); }")
    if got != ["K3"] or r["errors"]:
        bad.append("raw identifier std root is not read as an identifier: %s %s" % (got, r["errors"]))
    # 指紋は語の並びと 1 対 1（監査の衝突例: 値に改行・NUL を持つ 1 つの文字列と、別の語の並び）
    a_src = 'macro_rules! m { () => { "q" std::fs::read } }'
    b_src = 'macro_rules! m { () => { "q\\nid\\0std\\np\\0:\\np\\0:\\nid\\0fs\\np\\0:\\np\\0:\\nid\\0read" } }'
    if digs(a_src)[0][2] == digs(b_src)[0][2]:
        bad.append("macro fingerprint collides for a string with newline and NUL")
    # const の後ろの raw 識別子は名前（試験の範囲の項目）。後ろの本番コードは走査する
    got, r = rules_of("fn f() { #[cfg(test)] const r#fn: u8 = 1; let _ = %s; }" % rd)
    if got != ["K3"] or r["errors"]:
        bad.append("cfg(test) const with a raw identifier name: %s %s" % (got, r["errors"]))
    # raw ライフタイム（'r#use）は 1 つの語で、use の項目を始めない
    got, r = rules_of("fn f<'r#use>(x: &'r#use u8) {}")
    if got or r["errors"] or [t[0] for t in lex("&'r#use u8")] != ["p", "life", "id"]:
        bad.append("raw lifetime is split: %s %s" % (got, r["errors"]))
    if digs("macro_rules! m { () => { r#fn } }")[0][2] == digs("macro_rules! m { () => { fn } }")[0][2]:
        bad.append("macro fingerprint ignores a raw identifier")
    # ;終わりか {} 終わりか決められない cfg(test) の項目は、後ろを試験の範囲に飲み込まず検査不能にする
    for k, src in {
        "const-block-then-call": "fn f() { #[cfg(test)] const {}\n let _ = std::fs::read(\"x\"); }",
        "const-block-then-macro": "fn f() { #[cfg(test)] const {}\n macro_rules! m { () => { std::fs::read(\"x\") } } }",
        "static-closure": "fn f() { #[cfg(test)] static || {}\n let _ = std::fs::read(\"x\"); }",
        "unsafe-const-block": "fn f() { #[cfg(test)] unsafe const {}\n let _ = std::fs::read(\"x\"); }",
    }.items():
        if not any("cfg-test-item-end" in e for e in macro_errs(src, [])):
            bad.append("cfg(test) item end %s: %s" % (k, macro_errs(src, [])))
    got, r = rules_of("#[cfg(test)]\nconst X: u8 = 1;\n#[cfg(test)]\nstatic mut Y: u8 = 0;\n#[cfg(test)]\nconst fn g() {}\n#[cfg(test)]\nconst _: () = ();\nfn v() { let _ = std::time::Instant::now(); }")
    if got != ["K1"] or r["errors"]:
        bad.append("cfg(test) const/static items must end at ; or {}: %s %s" % (got, r["errors"]))
    # ${…}（メタ変数の式）は許可表の外に置けない。許可表が無い走査でも、`$` の直後の `{` は検査不能にする
    if not any("macro-variable-in-path" in e for e in run({LIB: "macro_rules! c { ($a:ident) => { ${concat($a, x)}(p) } }"})["errors"]):
        bad.append("metavariable expression is not an error")
    # `mod $x;`（マクロ変数の名前のモジュール）は、本番のたどりで届かないファイルを試験専用に分類させうるので、検査不能にする
    for k, extra_attr in {"cfg-test": "#[cfg(test)]", "cfg-all-test-false": "#[cfg(all(test, any()))]"}.items():
        src = "macro_rules! m { ($n:ident) => { mod $n; } }\nm!(x);\n%s\nmod x;" % extra_attr
        got, r = rules_of(src, {"src/x.rs": "fn f() { let _ = std::fs::read(\"x\"); }"})
        if got or not any("mod-macro-variable" in e for e in r["errors"]):
            bad.append("mod with a macro variable name (%s) is not an error: %s %s" % (k, got, r["errors"]))
    # マクロ呼び出しの引数・macro_rules! の本体の中の `mod` は形によらず検査不能（`m!(mod x {} y)`・`m!(mod x; y)` と囮の x.rs）
    for k, src in {
        "inline-decoy": "macro_rules! m { ($k:tt $a:ident {} $b:ident) => { $k $b; } }\nm!(mod x {} y);\n#[cfg(all(test, any()))]\nmod y;",
        "semi-decoy": "macro_rules! m { ($k:tt $a:ident ; $b:ident) => { $k $b; } }\nm!(mod x; y);\n#[cfg(all(test, any()))]\nmod y;",
        "brace-call": "m! { mod x; }\n#[cfg(test)]\nmod y;",
        "bracket-call": "m![mod x {}];\n#[cfg(test)]\nmod y;",
    }.items():
        got, r = rules_of(src, {"src/x.rs": "fn f() {}", "src/y.rs": "fn f() { let _ = std::fs::read(\"x\"); }"})
        if got or not any("mod-in-macro" in e for e in r["errors"]):
            bad.append("mod inside a macro (%s) is not an error: %s %s" % (k, got, r["errors"]))
    got, r = rules_of("mod a;\nmod b { mod c; }\nfn f() { if !(1 == 2) {} let _ = x != (3); }", {"src/a.rs": "", "src/b/c.rs": ""})
    if got or r["errors"]:
        bad.append("ordinary mod declarations and negations are rejected: %s %s" % (got, r["errors"]))
    # `mod` をマクロの引数として渡す形（`m!(mod, x)`）も、宣言を数えずに試験専用へ分類させうるので検査不能にする
    src = "macro_rules! m { ($k:tt, $n:ident) => { $k $n; } }\nm!(mod, x);\n#[cfg(all(test, any()))]\nmod x;"
    got, r = rules_of(src, {"src/x.rs": "fn f() { let _ = std::fs::read(\"x\"); }"})
    if got or not any("mod-form" in e for e in r["errors"]):
        bad.append("mod passed as a macro argument is not an error: %s %s" % (got, r["errors"]))
    # 試験の範囲（cfg(test)・試験専用ファイル）の走査は参考。追えない形（型の別名 P 経由の P::metadata など）は合否に入れず、件数だけ数える
    ta = "type P = std::path::Path;\n"
    for k, (src, extra) in {
        "cfg-test-mod": (ta + "#[cfg(test)]\nmod t { fn f(p: &P) { let _ = P::metadata(p); } }", None),
        "cfg-test-fn": (ta + "#[cfg(test)]\nfn f(p: &P) { let _ = P::metadata(p); }", None),
        "test-only-file": (ta + "#[cfg(test)]\nmod u;", {"src/u.rs": "fn f(p: &P) { let _ = P::metadata(p); }"}),
    }.items():
        got, r = rules_of(src, extra)
        if got or r["errors"] or r["tinsp"] != 1:
            bad.append("test-range cannot-inspect %s must not fail the scan: %s %s %s" % (k, got, r["errors"], r["tinsp"]))
    # 同じ形が本番にあれば検査不能。試験の範囲の境界を決められない形も検査不能のまま
    got, r = rules_of(ta + "fn f(p: &P) { let _ = P::metadata(p); }")
    if not r["errors"]:
        bad.append("the same form in production is not an error")
    got, r = rules_of(ta + "#[cfg(test)]\nmod t { fn f(p: &P) { let _ = P::metadata(p); } }\nfn g(x: u8) { match x { 0 => { 0 } #[cfg(test)] 1 => 0, _ => 0 }; }")
    if not any("cfg-test-item-end" in e for e in r["errors"]):
        bad.append("test-range boundary that cannot be decided is not an error")
    # 試験の範囲（cfg(test)・試験専用ファイル）の定義は許可表の対象にしない（本番に入らない）
    tm = "#[cfg(test)]\nmod t { macro_rules! m { () => {} } }\n#[cfg(test)]\nmod u;"
    if macro_errs(tm, [], {"src/u.rs": "macro_rules! k { () => {} }"}):
        bad.append("test-range macro_rules is counted")
    err_cases = {
        "unreachable": ({LIB: "", "src/x.rs": ""}, None),
        "mod-not-found": ({LIB: "mod nope;"}, None),
        "path-attribute": ({LIB: "#[path = \"x.rs\"]\nmod x;", "src/x.rs": ""}, None),
        "include": ({LIB: "include!(\"x.rs\");"}, None),
        "extern-crate": ({LIB: "extern crate std;"}, None),
        "unterminated": ({LIB: "const S: &str = \"abc;"}, None),
        "unclosed": ({LIB: "fn f() {"}, None),
        "sentinel": ({LIB: ""}, ("src/ports.rs", ["Clock", "Rng"])),
    }
    for k, (fl, sen) in err_cases.items():
        if not run(fl, sentinel=sen)["errors"]:
            bad.append("cannot-inspect %s" % k)
    r = run({LIB: "mod ports;", "src/ports.rs": "pub trait Clock {}\npub trait Rng {}"}, sentinel=("src/ports.rs", ["Clock", "Rng"]))
    if r["errors"]:
        bad.append("sentinel present: %s" % r["errors"])
    if not run({LIB: ""}, "[package]\nname=\"x\"\n[lib]\npath=\"other.rs\"\n")["errors"]:
        bad.append("cannot-inspect lib path")
    # 参考の crate の報告（#7226）: 誤りがあれば件数の行を出さず not scanned にし、gate の行は変えない
    def rep(gate, errs, hits=()):
        return report_lines("x", gate, {"hits": list(hits), "thits": [], "errors": errs, "nprod": 0, "ntest": 0, "info": {}, "tinsp": 0})

    ra = rep(False, ["Cargo.toml: unclassified-dependency serde"])
    if not (len(ra) == 1 and "I:x: not scanned" in ra[0] and "K1=" not in ra[0] and "files prod=" not in ra[0]):
        bad.append("informational with errors must report not scanned only")
    rb = rep(False, [])
    if not any(x == "I:x: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0 K7=0" for x in rb) or any("not scanned" in x for x in rb):
        bad.append("informational without errors must report counts")
    rg = rep(True, ["e"])
    if not any(x == "x: K1=0 K2=0 K3=0 K4=0 K5=0 K6=0 K7=0" for x in rg) or any("not scanned" in x for x in rg):
        bad.append("gate report must keep counts regardless of errors")
    rr = run({LIB: "pub fn s() {}"}, manifest="[package]\nname = \"x\"\n[dependencies]\nserde = \"1\"\n", sentinel=None)
    rc_ = report_lines("x", False, rr)
    if not rr["errors"] or any("K1=" in x for x in rc_) or not any("not scanned" in x for x in rc_):
        bad.append("unclassified dependency in informational must report not scanned")

    # K7（SECR-28）: 陽性・陰性・表と member の異常
    def k7(src, manifest="[package]\nname = \"x\"\n"):
        return [h[0] for h in run({LIB: src}, manifest)["hits"]]

    pos7 = {"use": "use tantivy::Index;", "use-alias": "use async_openai as a;", "expr": "fn f() { let _ = qdrant_client::Qdrant::new(); }"}
    pos7["literal"] = "fn f() -> &'static str { \"https://API.OpenAI.com/v1/chat/completions\" }"
    for k, src in pos7.items():
        if "K7" not in k7(src):
            bad.append("positive K7 %s" % k)
    for k, mf in {"dep": "[package]\nname = \"x\"\n[dependencies]\nopenai = \"1\"\n",
                  "target-dep": "[package]\nname = \"x\"\n[target.'cfg(unix)'.dependencies]\ntantivy = \"1\"\n",
                  "alias-dep": "[package]\nname = \"x\"\n[dependencies]\nzz = { package = \"async-openai\", version = \"1\" }\n"}.items():
        r = run({LIB: ""}, mf)
        if [h[0] for h in r["hits"]] != ["K7"] or r["errors"]:
            bad.append("positive K7 manifest %s" % k)
    neg7 = {"subtle": "use subtle::ConstantTimeEq;", "prompt": "fn prompt_login() {}", "completion": "struct RecoveryCompletion;"}
    neg7["enroll"] = "fn f() -> &'static str { \"enrollment\" }"
    for k, src in neg7.items():
        if "K7" in k7(src):
            bad.append("negative K7 %s" % k)
    for k, txt in {"empty": "", "cols": "llm-api|exact\n", "kind": "llm-api|regex|openai\n", "nocat": "\n".join(
            "%s|exact|zz" % c for c in DENY_NAME_CATS[1:]) + "\napi-endpoint|literal|a.b\n", "noliteral": "\n".join(
            "%s|exact|zz" % c for c in DENY_NAME_CATS) + "\n", "value": "\n".join("%s|exact|zz" % c for c in DENY_NAME_CATS) + "\napi-endpoint|literal|A B\n"}.items():
        try:
            parse_deny(txt)
            bad.append("deny table %s must be cannot-inspect" % k)
        except Insp:
            pass
    if member_errors(["crates/core", "crates/unknown"]) != ["unclassified-workspace-member crates/unknown"]:
        bad.append("unclassified member must be cannot-inspect")
    if not member_errors(["crates/*"]) or not member_errors(None):
        bad.append("glob or unreadable members must be cannot-inspect")
    if member_errors(list(MEMBER_CLASS)):
        bad.append("known members must pass")

    return bad


def read_crate(root, name, listed):
    """追跡対象から crate の本文を読む。(files, manifest, errors)。"""
    pre = "crates/%s/" % name
    files, errors, manifest = {}, [], ""
    for rel in listed:
        if not rel.startswith(pre):
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in rel):
            errors.append("%s: control-character-in-path" % name)
            continue
        sub = rel[len(pre):]
        full = os.path.join(root, rel)
        if os.path.islink(full):
            errors.append("%s: symlink" % rel)
            continue
        if sub == "build.rs":
            errors.append("%s: build-script" % rel)
            continue
        if sub != "Cargo.toml" and not (sub.startswith("src/") and sub.endswith(".rs")):
            continue
        try:
            with open(full, "rb") as fh:
                text = fh.read().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            errors.append("%s: unreadable" % rel)
            continue
        if sub == "Cargo.toml":
            manifest = text
        else:
            files[sub] = text
    if not manifest:
        errors.append("crates/%s/Cargo.toml: missing" % name)
    return files, manifest, errors


# 合否に入れる crate（行を足せる形）と参考の crate
GATE = [("core", ("src/ports.rs", ["Clock", "Rng"]))]
INFORMATIONAL = [("secret", None)]


ALLOW_PATH = "scripts/check-core-calls-macros.allow"


def read_allow(root, listed):
    """macro_rules! の許可表（1 行 = crate・crate 内のファイル・名前・指紋 [・注記] をタブで区切る。# 始まりと空行は無視）。{crate: [(ファイル, 名前, 指紋)]}。"""
    if ALLOW_PATH not in listed or os.path.islink(os.path.join(root, ALLOW_PATH)):
        raise Insp("macro-allowlist-missing")
    try:
        with open(os.path.join(root, ALLOW_PATH), "rb") as fh:
            text = fh.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise Insp("macro-allowlist-unreadable")
    out = {}
    for ln in text.split("\n"):
        if not ln.strip() or ln.startswith("#"):
            continue
        parts = ln.split("\t")
        # 5 つ目の欄は任意の注記（理由・追跡先。許可の判定には使わない）。欄の数・形が外れる行は検査不能
        if (len(parts) not in (4, 5) or (len(parts) == 5 and not parts[4].strip()) or not re.fullmatch(r"[0-9a-f]{64}", parts[3]) or not parts[1].startswith("src/")
                or parts[0] not in [g[0] for g in GATE] or not re.fullmatch(r"[^\W\d]\w*", parts[2])):
            raise Insp("macro-allowlist-malformed")
        out.setdefault(parts[0], []).append((parts[1], parts[2], parts[3]))
    return out


def member_errors(members):
    """workspace.members の各要素が分類の表にあるか（SECR-28）。表に無い・glob・読めない形は検査不能の理由を返す。"""
    if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
        return ["workspace-members-unreadable"]
    return ["unclassified-workspace-member %s" % m for m in members if m not in MEMBER_CLASS]


def report_lines(name, gate, res):
    """件数の行。参考の crate で誤りがあれば走査していないので、合格に見える件数の行を出さず not scanned にする（#7226）。"""
    tag = "" if gate else "I:"
    if not gate and res["errors"]:
        return ["%s%s: not scanned (cannot inspect: %d error(s); informational, not in the gate; no rule counts)" % (tag, name, len(res["errors"]))]
    cnt = {r: 0 for r in RULES}
    for h in res["hits"]:
        cnt[h[0]] += 1
    return [
        "%s%s: files prod=%d test-only=%d" % (tag, name, res["nprod"], res["ntest"]),
        "%s%s: %s" % (tag, name, " ".join("%s=%d" % (r, cnt[r]) for r in RULES)),
        "%s%s: test-range hits (informational)=%d" % (tag, name, len(res["thits"])),
        "%s%s: test-range cannot-inspect (informational)=%d" % (tag, name, res["tinsp"]),
        "%s%s: macros (informational) %s" % (tag, name, " ".join("%s=%d" % kv for kv in sorted(res["info"].items())) or "none"),
    ]


def main():
    global DENY
    root = sys.argv[2]
    with open(sys.argv[3], "rb") as fh:
        raw = fh.read().split(b"\0")
    try:
        listed = [x.decode("utf-8") for x in raw if x]
    except UnicodeDecodeError:
        print("error: non-UTF-8 path")
        sys.exit(2)
    try:
        DENY = read_deny(root, listed)
    except Insp as e:
        print("error: %s" % e)
        sys.exit(2)
    if sys.argv[1] == "selftest":
        b = selftest(DENY)
        for x in b:
            print("selftest failed: %s" % x)
        sys.exit(1 if b else 0)
    try:
        with open(os.path.join(root, "Cargo.toml"), "rb") as fh:
            wsm = fh.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        print("error: workspace Cargo.toml unreadable")
        sys.exit(2)
    try:
        members = (tomllib.loads(wsm).get("workspace") or {}).get("members")
    except tomllib.TOMLDecodeError:
        members = None
    merrs = member_errors(members)
    for e in merrs:
        print("error: %s (SECR-28: classify before passing)" % e)
    if merrs:
        sys.exit(2)
    try:
        allow = read_allow(root, listed)
    except Insp as e:
        print("error: %s" % e)
        sys.exit(2)
    total, errors = 0, 0
    for name, sen in GATE + INFORMATIONAL:
        gate = (name, sen) in GATE
        files, manifest, e0 = read_crate(root, name, listed)
        res = scan_crate(files, manifest, sen, wsm, allow.get(name, []) if gate else None) if not e0 else {"hits": [], "thits": [], "errors": e0, "nprod": 0, "ntest": 0, "info": {}, "tinsp": 0}
        tag = "" if gate else "I:"
        for r, f, ln, nm in sorted(res["hits"]):
            print("%slist %s %s:%d %s" % (tag, r, "crates/%s/%s" % (name, f) if not f.startswith("crates/") else f, ln, nm))
        for e in res["errors"]:
            print("%serror: %s: %s" % (tag, name, e))
        for ln in report_lines(name, gate, res):
            print(ln)
        if gate:
            total += len(res["hits"])
            errors += len(res["errors"])
    sys.exit(2 if errors else (1 if total else 0))


# check-secret-expose.sh・check-set-cookie.sh が字句の部品を import するため、直接起動のときだけ走らせる
if __name__ == "__main__":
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
  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard -- crates/core crates/secret scripts/check-core-calls-macros.allow scripts/search-llm-deny.txt >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  out="$(python3 -I "${WORK}/judge.py" selftest "${ROOT_DIR}" "${WORK}/files.lst")" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    printf '%s\n' "${out}" | while IFS= read -r line; do log "${line}"; done
    if [ "${rc}" -eq 2 ]; then
      log "error: cannot inspect (see errors above)"
      exit 2
    fi
    log "error: selftest failed"
    exit 1
  fi
  log "selftest ok"
  rc=0
  out="$(python3 -I "${WORK}/judge.py" scan "${ROOT_DIR}" "${WORK}/files.lst")" || rc=$?
  printf '%s\n' "${out}" | while IFS= read -r line; do if [ -n "${line}" ]; then log "${line}"; fi; done
  case "${rc}" in
    0)
      log "ok: no direct time, randomness, file or network call in fandhe-auth-core production source (heuristic; DPOL-1)"
      if grep -Eq '^I:[^ ]+: not scanned' <<<"${out}"; then
        log "note: informational crate(s) not scanned (see I:error above); not in the gate, no rule counts"
      fi
      ;;
    1) log "FAIL: direct call found in fandhe-auth-core production source (DPOL-1)" ;;
    *) log "error: cannot inspect (see errors above)" ;;
  esac
  exit "${rc}"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
