#!/usr/bin/env bash
# OIDC Provider の公開 API の走査（OPRV-74 の静的な期待。TASK-779）の判定部と自己試験。定義は docs/records/task-779-api-scan.md。
# 道具（cargo・cargo-public-api）を使わない。check-provider-api.sh と test-hooks-41.sh が source する。lib-api-lib.sh を先に source すること。
# provider_api_judge <対応表> <区分の表> <一覧> <Cargo.toml>: S1・S3・S4・S5（名前と feature）・S6 を見る。S2 と cfg の走査は入口が持つ。
# 出力の最後は `summary: S1=.. S3=.. S4=.. S5=.. S6=.. errors=.. active=.. pending=..`（分類段の失敗時は summary を出さず 2）。
# 終了コード: 0 合格 / 1 違反 / 2 検査不能、または active の口が 0 件（fail-closed。errors=0 で区別する）。
# 限界: 別名・マクロの生成・応答の意味・語に当たらない名前・引数の名前（bool などで受ける配備の形）は見えない。合否は人のレビューの代わりにならない（ACPT-7・CG-2）。
# 判定部は渡された一覧だけを見る。`doc(hidden)` の公開項目を一覧に含めるのは入口（check-provider-api.sh の list_for）。

_provider_api_py() {
  cat <<'PY'
import collections, re, sys, tomllib

CRATES = ("core",)  # 別の crate の渡し方は LIB-15 の判定の後（記録の残り）
REQUIRED = ("authorization", "token", "userinfo", "introspection", "revocation", "discovery", "jwks")
NAME_WORDS = (
    "authorize", "authorization", "token", "userinfo", "user_info", "introspect", "revoke", "revocation",
    "discovery", "openid_configuration", "metadata", "jwks", "auth_methods", "end_session", "device", "resume")
SHAPE_WORDS = (
    "deployment", "deploy", "topology", "separated", "separate", "colocated", "co_located", "same_process",
    "in_process", "out_of_process", "monolith", "standalone", "embedded", "sidecar", "distributed")
RULES = ("S1", "S3", "S4", "S5", "S6")


class Insp(Exception):
    pass


found = collections.OrderedDict()
errors = []


def viol(rule, what):
    found[(rule, what)] = None


def depth_scan(s, start=0):
    """(位置, 文字, 深さ) を返す。`->` の `>` は括弧と数えない。深さが負になれば検査不能。"""
    d, i = 0, start
    while i < len(s):
        c = s[i]
        if s.startswith("->", i):
            yield i, "->", d
            i += 2
            continue
        if c in "<([{":
            yield i, c, d
            d += 1
        elif c in ">)]}":
            d -= 1
            if d < 0:
                raise Insp("unbalanced brackets in the list")
            yield i, c, d
        else:
            yield i, c, d
        i += 1


def close_of(s, i):
    for j, c, d in depth_scan(s, i):
        if d == 0 and j > i and c in ">)]}":
            return j
    raise Insp("unbalanced brackets in the list")


def split_top(s, sep=","):
    out, last = [], 0
    for i, c, d in depth_scan(s):
        if d == 0 and c == sep:
            out.append(s[last:i])
            last = i + 1
    out.append(s[last:])
    return [p.strip() for p in out if p.strip()]


def read_path(s):
    """経路の区切り（名前, 型引数）の列と、読み終えた位置を返す。"""
    segs, i = [], 0
    while True:
        m = re.compile(r"[A-Za-z_][A-Za-z0-9_]*!?").match(s, i)
        if not m:
            raise Insp("cannot read an item path")
        name, i, gen = m.group(), m.end(), ""
        if i < len(s) and s[i] == "<":
            j = close_of(s, i)
            gen, i = s[i:j + 1], j + 1
        segs.append((name, gen))
        if s.startswith("::", i):
            i += 2
            continue
        return segs, i


def joined(segs):
    return "::".join(n + g for n, g in segs)


Item = collections.namedtuple("Item", "kind path segs sig")
KINDS = (
    ("type", r"pub (?:struct|enum|union|type) "), ("trait", r"pub (?:unsafe |auto )*trait "),
    ("fn", r'pub (?:const |unsafe |async )*(?:extern "[^"]*" |extern )?fn '), ("const", r"pub const "),
    ("use", r"pub use "), ("static", r"pub static (?:mut )?"), ("macro", r"pub macro "))


def parse_line(raw):
    line = re.sub(r"^(?:#\[[^\]]*\] )+", "", raw)
    if line.startswith("pub mod "):
        segs, _ = read_path(line[8:])
        return Item("mod", joined(segs), segs, None)
    if line.startswith("impl"):
        return Item("impl", None, None, None)
    for kind, pat in KINDS:
        m = re.match(pat, line)
        if not m:
            continue
        rest = line[m.end():]
        segs, i = read_path(rest)
        if kind != "fn":
            return Item(kind, joined(segs), segs, None)
        name, gen = segs[-1]
        segs = segs[:-1] + [(name, "")]
        if i >= len(rest) or rest[i] != "(":
            raise Insp("unreadable function signature")
        j = close_of(rest, i)
        args, tail, where, ret = rest[i + 1:j], rest[j + 1:], "", "()"
        for k, c, d in depth_scan(tail):
            if d == 0 and tail.startswith(" where ", k):
                tail, where = tail[:k], tail[k + 7:]
                break
        if tail.startswith(" -> "):
            ret = tail[4:].strip()
        elif tail.strip():
            raise Insp("unreadable function signature")
        return Item(kind, joined(segs), segs, (gen[1:-1], args, ret, where))
    if re.match(r"pub [A-Za-z0-9_]+(?:<[^:]*>)?::", line):
        segs, _ = read_path(line[4:])
        return Item("field", joined(segs), segs, None)
    raise Insp("unknown line kind in the list")


def resolved_args(item):
    """引数の型の列。self は受け手の型に、関数の型引数は `impl <境界>` に直す。"""
    gen, args, _, where = item.sig
    bounds = collections.OrderedDict()
    for decl in split_top(gen) + split_top(where):
        if decl.startswith("'"):
            continue
        if decl.startswith("const "):
            raise Insp("const generic cannot be resolved")
        name, _, bound = decl.partition(": ")
        bounds.setdefault(name.strip(), [])
        if bound:
            bounds[name.strip()].append(bound.strip())
    owner = joined(item.segs[:-1])
    unbound = set()
    for _, g in item.segs[:-1]:
        unbound |= {p for p in split_top(g[1:-1]) if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", p)}
    out = []
    for a in split_top(args):
        m = re.fullmatch(r"(&(?:'[A-Za-z_]+ )?)?(mut )?self", a)
        if m:
            out.append((m.group(1) or "") + ((m.group(2) or "") if m.group(1) else "") + owner)
            continue
        for p, bs in bounds.items():
            pat = r"(?<![A-Za-z0-9_:'])%s(?![A-Za-z0-9_]|::)" % re.escape(p)
            if re.search(pat, a):
                if not bs:
                    raise Insp("type parameter without a bound")
                a = re.sub(pat, lambda _m: "impl " + " + ".join(bs), a)
        for p in list(bounds) + sorted(unbound):
            if re.search(r"(?<![A-Za-z0-9_:'])%s(?![A-Za-z0-9_]|::)" % re.escape(p), a):
                raise Insp("type parameter cannot be resolved")
        out.append(a)
    return out


def words(ident):
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", ident)]


def shape_hit(line):
    for ident in re.findall(r"[A-Za-z0-9_]+", line):
        seq = "_" + "_".join(words(ident)) + "_"
        for w in SHAPE_WORDS:
            if "_" + w + "_" in seq:
                return w
    return None


def read_table(path):
    entries, parts, seen = [], [], set()
    keys = collections.Counter()
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            c = [x.strip() for x in line.split("|")]
            if len(c) == 4:
                crate, p, reason, basis = c
                if crate not in CRATES or not (p and reason and basis) or p == "-":
                    raise Insp("table line %d: bad part row" % n)
                parts.append(p)
            elif len(c) == 9:
                key, crate, p, req, resp, deps, state, issue, basis = c
                if not re.fullmatch(r"[a-z_]+", key) or crate not in CRATES or not (issue and basis):
                    raise Insp("table line %d: bad entry row" % n)
                keys[key] += 1
                if state == "pending":
                    if (p, req, resp, deps) != ("-",) * 4:
                        raise Insp("table line %d: pending row must use '-'" % n)
                    entries.append((key, state, None, None, None, None))
                    continue
                if state != "active":
                    raise Insp("table line %d: unknown state" % n)
                if not (p and req and resp) or "-" in (p, req, resp, deps):
                    raise Insp("table line %d: active row has an empty field" % n)
                ds = [d.strip() for d in deps.split(";;") if d.strip()]
                if any(not re.match(r"(?:dep|cfg):.", d) for d in ds):
                    raise Insp("table line %d: argument must start with dep: or cfg:" % n)
                entries.append((key, state, p, req, resp, [d[4:].strip() for d in ds]))
            else:
                raise Insp("table line %d: wrong number of fields" % n)
    for k in REQUIRED:
        if k not in keys:
            raise Insp("table lacks the entry: " + k)
    for k, v in keys.items():
        if v > (2 if k == "authorization" else 1):
            raise Insp("table repeats the entry: " + k)
    for p in [e[2] for e in entries if e[2]] + parts:
        if p in seen:
            raise Insp("table repeats a path")
        seen.add(p)
    return entries, parts


def manifest_features(path):
    with open(path, "rb") as f:
        m = tomllib.load(f)
    # `[features]` は空でも違反（S5）。テーブルでない値は検査不能。
    n = []
    if "features" in m:
        if not isinstance(m["features"], dict):
            raise Insp("features in the manifest is not a table")
        n = ["feature " + k for k in m["features"]] or ["empty features table"]
    tables = [m] + list(m.get("target", {}).values())
    for t in tables:
        for sec in ("dependencies", "build-dependencies", "build_dependencies", "dev-dependencies"):
            n += ["optional dependency " + k for k, v in t.get(sec, {}).items() if isinstance(v, dict) and v.get("optional")]
    return n


def judge(table, classes, listing, manifest, records, state):
    for r in records:
        f = r.rstrip("\n").split("\t")
        if f[0] == "L":
            viol("S1", "%s %s (root %s)" % (f[1], f[2], f[3]))
        elif f[0] == "U":
            errors.append("item without a class: %s %s" % (f[1], f[2]))
        elif f[0] == "E":
            errors.append(f[1])
    entries, parts = read_table(table)
    state["active"] = sum(e[1] == "active" for e in entries)
    state["pending"] = sum(e[1] == "pending" for e in entries)
    rows = {}
    with open(classes, encoding="utf-8") as f:
        for line in f:
            c = line.strip().split("|")
            if not line.startswith("#") and len(c) == 5:
                rows[(c[0], c[1])] = c[2]
    with open(listing, encoding="utf-8") as f:
        lines = [x.rstrip("\n") for x in f if x.strip()]
    if not lines:
        raise Insp("public API list is empty")
    items = []
    for raw in lines:
        it = parse_line(raw)
        items.append(it)
        w = shape_hit(raw)
        if w:
            viol("S5", "core %s (word %s)" % (it.path or "impl line", w))
    for crate in CRATES:
        mods = {it.path for it in items if it.kind == "mod"}
        if "fandhe_auth_" + crate not in mods:
            raise Insp("crate root module line not found in the list")
    counted = [it for it in items if it.kind not in ("mod", "impl", "field")]
    public, sigs, need = set(), collections.defaultdict(dict), collections.OrderedDict()
    for it in counted:
        public.add(it.path)
        if it.kind == "fn":
            sigs[it.path][it.sig] = it
        names = [n for n, _ in it.segs]
        mi = max((i for i in range(1, len(names)) if "::".join(names[:i]) in mods), default=0)
        if not mi:
            raise Insp("no module found for an item")
        cls = None
        for i in range(mi, 0, -1):
            rel = "::".join(names[1:i]) or "."
            if (names[0][len("fandhe_auth_"):], rel) in rows:
                cls = rows[(names[0][len("fandhe_auth_"):], rel)]
                break
        named = it.kind == "fn" and any(w in names[-1] for w in NAME_WORDS)
        endpoint = any("endpoint" in words(n) for n in names[:-1])
        if cls == "self-issued" or named or endpoint:
            need[it.path] = need.get(it.path, False) or cls == "self-issued"
    state["self"] = sum(need.values())
    state["outside"] = len(need) - state["self"]
    active = [e for e in entries if e[1] == "active"]
    listed = {e[2] for e in active} | set(parts)
    for p in need:
        if p not in listed:
            viol("S6", "core %s (not in the table)" % p)
    for p in sorted(listed - public):
        viol("S6", "core %s (in the table, not public)" % p)
    for _, _, p, req, resp, deps in active:
        if p not in public:
            continue
        if len(sigs.get(p, {})) != 1:
            raise Insp("an active path must have exactly one function signature")
        (it,) = sigs[p].values()
        args = resolved_args(it)
        if args.count(req) != 1 or collections.Counter(args) != collections.Counter([req] + deps):
            viol("S3", "core %s (arguments differ from the table)" % p)
        if any("::" not in t for t in [req, resp] + deps):
            viol("S3", "core %s (a bare primitive type is not one of the three kinds)" % p)
        if it.sig[2] != resp:
            viol("S4", "core %s (return type differs from the table)" % p)
    for x in manifest_features(manifest):
        viol("S5", "core " + x)


state = {"active": 0, "pending": 0, "self": 0, "outside": 0}
try:
    judge(*sys.argv[1:5], sys.stdin.readlines(), state)
except Insp as e:
    errors.append(str(e))
except Exception as e:
    errors.append("cannot read the input (%s)" % type(e).__name__)
for m in errors:
    print("error: " + m)
for rule, what in found:
    print("%s: %s" % (rule, what))
c = collections.Counter(r for r, _ in found)
print("scope: self-issued=%d named-outside=%d" % (state["self"], state["outside"]))
print("summary: %s errors=%d active=%d pending=%d"
      % (" ".join("%s=%d" % (r, c[r]) for r in RULES), len(errors), state["active"], state["pending"]))
if errors:
    sys.exit(2)
if found:
    sys.exit(1)
sys.exit(0 if state["active"] else 2)
PY
}

provider_api_judge() {
  local table="$1" classes="$2" list="$3" manifest="$4" records
  # 分類段が失敗するか記録が空なら検査不能（summary を出さず 2）。pipe にすると記録の欠けが違反 0 件になる。
  records="$(libapi_judge "${classes}" core "${list}")" && [ -n "${records}" ] ||
    { echo "error: the class judge failed" >&2; return 2; }
  printf '%s\n' "${records}" | python3 -I -c "$(_provider_api_py)" "${table}" "${classes}" "${list}" "${manifest}"
}

# provider_api_verdict <検査不能の件数> <違反の件数> <active の件数>: 全段を合わせた終了コードを出力する。
provider_api_verdict() {
  if [ "$1" -gt 0 ]; then
    echo 2
  elif [ "$2" -gt 0 ]; then
    echo 1
  elif [ "$3" -eq 0 ]; then
    echo 2
  else
    echo 0
  fi
}

# ---- 自己試験（合成の一覧・表・manifest） ----
_pa_list() {
  cat <<'EOT'
pub mod fandhe_auth_core
pub mod fandhe_auth_core::alpha
pub mod fandhe_auth_core::provider
pub fn fandhe_auth_core::alpha::Holder<'a>::metadata(&self) -> u32
pub fn fandhe_auth_core::alpha::check_placement() -> bool
pub struct fandhe_auth_core::provider::Cfg
pub struct fandhe_auth_core::provider::Req
pub struct fandhe_auth_core::provider::Resp
pub fn fandhe_auth_core::provider::token(fandhe_auth_core::provider::Req, &fandhe_auth_core::provider::Cfg) -> fandhe_auth_core::provider::Resp
EOT
}
_pa_table() {
  local k p=fandhe_auth_core::provider
  printf 'token|core|%s::token|%s::Req|%s::Resp|cfg:&%s::Cfg|active|#1|OPRV-74\n' "${p}" "${p}" "${p}" "${p}"
  for k in authorization userinfo introspection revocation discovery jwks; do
    printf '%s|core|-|-|-|-|pending|#1|OPRV-74\n' "${k}"
  done
  for k in Req Resp Cfg; do printf 'core|%s::%s|data type|OPRV-74\n' "${p}" "${k}"; done
  printf "core|fandhe_auth_core::alpha::Holder<'a>::metadata|not an entry|OPRV-74\n"
}
_pa_classes() {
  printf '%s\n' 'core|.|type-judgment|a|T' 'core|alpha|type-judgment|a|T' 'core|provider|self-issued|c|T'
}

# _pa_case <作業場所> <名前> <期待の終了コード> <期待の非 0 の規則。空白区切り。無ければ -> <一覧の sed> <表の sed> [一覧に足す行] [manifest に足す行]
_pa_case() {
  local d="$1" name="$2" want="$3" rules="$4" ls="$5" ts="$6" add="${7:-}" man="${8:-}" rc=0 out got="" r
  _pa_list | sed -e "${ls}" >"${d}/list" || return 1
  [ -z "${add}" ] || printf '%s\n' "${add}" >>"${d}/list"
  _pa_table | sed -e "${ts}" >"${d}/table" || return 1
  _pa_classes >"${d}/classes"
  printf '[package]\nname = "x"\n%b' "${man}" >"${d}/Cargo.toml"
  out="$(provider_api_judge "${d}/table" "${d}/classes" "${d}/list" "${d}/Cargo.toml")" || rc=$?
  for r in S1 S3 S4 S5 S6; do
    case "${out##*summary: }" in *"${r}=0"*) ;; *) got="${got}${got:+ }${r}" ;; esac
  done
  [ -n "${got}" ] || got="-"
  if [ "${rc}" != "${want}" ] || [ "${got}" != "${rules}" ] || [[ "${out}" != *"summary: "* ]]; then
    echo "error: self-test ${name} mismatch: exit=${rc} rules=${got} (expected exit=${want} rules=${rules})" >&2
    return 1
  fi
}

# provider_api_selftest <空の作業場所>: 全件が期待どおりなら 0、1 件でも違えば 1。
provider_api_selftest() {
  local d="$1" bad=0 p=fandhe_auth_core::provider a=fandhe_auth_core::alpha
  local req="${p}::Req" resp="${p}::Resp" w out
  _pa_case "${d}" pass 0 - '' '' || bad=1
  # 母数の件数の出力（直前の pass の入力を使う）。
  out="$(provider_api_judge "${d}/table" "${d}/classes" "${d}/list" "${d}/Cargo.toml")" || true
  [[ "${out}" == *"scope: self-issued=4 named-outside=1"* ]] ||
    { echo "error: self-test scope mismatch" >&2; bad=1; }
  _pa_case "${d}" http-request 1 S1 "s/token(${req}/token(http::Request/" "/^token|/s/|${req}|/|http::Request|/" || bad=1
  _pa_case "${d}" http-response 1 S1 "s/-> ${resp}\$/-> http::Response/" "/^token|/s/|${resp}|/|http::Response|/" || bad=1
  _pa_case "${d}" db-driver 1 S1 "s/Cfg) ->/Cfg, sqlx::PgPool) ->/" "s/Cfg|active/Cfg ;; dep:sqlx::PgPool|active/" || bad=1
  _pa_case "${d}" primitive-argument 1 S3 "s/Cfg) ->/Cfg, bool) ->/" "/^token|/s/Cfg|active/Cfg ;; cfg:bool|active/" || bad=1
  _pa_case "${d}" extra-argument 1 S3 "s/Cfg) ->/Cfg, u32) ->/" '' || bad=1
  _pa_case "${d}" request-differs 1 S3 '' "/^token|/s/|${req}|/|${p}::Other|/" || bad=1
  _pa_case "${d}" request-missing 1 S3 "s/token(${req}, /token(/" '' || bad=1
  _pa_case "${d}" response-differs 1 S4 '' "/^token|/s/|${resp}|/|${p}::Other|/" || bad=1
  _pa_case "${d}" generic-argument 0 - "s/token(${req}, \(.*\)) ->/token<R: ${a}::Bound>(R, \1) ->/" "/^token|/s/|${req}|/|impl ${a}::Bound|/" || bad=1
  _pa_case "${d}" unbound-generic 2 - "s/token(${req}, \(.*\)) ->/token<R>(R, \1) ->/" '' || bad=1
  _pa_case "${d}" shape-argument 1 S5 "s/Cfg) ->/Cfg, ${a}::DeploymentMode) ->/" "s/Cfg|active/Cfg ;; cfg:${a}::DeploymentMode|active/" || bad=1
  _pa_case "${d}" shape-builder 1 S5 '' "\$a\\
core|${p}::Cfg::standalone|builder|OPRV-74" "pub fn ${p}::Cfg::standalone() -> Self" || bad=1
  _pa_case "${d}" shape-variant 1 S5 '' '' "pub ${p}::Cfg::CoLocated" || bad=1
  _pa_case "${d}" features 1 S5 '' '' '' '[features]\nx = []\n' || bad=1
  _pa_case "${d}" features-empty 1 S5 '' '' '' '[features]\n' || bad=1
  _pa_case "${d}" optional-dependency 1 S5 '' '' '' '[target."cfg(unix)".dependencies]\ny = { version = "1", optional = true }\n' || bad=1
  _pa_case "${d}" unlisted-item 1 S6 '' '' "pub fn ${p}::helper() -> u32" || bad=1
  _pa_case "${d}" active-not-public 1 S6 "/::provider::token(/d" '' || bad=1
  _pa_case "${d}" pending-published 1 S6 '' '' "pub fn ${p}::userinfo() -> u32" || bad=1
  _pa_case "${d}" pending-outside 1 S6 '' '' "pub fn ${a}::token_endpoint() -> u32" || bad=1
  for w in authorize authorization token userinfo user_info introspect revoke revocation discovery openid_configuration \
    metadata jwks auth_methods end_session device resume; do
    _pa_case "${d}" "word-${w}" 1 S6 '' '' "pub fn ${a}::x_${w}_x() -> u32" || bad=1
  done
  _pa_case "${d}" top-optional 1 S5 '' '' '' '[dependencies]\ny = { version = "1", optional = true }\n' || bad=1
  _pa_case "${d}" missing-issue 2 - '' '/^jwks|/s/|#1|/||/' || bad=1
  _pa_case "${d}" missing-basis 2 - '' '/^jwks|/s/|OPRV-74$/|/' || bad=1
  _pa_case "${d}" part-missing-basis 2 - '' '/Req|data type|/s/|OPRV-74$/|/' || bad=1
  _pa_case "${d}" repeated-entry 2 - '' "\$a\\
jwks|core|-|-|-|-|pending|#1|OPRV-74" || bad=1
  _pa_case "${d}" argument-prefix 2 - '' '/^token|/s/cfg:/xxx:/' || bad=1
  _pa_case "${d}" pending-filled 2 - '' "/^jwks|/s/|core|-|/|core|${p}::jwks|/" || bad=1
  _pa_case "${d}" endpoint-type 1 S6 '' '' "pub fn ${a}::TokenEndpoint::handle(&self) -> u32" || bad=1
  _pa_case "${d}" empty-list 2 - 'd' '' || bad=1
  _pa_case "${d}" unclassified 2 - '' '' "pub mod fandhe_auth_core::gamma
pub fn fandhe_auth_core::gamma::f() -> u32" || bad=1
  _pa_case "${d}" missing-entry 2 - '' '/^jwks|/d' || bad=1
  _pa_case "${d}" unknown-state 2 - '' '/^jwks|/s/|pending|/|pendng|/' || bad=1
  _pa_case "${d}" field-count 2 - '' '/^jwks|/s/|OPRV-74$//' || bad=1
  _pa_case "${d}" duplicate-path 2 - '' "\$a\\
core|${p}::Req|again|OPRV-74" || bad=1
  _pa_case "${d}" no-active 2 - "/::provider::token(/d" "s/^token|.*/token|core|-|-|-|-|pending|#1|OPRV-74/" || bad=1
  # 全段の終了コードの合わせ方（検査不能 > 違反 > active 0 件）。
  [ "$(provider_api_verdict 1 1 0) $(provider_api_verdict 0 1 0) $(provider_api_verdict 0 0 0) $(provider_api_verdict 0 0 1)" = "2 1 2 0" ] ||
    { echo "error: self-test verdict mismatch" >&2; bad=1; }
  return "${bad}"
}
