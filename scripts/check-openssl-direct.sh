#!/usr/bin/env bash
# openssl の直接宣言が本番の manifest に 0 件であることを検査する（TASK-665 (3/6)・DPOL-10・DPOL-11）。
# 呼び出し元: `make ssl-direct`。CI へは `scripts/lint.sh`（`make lint`・lint ジョブ）から呼ばれる（TASK-665 5/6）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
#
# 規則（どれも Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）:
#   a) Cargo.toml を tomllib で構造として読み、依存の表（dependencies・dev・build・古い綴り・target.*・
#      workspace.dependencies・patch.*・replace）の項のキーか `package` の値が openssl・openssl-sys なら 1 件。
#      名前は小文字にし `_` を `-` に揃えて完全一致（openssl-probe・-macros・-src は当てない）。
#   b) 合否（gate）はルートの Cargo.toml と本番メンバー（PROD_PKGS）の manifest。試験専用メンバー・別 workspace
#      （crates/trial-deps/fuzz）は参考の警告（info）。.agents/・.claude/ の下は対象外。
#   c) 2 層目として cargo metadata --no-deps の依存名（別名を解いた package 名）でも同じ名前を数える。
#   d) 分類できない manifest・読めない TOML・シンボリックリンクの manifest は検査不能（2）。
# 毎回、先に偽 manifest の自己試験（D1-D*）を流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は規則名・相対パス・節の名前・crate 名・件数だけ。
# 限界: 解決後の木は ssl-roots の担当。組込み先の最終バイナリは対象外。人のレビュー（TASK-83）の代わりにならない。
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./check-openssl-vendored.sh
source "${DIR}/check-openssl-vendored.sh"

# 判定器（Python 3.11 以上）。WORK の下に書いて -I で起動する。
write_judge() {
  cat >"${WORK}/judge.py" <<'PY'
import json, os, re, sys, tomllib

TARGETS = {"openssl", "openssl-sys"}
KINDS = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies", "build_dependencies")


class Unreadable(Exception):
    pass


def norm(s):
    return s.lower().replace("_", "-")


def key_name(key, spec):
    # [replace] のキーは `名前:版`・`名前@版`・`<url>#名前:版` の形（DPOL-10・DPOL-11）。
    if spec:
        if "#" in key:
            key = key.rsplit("#", 1)[1]
        return norm(re.split(r"[:@]", key, maxsplit=1)[0])
    return norm(key)


def check_table(tbl, section, hits, spec=False):
    if not isinstance(tbl, dict):
        raise Unreadable("table-type")
    for key, val in tbl.items():
        kn = key_name(key, spec)
        names = {kn}
        if isinstance(val, dict) and "package" in val:
            if not isinstance(val["package"], str):
                raise Unreadable("package-type")
            names.add(norm(val["package"]))
        if names & TARGETS:
            hits.append((section, kn if kn in TARGETS else key))


def scan_toml(text):
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise Unreadable("toml")
    hits = []
    for k in KINDS:
        if k in doc:
            check_table(doc[k], k, hits)
    tgt = doc.get("target", {})
    if not isinstance(tgt, dict):
        raise Unreadable("target-type")
    for _cfg, body in tgt.items():
        if not isinstance(body, dict):
            raise Unreadable("target-type")
        for k in KINDS:
            if k in body:
                check_table(body[k], "target." + k, hits)
    ws = doc.get("workspace", {})
    if not isinstance(ws, dict):
        raise Unreadable("workspace-type")
    if "dependencies" in ws:
        check_table(ws["dependencies"], "workspace.dependencies", hits)
    patch = doc.get("patch", {})
    if not isinstance(patch, dict):
        raise Unreadable("patch-type")
    for _reg, body in patch.items():
        check_table(body, "patch", hits)
    if "replace" in doc:
        check_table(doc["replace"], "replace", hits, True)
    return hits


def scan_meta(meta):
    out = []
    for p in meta["packages"]:
        for d in p.get("dependencies", []):
            if norm(d["name"]) in TARGETS:
                out.append((p["name"], norm(d["name"])))
    return out


def classify(rel, prod_paths, info_paths):
    if rel == "Cargo.toml" or rel in prod_paths:
        return "gate"
    if rel in info_paths:
        return "info"
    if rel.startswith((".agents/", ".claude/")):
        return "skip"
    return None


def run_scan(root, rels, prod_paths, info_paths, out):
    """戻り値は (rc, gate件数, info件数)。rc 2 は検査不能。"""
    gate = info = 0
    seen = set()
    if not rels or "Cargo.toml" not in rels:
        out.append("error: no root Cargo.toml in manifest list; cannot inspect")
        return 2, 0, 0
    for rel in rels:
        cls = classify(rel, prod_paths, info_paths)
        if cls is None:
            out.append("error: unclassified manifest %s; cannot inspect" % rel)
            return 2, 0, 0
        seen.add(rel)
        if cls == "skip":
            continue
        path = os.path.join(root, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            out.append("error: manifest %s is missing or a symlink; cannot inspect" % rel)
            return 2, 0, 0
        try:
            with open(path, "rb") as f:
                text = f.read().decode("utf-8")
            hits = scan_toml(text)
        except (Unreadable, UnicodeDecodeError, OSError):
            out.append("error: cannot parse manifest %s; cannot inspect" % rel)
            return 2, 0, 0
        for section, name in hits:
            out.append("%s: %s %s %s" % ("violation" if cls == "gate" else "info", rel, section, name))
            if cls == "gate":
                gate += 1
            else:
                info += 1
    for rel in list(prod_paths) + list(info_paths):
        if rel not in seen:
            out.append("error: member manifest %s not in tracked list; cannot inspect" % rel)
            return 2, 0, 0
    return 0, gate, info


def selftest(fx):
    pos = [
        ("D1", '[dependencies]\nopenssl = "0.10"\n'),
        ("D2", '[dev-dependencies]\nopenssl = "0.10"\n'),
        ("D3", '[build-dependencies]\nopenssl = "0.10"\n'),
        ("D4", "[target.'cfg(unix)'.dependencies]\nopenssl = \"0.10\"\n"),
        ("D5", '[dependencies]\nopenssl = { version = "0.10", optional = true }\n'),
        ("D6", '[dependencies]\nssl = { package = "openssl", version = "0.10" }\n'),
        ("D7", '[dependencies.openssl]\nversion = "0.10"\n'),
        ("D8", '[dependencies]\n"openssl" = "0.10"\n'),
        ("D9", '[dependencies]\nopenssl_sys = "0.9"\n'),
        ("D10", '[dependencies]\nopenssl-sys = "0.9"\n'),
        ("D11", '[dev_dependencies]\nopenssl = "0.10"\n'),
        ("D12", '[workspace.dependencies]\nopenssl = "0.10"\n'),
        ("D13", '[dependencies]\nopenssl.workspace = true\n'),
        ("D14", '[patch.crates-io]\nopenssl = { path = "x" }\n'),
        ("D15", '[dependencies]\nopenssl = { package = "other", version = "1" }\n'),
        ("D16", '[replace]\n"openssl:0.10.0" = { path = "x" }\n'),
        ("D16a", '[replace]\n"https://github.com/rust-lang/crates.io-index#openssl:0.10.0" = { path = "x" }\n'),
        ("D16b", '[replace]\n"openssl@0.10.0" = { path = "x" }\n'),
        ("D16c", '[replace]\n"registry+https://x/y#openssl-sys@0.9.0" = { path = "x" }\n'),
    ]
    neg = [
        ("D20a", '[replace]\n"https://x/y#openssl-probe:0.1.0" = { path = "x" }\n'),
        ("D20", '[dependencies]\nopenssl-probe = "0.1"\nopenssl-macros = "0.1"\nopenssl-src = "300"\n'),
        ("D21", '[features]\nopenssl = []\nx = ["openssl"]\n'),
        ("D22", '[package]\nname = "a"\n# openssl = "0.10"\n'),
        ("D23", '[package]\nname = "a"\ndescription = "uses openssl = 0.10"\n'),
    ]
    for tid, body in pos:
        hits = scan_toml(body)
        if len(hits) < 1:
            print("FAIL selftest %s: expected >=1 hit" % tid)
            sys.exit(1)
    for tid, body in neg:
        if scan_toml(body):
            print("FAIL selftest %s: expected 0 hits" % tid)
            sys.exit(1)
    # D17: metadata 層の単独の陽性・陰性
    if scan_meta({"packages": [{"name": "a", "dependencies": [{"name": "openssl"}]}]}) != [("a", "openssl")]:
        print("FAIL selftest D17")
        sys.exit(1)
    if scan_meta({"packages": [{"name": "a", "dependencies": [{"name": "openssl-probe"}]}]}):
        print("FAIL selftest D24")
        sys.exit(1)
    # D25: info の manifest だけの宣言は gate 0・info 1 以上
    ws = os.path.join(fx, "ws")
    os.makedirs(os.path.join(ws, "p"))
    os.makedirs(os.path.join(ws, "t"))
    open(os.path.join(ws, "Cargo.toml"), "w").write('[workspace]\nmembers = ["p", "t"]\n')
    open(os.path.join(ws, "p", "Cargo.toml"), "w").write('[dependencies]\nserde = "1"\n')
    open(os.path.join(ws, "t", "Cargo.toml"), "w").write('[dependencies]\nopenssl = "0.10"\n')
    o = []
    rc, g, i = run_scan(ws, ["Cargo.toml", "p/Cargo.toml", "t/Cargo.toml"], ["p/Cargo.toml"], ["t/Cargo.toml"], o)
    if (rc, g) != (0, 0) or i < 1:
        print("FAIL selftest D25")
        sys.exit(1)
    # D26: gate の宣言は 1 件以上
    open(os.path.join(ws, "p", "Cargo.toml"), "w").write('[dev-dependencies]\nopenssl = "0.10"\n')
    rc, g, i = run_scan(ws, ["Cargo.toml", "p/Cargo.toml", "t/Cargo.toml"], ["p/Cargo.toml"], ["t/Cargo.toml"], [])
    if rc != 0 or g < 1:
        print("FAIL selftest D26")
        sys.exit(1)
    # 検査不能（期待 2）
    open(os.path.join(ws, "p", "Cargo.toml"), "w").write("[dependencies\n")
    if run_scan(ws, ["Cargo.toml", "p/Cargo.toml"], ["p/Cargo.toml"], [], [])[0] != 2:
        print("FAIL selftest D30")
        sys.exit(1)
    open(os.path.join(ws, "p", "Cargo.toml"), "w").write("dependencies = 1\n")
    if run_scan(ws, ["Cargo.toml", "p/Cargo.toml"], ["p/Cargo.toml"], [], [])[0] != 2:
        print("FAIL selftest D31")
        sys.exit(1)
    open(os.path.join(ws, "p", "Cargo.toml"), "w").write('[dependencies]\nserde = "1"\n')
    if run_scan(ws, ["Cargo.toml", "p/Cargo.toml", "z/Cargo.toml"], ["p/Cargo.toml"], [], [])[0] != 2:
        print("FAIL selftest D32")
        sys.exit(1)
    if run_scan(ws, [], [], [], [])[0] != 2:
        print("FAIL selftest D33")
        sys.exit(1)
    os.remove(os.path.join(ws, "p", "Cargo.toml"))
    open(os.path.join(ws, "p", "real.toml"), "w").write('[dependencies]\nopenssl = "1"\n')
    os.symlink("real.toml", os.path.join(ws, "p", "Cargo.toml"))
    if run_scan(ws, ["Cargo.toml", "p/Cargo.toml"], ["p/Cargo.toml"], [], [])[0] != 2:
        print("FAIL selftest D34")
        sys.exit(1)
    print("selftest ok (D1-D34)")


def main():
    mode = sys.argv[1]
    if mode == "selftest":
        selftest(sys.argv[2])
    elif mode == "scan":
        # scan <root> <manifest 一覧(NUL)> <本番の相対パス一覧(NUL)> <info の相対パス一覧(NUL)>
        def rd(p):
            return [x for x in open(p, "rb").read().decode("utf-8").split("\0") if x]
        root = sys.argv[2]
        rels = [r for r in rd(sys.argv[3]) if os.path.basename(r) == "Cargo.toml"]
        out = []
        rc, g, i = run_scan(root, rels, rd(sys.argv[4]), rd(sys.argv[5]), out)
        for line in out:
            print(line)
        print("count %d %d" % (g, i))
        sys.exit(rc)
    elif mode == "meta":
        meta = json.load(open(sys.argv[2]))
        for name, dep in scan_meta(meta):
            print("%s %s" % (name, dep))
    elif mode == "members":
        meta = json.load(open(sys.argv[2]))
        root = sys.argv[3]
        for p in meta["packages"]:
            mp = os.path.relpath(p["manifest_path"], root)
            print("%s %s" % (p["name"], mp))


main()
PY
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo git python3 mktemp mkdir rm grep dirname basename; do
    require_cmd "${c}" || exit 2
  done
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/openssl-direct.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT
  if ! python3 -I -c 'import sys, tomllib; sys.exit(0)' 2>/dev/null; then
    log "error: python3 with tomllib (3.11+) is required; cannot inspect"
    exit 2
  fi
  write_judge
  mkdir -p "${WORK}/fx"
  local rc=0
  python3 -I "${WORK}/judge.py" selftest "${WORK}/fx" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    log "error: selftest failed (rc=${rc})"
    exit 1
  fi
  # 本番・試験専用メンバーの manifest の相対パスを cargo metadata から取る。
  local meta="${WORK}/meta.json" members="${WORK}/members.txt"
  if ! cargo metadata --no-deps --format-version 1 --locked --offline >"${meta}" 2>/dev/null; then
    log "error: cargo metadata failed; cannot inspect"
    exit 2
  fi
  python3 -I "${WORK}/judge.py" members "${meta}" "${ROOT_DIR}" >"${members}" || exit 2
  local name rel p is_test
  : >"${WORK}/prod.lst"
  : >"${WORK}/info.lst"
  while read -r name rel; do
    is_test=0
    for p in "${TEST_ONLY_PKGS[@]}"; do [ "${p}" = "${name}" ] && is_test=1; done
    if [ "${is_test}" -eq 1 ]; then
      printf '%s\0' "${rel}" >>"${WORK}/info.lst"
    else
      printf '%s\0' "${rel}" >>"${WORK}/prod.lst"
    fi
  done <"${members}"
  # 別 workspace（参考）。
  local other="crates/trial-deps/fuzz/Cargo.toml"
  printf '%s\0' "${other}" >>"${WORK}/info.lst"

  git -C "${ROOT_DIR}" ls-files -z --cached --others --exclude-standard >"${WORK}/files.lst" || {
    log "error: git ls-files failed; cannot inspect"
    exit 2
  }
  local out
  rc=0
  out="$(python3 -I "${WORK}/judge.py" scan "${ROOT_DIR}" "${WORK}/files.lst" "${WORK}/prod.lst" "${WORK}/info.lst")" || rc=$?
  printf '%s\n' "${out}" | grep -v '^count ' | while IFS= read -r line; do [ -n "${line}" ] && log "${line}"; done || true
  if [ "${rc}" -ne 0 ]; then
    exit 2
  fi
  local gate info countline
  countline="$(printf '%s\n' "${out}" | grep '^count ' || true)"
  read -r _ gate info <<<"${countline}" || true
  case "${gate:-x}${info:-x}" in
    *[!0-9]*)
      log "error: scan produced no valid count line; cannot inspect"
      exit 2
      ;;
  esac

  # 2 層目: metadata の依存名（別名を解いた package 名）。
  local mhits mgate=0 minfo=0
  mhits="$(python3 -I "${WORK}/judge.py" meta "${meta}")" || exit 2
  while read -r name p; do
    [ -z "${name}" ] && continue
    is_test=0
    for c in "${TEST_ONLY_PKGS[@]}"; do [ "${c}" = "${name}" ] && is_test=1; done
    if [ "${is_test}" -eq 1 ]; then
      minfo=$((minfo + 1))
      log "info: metadata ${name} ${p}"
    else
      mgate=$((mgate + 1))
      log "violation: metadata ${name} ${p}"
    fi
  done <<<"${mhits}" || {
    log "error: cannot read the metadata hits; cannot inspect"
    exit 2
  }

  log "scan A openssl/openssl-sys direct declarations: $((gate + mgate))"
  log "scan info (test-only members, other workspace; not gated): $((info + minfo))"
  if [ $((info + minfo)) -ne 0 ]; then
    log "warn: direct openssl declaration outside production manifests; confirm it is not shipped"
  fi
  if [ $((gate + mgate)) -ne 0 ]; then
    log "FAIL: direct openssl declaration in production manifests (DPOL-10, DPOL-11)"
    exit 1
  fi
  # 分類表の欠けは検査不能（違反の報告を先にするため最後に確かめる）。
  check_member_classification
  log "ok: no direct openssl declaration (DPOL-10, DPOL-11)"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
