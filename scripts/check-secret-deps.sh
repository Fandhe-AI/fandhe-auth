#!/usr/bin/env bash
# 秘密値の型の crate（fandhe-auth-secret）の依存と参照を検査する（TASK-686 (3/6)・DPOL-41・SECR-15・SECR-31。記録は docs/records/task-686-crate-names.md）。
#   A: 全 feature の normal・build の依存（全 target・推移）が許可の表 SMALL_DEPS の名前だけで、FORBIDDEN が 0 件。
#      表には「木に出るがビルドされない」名前があるため、crates/secret の直接の normal・build の宣言が serde（default-features = false で、features に挙げるのは alloc だけ）
#      に限られ、[features] が依存の feature を有効にしないことも見る（全 target）
#   B: 同名の package が crates/secret の 1 件だけで、member の依存の宣言が全てそこを指し、別名のなりすましが無い
#   C: core・client・db-tests に無条件の normal の辺がある。backend は結果を出すだけで合否に入れない
# 実装が 1 つかは check-secret-impl.sh が見る。呼び出し元: make secret-deps（名前は暫定）・lint.sh の末尾。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。出力は crate 名・件数・分類だけ（cargo・python の生の出力は出さない）。
# 限界: serde・serde_core の新しい版が表の名前を実際にビルドする形に変わった場合は見つけない。
# dev の依存・別 workspace の crates/trial-deps/fuzz・組込み先の最終バイナリは対象外。合格を DPOL-41・SECR-31 の
# 確定の根拠にしない。人のレビュー（TASK-83）の代わりにならない。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# FORBIDDEN・find_violations・pkg_tree・mkpkg・cleanup を借りる（直接起動でなければ本体は走らない）。
# shellcheck source=./check-lib-deps.sh
source "${DIR}/check-lib-deps.sh"

TARGET_CRATE=fandhe-auth-secret

# 許可の表（〔提案〕・暫定。「小さなもの」に当たるかの判定は人。ACPT-7）。表に無い名前は緩めず、利用者に確かめてから足す。
# serde_derive 以下の 5 件は、serde_core の manifest の cfg(any())（常に偽）の依存で --target all の木に出るだけで、ビルドされない。
SMALL_DEPS=(serde serde_core serde_derive proc-macro2 quote syn unicode-ident)

# is_small <名前>: 許可の表と完全一致すれば 0。
is_small() {
  local s
  for s in ${SMALL_DEPS[@]+"${SMALL_DEPS[@]}"}; do
    [ "$1" = "${s}" ] && return 0
  done
  return 1
}

# require_small_table: 表が空か、禁止の表に当たる名前があれば 2（許可が禁止を上書きしない）。
require_small_table() {
  local s
  if [ "${#SMALL_DEPS[@]}" -eq 0 ]; then
    log "error: allowed dependency table is empty; cannot inspect"
    exit 2
  fi
  for s in "${SMALL_DEPS[@]}"; do
    if match_forbidden "${s}" >/dev/null; then
      log "error: allowed table contains a forbidden name (${s}); cannot inspect"
      exit 2
    fi
  done
}

# dep_names <木のファイル> <根>: package の行（` v<版>` を持つ行）の名前を重複なしで出す。根は除く。
dep_names() { grep -E '^[^ ]+ v[0-9]' "$1" | cut -d' ' -f1 | sort -u | { grep -vx "$2" || true; }; }

# unlisted_deps <木の出力> <根>: 許可の表に無い依存の名前を 1 行ずつ出す。読めなければ 2。
unlisted_deps() {
  local n
  printf '%s\n' "$1" >"${WORK}/judge.tree" || exit 2
  dep_names "${WORK}/judge.tree" "$2" >"${WORK}/judge.names" || exit 2
  while IFS= read -r n; do
    if [ -n "${n}" ] && ! is_small "${n}"; then
      printf '%s\n' "${n}"
    fi
  done <"${WORK}/judge.names"
}

# write_meta_checker <出力先>: 検査 B・C の判定（cargo metadata の JSON を読む）。
write_meta_checker() {
  cat >"$1" <<'PY' || { log "error: cannot write the metadata checker; cannot inspect"; exit 2; }
import json
import os
import sys

TARGET = "fandhe-auth-secret"
MUST_REFER = ("fandhe-auth-core", "fandhe-auth-client", "fandhe-auth-db-tests")
REPORT_ONLY = "fandhe-auth-backend"
# crates/secret が直接宣言してよい normal・build の依存と、その feature（既定の feature は有効にしない）。
DIRECT_DEPS = {"serde": {"alloc"}}


def norm(name):
    return name.replace("_", "-")


def judge(data, root):
    """(終了コード, 出力の行) を返す。想定外の形は例外にし、呼び出し側が 2 にする。"""
    want = os.path.realpath(os.path.join(root, "crates", "secret"))
    packages = data["packages"]
    ids = set(data["workspace_members"])
    members = {p["name"]: p for p in packages if p["id"] in ids}
    if not ids or len(members) != len(ids):
        return 2, ["error: workspace members cannot be read"]
    found = [p for p in packages if norm(p["name"]) == TARGET]
    if not found:
        return 2, ["error: %s package not found" % TARGET]
    bad = []
    lines = ["packages named %s: %d" % (TARGET, len(found))]
    if len(found) != 1:
        bad.append("violation: more than one package named %s" % TARGET)
    for p in found:
        manifest = os.path.realpath(p["manifest_path"])
        if p["source"] is not None or manifest != os.path.join(want, "Cargo.toml"):
            bad.append("violation: a %s package is not the workspace crate" % TARGET)
        # 検査 A の補い: 全 target の木では、ビルドされないので許す名前と実際の依存を区別できない。
        for d in p["dependencies"]:
            if d["kind"] == "dev":
                continue
            if d["name"] not in DIRECT_DEPS:
                bad.append("violation: %s declares %s directly" % (TARGET, d["name"]))
            elif d["uses_default_features"] or set(d["features"]) - DIRECT_DEPS[d["name"]]:
                bad.append("violation: %s enables an unlisted feature of %s" % (TARGET, d["name"]))
        if any("/" in v for values in p["features"].values() for v in values):
            bad.append("violation: a feature of %s enables a dependency feature" % TARGET)
    for name, p in sorted(members.items()):
        for d in p["dependencies"]:
            if norm(d["name"]) == TARGET:
                path = d.get("path")
                if d["source"] is not None or path is None or os.path.realpath(path) != want:
                    bad.append("violation: %s declares another %s" % (name, TARGET))
            elif norm(d.get("rename") or "") == TARGET:
                bad.append("violation: %s renames %s to %s" % (name, d["name"], TARGET))
    for name in MUST_REFER + (REPORT_ONLY,):
        if name not in members:
            if name == REPORT_ONLY:
                lines.append("reference %s: crate not present (not counted as a pass)" % name)
                continue
            return 2, ["error: workspace member %s not found" % name]
        # 無条件の normal の辺だけを数える（dev・build・optional・target 限定は参照に含めない）。
        edge = any(
            d["name"] == TARGET and d["kind"] is None and not d["optional"] and d["target"] is None
            for d in members[name]["dependencies"]
        )
        if name == REPORT_ONLY:
            lines.append("reference %s: %s" % (name, "edge" if edge else "no edge (not counted as a pass)"))
        elif edge:
            lines.append("reference %s: edge" % name)
        else:
            bad.append("violation: %s has no normal dependency on %s" % (name, TARGET))
    return (1 if bad else 0), lines + bad


def run(path, root):
    try:
        with open(path, encoding="utf-8") as f:
            return judge(json.load(f), root)
    except Exception:
        return 2, ["error: cargo metadata output cannot be read"]


def selftest(work):
    root = os.path.join(work, "synthetic")
    home = os.path.join(root, "crates", "secret")

    def dep(name=TARGET, **over):
        d = {
            "name": name, "source": None, "path": home, "kind": None,
            "rename": None, "optional": False, "target": None, "features": [],
            "uses_default_features": False,
        }
        d.update(over)
        return d

    def pkg(name, deps, **over):
        manifest = os.path.join(root, "crates", name[len("fandhe-auth-"):], "Cargo.toml")
        p = {
            "id": name, "name": name, "source": None, "dependencies": deps,
            "features": {}, "manifest_path": manifest,
        }
        p.update(over)
        return p

    def meta(client=None, extra=(), own=(), features=None):
        ms = [
            pkg(TARGET, [dep(kind="dev")] + list(own), features=features or {}),
            pkg("fandhe-auth-core", [dep()]),
            pkg("fandhe-auth-client", [dep()] if client is None else client),
            pkg("fandhe-auth-db-tests", [dep()]),
            pkg(REPORT_ONLY, []),
        ]
        return {"packages": ms + list(extra), "workspace_members": [p["id"] for p in ms]}

    registry = "registry+https://example.invalid/index"
    cases = [
        ("ok", meta(), 0),
        ("two packages", meta(extra=[pkg(TARGET, [], id="other", source=registry)]), 1),
        ("registry declaration", meta(client=[dep(source=registry, path=None)]), 1),
        ("other path", meta(client=[dep(path=os.path.join(root, "other"))]), 1),
        ("alias", meta(client=[dep(), dep("something-else", rename="fandhe_auth_secret")]), 1),
        ("no edge", meta(client=[]), 1),
        ("dev edge only", meta(client=[dep(kind="dev")]), 1),
        ("optional edge only", meta(client=[dep(optional=True)]), 1),
        ("target edge only", meta(client=[dep(target="cfg(unix)")]), 1),
        ("direct serde", meta(own=[dep("serde", features=["alloc"])]), 0),
        ("direct listed name", meta(own=[dep("syn")]), 1),
        ("direct build dependency", meta(own=[dep("quote", kind="build")]), 1),
        ("direct target dependency", meta(own=[dep("syn", target="cfg(windows)")]), 1),
        ("serde default features", meta(own=[dep("serde", features=["alloc"], uses_default_features=True)]), 1),
        ("serde derive", meta(own=[dep("serde", features=["derive"])]), 1),
        ("serde_derive feature", meta(own=[dep("serde", features=["serde_derive"])]), 1),
        ("feature table", meta(features={"x": ["serde/derive"]}), 1),
        ("no secret package", {"packages": [pkg("x", [])], "workspace_members": ["x"]}, 2),
        ("broken", None, 2),
    ]
    path = os.path.join(work, "synthetic.json")
    for label, data, expected in cases:
        with open(path, "w", encoding="utf-8") as f:
            f.write("{" if data is None else json.dumps(data))
        if run(path, root)[0] != expected:
            return 1, ["FAIL selftest metadata: %s" % label]
    return 0, ["metadata selftest passed"]


try:
    if sys.argv[1] == "--selftest":
        code, out = selftest(sys.argv[2])
    else:
        code, out = run(sys.argv[1], sys.argv[2])
except Exception:
    code, out = 2, ["error: metadata checker failed"]
for line in out:
    print(line)
sys.exit(code)
PY
}

# run_meta_checker <引数...>: 判定を流し、行をログに出して終了コードを返す。起動の失敗など 0・1・2 以外は 2。
# 0 は判定が出した目印の行があるときだけ合格（何もせず 0 で終わる python3 を合格にしない）。
run_meta_checker() {
  local rc=0 line marker='packages named '
  [ "$1" != --selftest ] || marker='metadata selftest passed'
  python3 -I "${WORK}/meta.py" "$@" >"${WORK}/meta.out" 2>/dev/null || rc=$?
  while IFS= read -r line; do
    log "${line}"
  done <"${WORK}/meta.out"
  case "${rc}" in
    0) grep -q "^${marker}" "${WORK}/meta.out" && return 0 ;;
    2) return 2 ;;
    # 1 は判定の行があるときだけ違反と読む。
    1) [ -s "${WORK}/meta.out" ] && return 1 ;;
  esac
  log "error: metadata checker did not run; cannot inspect"
  return 2
}

# fx_judge <label> <fixture 名> <期待する表に無い名前（無ければ空）>: fixture の全 feature の木を判定する。
fx_judge() {
  local t got
  t="$(pkg_tree "${WORK}/fx/$2" offline "$2" "" --all-features)" || exit 2
  got="$(unlisted_deps "${t}" "$2")" || exit 2
  if [ "${got}" != "$3" ]; then
    log "FAIL selftest $1: unexpected unlisted dependencies"
    exit 1
  fi
}

# selftest: 検査 A の陰性・陽性対照 S1〜S8（fixture 専用の表）と、検査 B・C の合成 JSON。
selftest() {
  local f="${WORK}/fx" t rc saved=("${SMALL_DEPS[@]}")
  mkdir -p "${f}" 2>/dev/null || { log "error: cannot create selftest dir; cannot inspect"; exit 2; }
  SMALL_DEPS=(fx-ok)
  mkpkg "${f}/fx-bad" fx-bad ""
  mkpkg "${f}/fx-ok" fx-ok ""
  mkpkg "${f}/mid" fx-ok $'[dependencies]\nfx-bad = { path = "../fx-bad" }'
  mkpkg "${f}/s1" s1 $'[dependencies]\nfx-ok = { path = "../fx-ok" }'
  fx_judge S1 s1 ""
  mkpkg "${f}/s2" s2 $'[dependencies]\nfx-bad = { path = "../fx-bad" }'
  fx_judge S2 s2 fx-bad
  mkpkg "${f}/s3" s3 $'[dependencies]\nfx-ok = { path = "../mid" }'
  fx_judge S3 s3 fx-bad
  mkpkg "${f}/s4" s4 $'[dependencies]\nfx-bad = { path = "../fx-bad", optional = true }\n[features]\nextra = ["dep:fx-bad"]'
  fx_judge S4 s4 fx-bad
  mkpkg "${f}/s5" s5 $'[build-dependencies]\nfx-bad = { path = "../fx-bad" }'
  fx_judge S5 s5 fx-bad
  mkpkg "${f}/s6" s6 $'[dev-dependencies]\nfx-bad = { path = "../fx-bad" }'
  fx_judge S6 s6 ""

  # S7: 空の表・禁止と重なる表 → 2
  rc=0
  (SMALL_DEPS=(); require_small_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S7: empty table not treated as cannot-inspect"; exit 1; }
  rc=0
  (SMALL_DEPS=(tokio); require_small_table) >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S7: forbidden name in the table not treated as cannot-inspect"; exit 1; }

  # S8: 壊れた manifest → 2
  if ! mkdir -p "${f}/s8/src" 2>/dev/null || ! printf 'not a manifest [[[\n' 2>/dev/null >"${f}/s8/Cargo.toml"; then
    log "error: cannot write fixture (s8); cannot inspect"
    exit 2
  fi
  rc=0
  (t="$(pkg_tree "${f}/s8" offline s8 "")") >/dev/null 2>&1 || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest S8: broken manifest not treated as cannot-inspect"; exit 1; }
  SMALL_DEPS=("${saved[@]}")

  rc=0
  run_meta_checker --selftest "${WORK}" || rc=$?
  [ "${rc}" -eq 0 ] || exit "${rc}"
  log "selftest ok (S1-S8 and metadata cases)"
}

main() {
  local c tree viol extra v n=0 m=0 rc=0
  reject_args "$(basename "$0")" "$@"
  for c in cargo python3 mktemp mkdir rm grep dirname basename wc tr sort cut cat; do
    require_cmd "${c}" || exit 2
  done
  require_table
  require_small_table
  cd "${ROOT_DIR}" 2>/dev/null || { log "error: cannot enter repository root; cannot inspect"; exit 2; }
  mkdir -p "${ROOT_DIR}/target" 2>/dev/null || { log "error: cannot create target/; cannot inspect"; exit 2; }
  WORK="$(mktemp -d "${ROOT_DIR}/target/secret-deps.XXXXXX" 2>/dev/null)" || { log "error: cannot create work dir; cannot inspect"; exit 2; }
  trap cleanup EXIT
  write_meta_checker "${WORK}/meta.py"
  selftest

  # 検査 A。--all-features は解決を読むだけでビルドしない（DPOL-31）。
  tree="$(pkg_tree "${ROOT_DIR}" locked "${TARGET_CRATE}" "" --all-features)" || exit 2
  extra="$(unlisted_deps "${tree}" "${TARGET_CRATE}")" || exit 2
  log "dependencies of ${TARGET_CRATE} (all features, all targets): $(grep -c . "${WORK}/judge.names" | tr -d ' ')"
  while IFS= read -r v; do
    [ -n "${v}" ] && log "  dep: ${v}"
  done <"${WORK}/judge.names"
  printf '%s\n' "${extra}" >"${WORK}/extra"
  while IFS= read -r v; do
    [ -n "${v}" ] || continue
    log "violation: ${TARGET_CRATE} -> ${v} [not in the allowed table; ask before adding]"
    n=$((n + 1))
  done <"${WORK}/extra"
  viol="$(find_violations "${tree}")" || exit 2
  printf '%s\n' "${viol}" >"${WORK}/viol"
  while IFS= read -r v; do
    [ -n "${v}" ] || continue
    log "violation: ${TARGET_CRATE} -> ${v%%|*} [${v#*|}]"
    m=$((m + 1))
  done <"${WORK}/viol"
  log "unlisted dependencies: ${n}; forbidden dependencies: ${m}"

  # 検査 B・C。
  if ! { cargo metadata --locked --all-features --format-version 1 >"${WORK}/meta.json"; } 2>/dev/null; then
    log "error: cargo metadata failed; cannot inspect"
    exit 2
  fi
  run_meta_checker "${WORK}/meta.json" "${ROOT_DIR}" || rc=$?
  [ "${rc}" -ne 2 ] || exit 2

  if [ "${n}" -ne 0 ] || [ "${m}" -ne 0 ] || [ "${rc}" -ne 0 ]; then
    log "FAIL: dependency or reference check of ${TARGET_CRATE} (DPOL-41)"
    exit 1
  fi
  log "ok: ${TARGET_CRATE} dependencies are within the allowed table and the checked crates refer to it"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
