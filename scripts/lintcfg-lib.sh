#!/usr/bin/env bash
# lint の水準の書き換えの検出の共有部（TASK-717。D-2026-12-17-4・LIB-9）。check-api-diff.sh・check-deprecation.sh・deprecation-lib.sh が source する。同じ検査を別実装にしない。bash 3.2 互換。
# lintcfg_count_stdin: 標準入力の TOML を tomllib で構造として読み、キー名（引用・エスケープを復号し、小文字にして _ を - に揃えた後）に "semver-checks" を含むキーの数を出す
# （値の型・空の表も数える＝安全側。コメント・値の文字列・semver 等の別名の依存は数えない）。見るのは文書全体で、依存の表・features・patch・replace の直下（ルートの workspace・target の下の同名の表を含む）の名前だけ除く
# （依存の名前や feature の名前は設定ではないため。そこに設定は書けない）。TOML として不正・UTF-8 でない・数字以外を出したときは 2（検査不能）。python の診断（パスを含み得る）は出さない。
# [lints] workspace = true は水準を変えないので数えない（cargo-semver-checks はこれを「workspace.metadata の設定を継承する」旗として読む。継承の元の workspace.metadata は上の規則で見つかる）。
LINTCFG_PY='
import sys, tomllib
SKIP = ("dependencies", "dev-dependencies", "build-dependencies", "features", "patch", "replace")
def norm(k):
    return k.lower().replace("_", "-")
def skipped(p):
    return (len(p) == 1 and p[0] in SKIP) or (len(p) == 2 and p[0] == "workspace" and p[1] in SKIP) or (len(p) == 3 and p[0] == "target" and p[2] in SKIP)
def walk(v, p):
    n = 0
    if isinstance(v, dict):
        for k, x in v.items():
            q = p + [norm(k)]
            if skipped(q):
                continue
            if "semver-checks" in q[-1]:
                n += 1
            n += walk(x, q)
    elif isinstance(v, list):
        for x in v:
            n += walk(x, p)
    return n
try:
    d = tomllib.loads(sys.stdin.buffer.read().decode("utf-8"))
except Exception:
    sys.exit(2)
print(walk(d, []))
'
lintcfg_count_stdin() {
  local out
  out="$(python3 -I -c "${LINTCFG_PY}" 2>/dev/null)" || return 2
  case "${out}" in '' | *[!0-9]*) return 2 ;; esac
  echo "${out}"
}

# --- 以下は check-api-diff.sh から移した（check-deprecation.sh と共有）。呼ぶ側が TMP（mktemp -d）・ACTIVE_REPO・ACTIVE_WT（EXIT の trap で後始末する一時 worktree）・log・cargo・python3・git を用意する ---
# lint の水準の書き換えの検査（TASK-717。D-2026-12-17-4）。
# lintcfg_scan <dir> <side>: dir（HEAD 側は作業ツリー、基準側は基準の木を取り出した worktree）の workspace のメンバーとルートの Cargo.toml を数える。
#   集合は cargo metadata --no-deps の workspace_members の manifest_path と workspace_root の Cargo.toml（道具が読むものと同じ。members・exclude の glob・暗黙の path 依存のメンバーを cargo が決める）。メンバー外は数えない。
#   cargo が読めない・集合が dir の外に出る・シンボリックリンク・TOML として不正は読めなかった数（LINTCFG_ERR）へ足す。設定のキーの数は LINTCFG_FOUND へ足す。
#   出すのは side・相対パス・件数だけ（内容・絶対パスは出さない）。cargo は ROOT_DIR（スクリプトの cwd）で動かし、dir 側の toolchain の指定に引かれない。
LINTCFG_FOUND=0
LINTCFG_ERR=0
LINTCFG_SCANNED=0
LINTCFG_MEMBERS_PY='
import json, os, sys
root = os.path.realpath(sys.argv[1])
d = json.load(sys.stdin)
ws = set(d["workspace_members"])
paths = {os.path.join(d["workspace_root"], "Cargo.toml")}
for p in d["packages"]:
    if p["id"] in ws:
        paths.add(p["manifest_path"])
out = []
for p in sorted(paths):
    q = os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p))
    r = os.path.relpath(q, root)
    if r == ".." or r.startswith(".." + os.sep) or os.path.isabs(r):
        sys.exit(2)
    out.append(r)
sys.stdout.buffer.write(b"".join(r.encode("utf-8") + b"\0" for r in out))
'
lintcfg_scan() {
  local dir="$1" side="$2" list path spath n rc json seen=0
  list="${TMP}/lintcfg.list"
  rc=0
  json="$(cargo metadata --offline --no-deps --format-version 1 --manifest-path "${dir}/Cargo.toml" 2>/dev/null)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    printf '%s' "${json}" | python3 -I -c "${LINTCFG_MEMBERS_PY}" "${dir}" >"${list}" 2>/dev/null || rc=$?
  fi
  if [ "${rc}" -ne 0 ]; then
    log "lint-level check (${side}): cannot list the workspace members (cannot inspect)"
    LINTCFG_ERR=$((LINTCFG_ERR + 1))
    return 0
  fi
  if [ ! -r "${list}" ]; then
    log "lint-level check (${side}): cannot read the member list (cannot inspect)"
    LINTCFG_ERR=$((LINTCFG_ERR + 1))
    return 0
  fi
  while IFS= read -r -d '' path; do
    seen=$((seen + 1))
    # PR が決めるパスは、log へ出す前に英数字と ._/- だけへ絞る（改行・:: の注釈を出さない）。
    spath="$(printf '%s' "${path}" | tr -cd '[:alnum:]._/-')"
    if [ -L "${dir}/${path}" ]; then
      log "lint-level check (${side}): ${spath} is a symbolic link (cannot inspect)"
      LINTCFG_ERR=$((LINTCFG_ERR + 1))
      continue
    fi
    LINTCFG_SCANNED=$((LINTCFG_SCANNED + 1))
    rc=0
    n="$(lintcfg_count_stdin 2>/dev/null <"${dir}/${path}")" || rc=$?
    if [ "${rc}" -ne 0 ]; then
      log "lint-level check (${side}): ${spath} cannot be read as TOML (cannot inspect)"
      LINTCFG_ERR=$((LINTCFG_ERR + 1))
      continue
    fi
    if [ "${n}" -gt 0 ]; then
      log "lint-level check (${side}): ${spath} has ${n} cargo-semver-checks configuration key(s)"
      LINTCFG_FOUND=$((LINTCFG_FOUND + n))
    fi
  done <"${list}"
  rm -f "${list}"
  # ルートの Cargo.toml は必ず集合に入る。1 件も読めなかった側は、何も見ていないので合格にしない。
  if [ "${seen}" -lt 1 ]; then
    log "lint-level check (${side}): no workspace manifest was read (cannot inspect)"
    LINTCFG_ERR=$((LINTCFG_ERR + 1))
  fi
}
# lintcfg_guard <repo> <base_sha>: HEAD 側（作業ツリー）と基準の木（一時の worktree へ取り出す）の両方を調べる。見つかった・読めなかったがあれば 2、無ければ 0。件数は LINTCFG_FOUND・LINTCFG_ERR（自己試験が理由を確かめる）。
# shellcheck disable=SC2034 # ACTIVE_REPO は呼ぶ側の EXIT の trap が読む
lintcfg_guard() {
  local work
  LINTCFG_FOUND=0
  LINTCFG_ERR=0
  LINTCFG_SCANNED=0
  lintcfg_scan "$1" head
  work="$(mktemp -d "${TMP}/lc.XXXXXX")"
  ACTIVE_REPO="$1"
  ACTIVE_WT="${work}/base"
  if git -C "$1" worktree add --detach "${ACTIVE_WT}" "$2" >/dev/null 2>&1; then
    lintcfg_scan "${ACTIVE_WT}" base
  else
    log "lint-level check (base): cannot check out the baseline tree (cannot inspect)"
    LINTCFG_ERR=$((LINTCFG_ERR + 1))
  fi
  git -C "$1" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
  git -C "$1" worktree prune >/dev/null 2>&1 || true
  ACTIVE_WT=""
  ACTIVE_REPO=""
  rm -rf "${work}"
  if [ "${LINTCFG_FOUND}" -gt 0 ] || [ "${LINTCFG_ERR}" -gt 0 ]; then
    return 2
  fi
  return 0
}
