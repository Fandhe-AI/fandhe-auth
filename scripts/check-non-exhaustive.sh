#!/usr/bin/env bash
# 公開の列挙型・構造体の #[non_exhaustive] の検査（LIB-22・TASK-717 (6/8)・#5218）。記録は docs/records/task-717-non-exhaustive.md。
# clippy の exhaustive_enums・exhaustive_structs を --force-warn で流す（ソースの allow・expect では抑止されない）。-A warnings は渡さない（検出が 0 件になるため）。
# 規則 NE1（書き手の提案。確定は人。ACPT-7）: 検出した型の直前（doc コメントと 1 行の外側属性だけが続く範囲）に
#   「/// non_exhaustive を付けない理由: <空でない文>」の行が無ければ違反。理由の中身は見ない（人が見る）。
# 対象は本体の 4 crate の --lib（既定の feature）。clippy は crate の外へ出る型だけを見る。非公開のフィールドを持つ構造体は対象外。
# 実行のたびに自己試験（workspace 外の見本 crate での陽性・陰性の対照）を先に流す。外す・緩める引数や環境変数は無い（DPOL-30〜32 の向き）。
# 出力は規則 ID・crate 名・repo 内の相対パス・行・件数だけ。make check・CI には結線しない（未決）。人のレビュー（TASK-83）の代わりにならず、LIB-22 を確定にしない。
# 終了コード: 0 違反も検査不能も無い / 1 違反（自己試験の異常を含む）/ 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-non-exhaustive.sh" "$@"

TARGET_PKGS=(fandhe-auth-core fandhe-auth-secret fandhe-auth-db-tests fandhe-auth-client)

TMP=""
cleanup() {
  [ -z "${TMP}" ] || rm -rf "${TMP}"
}
trap cleanup EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd cargo || exit 2
require_cmd python3 || exit 2
cargo clippy --version >/dev/null 2>&1 || die2 "cargo clippy is not available"

TMP="$(d0="$(mktemp -d)" && cd "${d0}" && pwd -P)" || die2 "cannot create a temporary directory"
export CARGO_TARGET_DIR="${TMP}/target"

# 判定器。cargo の JSON（stdin ではなく第 1 引数のファイル）を読み、型ごとに「V|O<TAB>相対パス<TAB>行<TAB>lint<TAB>package」を出す。
# 先頭に「A<TAB>package」（lib の artifact を見た印）も出す。第 2 引数は mode（real|sample）、第 3 引数は package の一覧（空白区切り）。
cat >"${TMP}/judge.py" <<'PY'
import json, os, re, sys
path, mode, pkgs = sys.argv[1], sys.argv[2], sys.argv[3].split()
root = os.path.realpath(".")
LINTS = {"clippy::exhaustive_enums", "clippy::exhaustive_structs"}
MARK = re.compile(r"^\s*/// non_exhaustive を付けない理由: \S")
DOC = re.compile(r"^\s*///")
ATTR = re.compile(r"^\s*#\[(?!doc\b).*\]\s*$")
def pkg_of(pid):
    m = re.search(r"[#/]([A-Za-z0-9_-]+)@", pid)
    return m.group(1) if m else None
def bad(msg):
    print("U\t" + msg)
    sys.exit(0)
seen, items = set(), set()
with open(path, encoding="utf-8") as fh:
    for raw in fh:
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            o = json.loads(raw)
        except ValueError:
            bad("json")
        pk = pkg_of(o.get("package_id", ""))
        if pk not in pkgs:
            continue
        r = o.get("reason")
        if r == "compiler-artifact" and "lib" in o.get("target", {}).get("kind", []):
            seen.add(pk)
        elif r == "compiler-message":
            m = o.get("message", {})
            code = (m.get("code") or {}).get("code")
            if code not in LINTS:
                continue
            sp = [s for s in m.get("spans", []) if s.get("is_primary")]
            if len(sp) != 1:
                bad("span")
            items.add((pk, sp[0]["file_name"], sp[0]["line_start"], code))
for p in pkgs:
    if p not in seen:
        bad("artifact:" + p)
    print("A\t" + p)
cache = {}
for pk, fn, ln, code in sorted(items):
    if os.path.isabs(fn) or ".." in fn.split("/"):
        bad("path")
    full = os.path.join(root, fn)
    real = os.path.realpath(full)
    if os.path.islink(full) or not os.path.isfile(real) or not real.startswith(root + os.sep):
        bad("path")
    if mode == "real" and not re.match(r"^crates/[a-z0-9-]+/src/.+\.rs$", fn):
        bad("path")
    if not re.match(r"^[A-Za-z0-9._/-]+$", fn):
        bad("path")
    if fn not in cache:
        try:
            with open(real, encoding="utf-8") as f:
                cache[fn] = f.read().split("\n")
        except (OSError, UnicodeDecodeError):
            bad("read")
    lines = cache[fn]
    i = ln - 1
    ok = False
    if not (0 <= i < len(lines)):
        bad("line")
    # 宣言の行（span が属性・doc から始まる場合はその行も）から上へ、doc と 1 行の属性だけをたどる。
    j = i
    while j >= 0:
        t = lines[j]
        if MARK.match(t):
            ok = True
            break
        if DOC.match(t) or ATTR.match(t) or j == i:
            j -= 1
            continue
        break
    print("%s\t%s\t%d\t%s\t%s" % ("O" if ok else "V", fn, ln, code, pk))
PY

# run_clippy <作業ディレクトリ> <出力 JSON> <--locked か空> <package>...: 1 回の clippy で lib を見る。失敗は 2。
run_clippy() {
  local wd="$1" out="$2" lock="$3" rc=0 args=() p
  shift 3
  for p in "$@"; do args+=(-p "${p}"); done
  (cd "${wd}" && cargo clippy "${args[@]}" --lib ${lock:+"${lock}"} --message-format=json -- --force-warn clippy::exhaustive_enums --force-warn clippy::exhaustive_structs) >"${out}" 2>"${out}.err" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    log "clippy failed (exit ${rc}, $(wc -l <"${out}.err" | tr -cd '0-9') diagnostic line(s)) (cannot inspect)"
    return 2
  fi
}

# --- 自己試験（陽性・陰性の対照） ---
ST="${TMP}/sample"
mkdir -p "${ST}/src"
cat >"${ST}/Cargo.toml" <<'TOML'
[package]
name = "ne-sample"
version = "0.0.0"
edition = "2021"
publish = false

[lib]
path = "src/lib.rs"

[workspace]
TOML
cat >"${ST}/src/lib.rs" <<'RS'
pub mod s1;
pub mod s2;
pub mod s3;
pub mod s4;
pub mod s5;
pub mod s6;
RS
cat >"${ST}/src/s1.rs" <<'RS'
/// 付いていない列挙型。
pub enum E1 {
    A,
}
RS
cat >"${ST}/src/s2.rs" <<'RS'
/// 全フィールドが公開の構造体。
pub struct S2 {
    pub a: u8,
}
RS
cat >"${ST}/src/s3.rs" <<'RS'
#[non_exhaustive]
pub enum E3 {
    A,
}
#[non_exhaustive]
pub struct S3 {
    pub a: u8,
}
RS
cat >"${ST}/src/s4.rs" <<'RS'
pub struct S4 {
    a: u8,
}
impl S4 {
    pub fn a(&self) -> u8 {
        self.a
    }
}
RS
cat >"${ST}/src/s5.rs" <<'RS'
/// 理由つきの例外。
/// non_exhaustive を付けない理由: 変種の集合が仕様で閉じている。
#[expect(clippy::exhaustive_enums, reason = "closed set")]
pub enum E5 {
    A,
}
RS
cat >"${ST}/src/s6.rs" <<'RS'
/// 抑止の属性だけで目印が無い。
#[allow(clippy::exhaustive_enums)]
pub enum E6 {
    A,
}
RS
ST_PKG="ne-sample"
rc=0
run_clippy "${ST}" "${TMP}/st.json" "" "${ST_PKG}" || rc=$?
[ "${rc}" -eq 0 ] || die2 "self-test: clippy failed on the sample crate"
rc=0
(cd "${ST}" && python3 -I "${TMP}/judge.py" "${TMP}/st.json" sample "${ST_PKG}") >"${TMP}/st.out" || rc=$?
[ "${rc}" -eq 0 ] || die2 "self-test: the judge failed"
if grep -q '^U' "${TMP}/st.out"; then
  die2 "self-test: the sample could not be read"
fi
got="$(awk -F'\t' '$1=="V"||$1=="O"{print $1" "$2}' "${TMP}/st.out" | sort | tr '\n' ',')"
want="O src/s5.rs,V src/s1.rs,V src/s2.rs,V src/s6.rs,"
want="$(printf '%s' "${want}" | tr ',' '\n' | sort | tr '\n' ',')"
if [ "${got}" != "${want}" ]; then
  log "self-test FAILED: sample results differ from the expected ones (S1 V, S2 V, S3 none, S4 none, S5 O, S6 V)"
  echo "self-test: $(printf '%s' "${got}" | tr -cd '[:alnum:]._/ ,-')" >&2
  exit 1
fi
log "self-test ok (S1 V, S2 V, S3 none, S4 none, S5 excluded by mark, S6 V)"

# --- 実 repo ---
run_clippy "${ROOT_DIR}" "${TMP}/real.json" --locked "${TARGET_PKGS[@]}" || exit 2
rc=0
python3 -I "${TMP}/judge.py" "${TMP}/real.json" real "${TARGET_PKGS[*]}" >"${TMP}/real.out" || rc=$?
[ "${rc}" -eq 0 ] || die2 "the judge failed"
if grep -q '^U' "${TMP}/real.out"; then
  die2 "cannot inspect: $(awk -F'\t' '$1=="U"{print $2; exit}' "${TMP}/real.out" | tr -cd '[:alnum:]:._/-')"
fi
viol=0
for p in "${TARGET_PKGS[@]}"; do
  v="$(awk -F'\t' -v p="${p}" '$1=="V" && $5==p' "${TMP}/real.out" | wc -l | tr -cd '0-9')"
  o="$(awk -F'\t' -v p="${p}" '$1=="O" && $5==p' "${TMP}/real.out" | wc -l | tr -cd '0-9')"
  log "${p}: NE1 violations=${v} marked=${o}"
  viol=$((viol + v))
done
awk -F'\t' '$1=="V"{print "NE1 " $2 ":" $3 " " $4}' "${TMP}/real.out" >&2
if [ "${viol}" -gt 0 ]; then
  log "FAILED: ${viol} public type(s) without #[non_exhaustive] or a documented reason"
  exit 1
fi
log "ok: no violations"
