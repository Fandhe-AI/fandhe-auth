#!/usr/bin/env bash
# 本番 crate 全体で `rsa`（RUSTSEC-2023-0071）が 0 件であることを、cargo-deny の bans と `cargo tree -i rsa` の 2 経路で検査する（TASK-669 (2/4)・DPOL-18）。
# 呼び出し元: `make rsa-absent`・CI の lint ジョブの別 step（cargo-deny が要るため `make lint` には入れない。TASK-669 4/4）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
#
# 規則（どれも Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）:
#   B1  厳格版 deny.toml の bans の診断（code が banned で crate が rsa）が 1 件以上。終了コードでは判定しない（wildcard 等の別の error でも 2 になるため）。
#   T1  `cargo tree -e normal,build --target all -i rsa`（本番メンバー + PROD_FEATURES）に木が出る。「一致なし」と木が空（ABSENT）は合格、それ以外の失敗は検査不能（2）。
#       cargo のロック待ちの通知（`Blocking waiting for file lock on package cache` の 1 行）だけは判定に使わない。
#   C1  deny.toml の形: [bans] deny に crate が版なしの `rsa` の要素がちょうど 1 つで、キーは crate・reason だけ（wrappers 等で緩めない）。
#       [graph] は all-features = true だけ（exclude・targets 等の絞り込みなし）。
#   RB  RP 向け crate（RP_PKGS）を根にした bans の error（全 code）が 1 件以上なら違反。場所が解決できなければ 2（TASK-370 6/8・DPOL-21・DPOL-18）。
# workspace 全体の bans の rsa 以外の error・warning は参考の件数だけ出し、合否に入れない。別の error が残る間は DPOL-18 を満たしたとは言わない。
# 毎回、先に偽 crate（実在の rsa は取得しない）と合成の出力の自己試験を流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は件数・規則名・code・crate 名・版だけ（cargo・cargo-deny の生の出力は絶対パスを含むため出さない）。
# 限界: 組込み先の最終バイナリ・名前を変えた fork は対象外。発見的な検査で TASK-83 の代わりにならない。
#   RP  RP 向け crate（RP_PKGS）が走査の範囲の根に無ければ検査不能（2。TASK-669 3/4。範囲から黙って外れる道を塞ぐ）。
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./check-openssl-vendored.sh
source "${DIR}/check-openssl-vendored.sh"

# B1 の読み手: argv[1] = cargo-deny の終了コード、stdin = その stderr（--format json）。
# 出力 `BANNED <n>` と `INFO <code> <severity> <n>`。読めない・食い違う形は終了コード 2。
BANS_PY='
import json, sys
rc = int(sys.argv[1])
if rc not in (0, 2):
    sys.exit(2)
banned = 0
errs = 0
summaries = []
info = {}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        d = json.loads(line)
    except Exception:
        sys.exit(2)
    if not isinstance(d, dict) or not isinstance(d.get("fields"), dict):
        sys.exit(2)
    f = d["fields"]
    t = d.get("type")
    if t == "diagnostic":
        sev = f.get("severity")
        code = f.get("code")
        if sev == "error":
            errs += 1
        info[(str(code), str(sev))] = info.get((str(code), str(sev)), 0) + 1
        if code == "banned":
            names = [g.get("Krate", {}).get("name") for g in f.get("graphs", []) if isinstance(g, dict)]
            if "rsa" in names or str(f.get("message", "")).startswith("crate \x27rsa = "):
                banned += 1
    elif t == "summary":
        summaries.append(f)
    else:
        msg = str(f.get("message", ""))
        if str(f.get("level", "")).lower() == "error" or "falling back" in msg:
            sys.exit(2)
if len(summaries) != 1:
    sys.exit(2)
b = summaries[0].get("bans")
if not isinstance(b, dict) or b.get("errors") != errs:
    sys.exit(2)
if (rc == 2) != (errs > 0):
    sys.exit(2)
print("BANNED", banned)
for (c, s), n in sorted(info.items()):
    print("INFO", c, s, n)
'

# C1 の読み手: argv[1] = deny.toml のパス。違反は `C1 <理由>` を出して終了コード 1、読めなければ 2。
CFG_PY='
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as fh:
        t = tomllib.load(fh)
except Exception:
    sys.exit(2)
bad = []
bans = t.get("bans")
deny = bans.get("deny") if isinstance(bans, dict) else None
rsa = [e for e in deny if isinstance(e, dict) and e.get("crate") == "rsa"] if isinstance(deny, list) else []
if len(rsa) != 1:
    bad.append("deny-entry")
elif not set(rsa[0]) <= {"crate", "reason"}:
    bad.append("deny-keys")
g = t.get("graph")
if not isinstance(g, dict) or g.get("all-features") is not True:
    bad.append("all-features")
elif set(g) != {"all-features"}:
    bad.append("graph-filter")
for b in bad:
    print("C1", b)
sys.exit(1 if bad else 0)
'

# 他の cargo と同時に動くと、cargo が標準エラーに出す待ちの通知（package cache のロック待ち）。結果の分類では無視する 1 種類だけ。
# 末尾までの完全一致（類似の文は無視しない）。再試行や -q では避けない（標準エラーの他の行は今までどおり判定に使う）。
LOCKWAIT_RE='^[[:space:]]*Blocking waiting for file lock on package cache$'

# shellcheck disable=SC2016
NOMATCH_MSG='error: package ID specification `rsa` did not match any packages'

# judge_bans <cargo-deny の終了コード> <stderr のファイル>: BANNED/INFO の行を出す。読めなければ 2。
judge_bans() {
  "${PY}" -I -c "${BANS_PY}" "$1" <"$2" 2>/dev/null
}

# 読み手: argv[1] = package 名、stdin = cargo metadata --no-deps の出力。完全一致が 1 件ならそのディレクトリ、それ以外は 2。
DIR_PY='
import json, os, sys
try:
    m = [p["manifest_path"] for p in json.load(sys.stdin)["packages"] if p["name"] == sys.argv[1]]
except Exception:
    sys.exit(2)
if len(m) != 1:
    sys.exit(2)
print(os.path.dirname(m[0]))
'

# pkg_dir <workspace の dir> <package 名>: member のディレクトリを出す。解決できなければ 2。
pkg_dir() {
  local meta
  meta="$(cd "$1" && cargo metadata --no-deps --locked --format-version 1 2>/dev/null)" || return 2
  printf '%s' "${meta}" | "${PY}" -I -c "${DIR_PY}" "$2" 2>/dev/null || return 2
}

# rb_check <根にする crate の dir> <errfile>: judge_bans の行を出す。0 合格 / 1 違反（banned か error が 1 件以上）/ 2 読めない。
rb_check() {
  local out b nl=$'\n' re
  run_bans "$1" "$2"
  out="$(judge_bans "${RC}" "$2")" || return 2
  b="$(printf '%s\n' "${out}" | sed -n 's/^BANNED //p')"
  case "${b}" in '' | *[!0-9]*) return 2 ;; esac
  printf '%s\n' "${out}"
  [ "${b}" -eq 0 ] || return 1
  # パイプで grep -q に流さない（先に終わると書き手が Broken pipe になり、pipefail で判定が化ける。#7537）。
  re="(^|${nl})INFO [^ ${nl}]* error "
  if [[ "${out}" =~ ${re} ]]; then return 1; fi
}

# classify_tree <終了コード> <stdout のファイル> <stderr のファイル>: HIT / ABSENT / NONE を出す。それ以外は 2。
classify_tree() {
  local rc="$1" out="$2" err="$3" n sz nonul
  # 標準エラーに NUL があると grep がバイナリ扱いにして行の判定が狂い得る。読み方を変えず、検査不能（2）に倒す。
  sz="$(wc -c <"${err}" 2>/dev/null)" || return 2
  nonul="$(tr -d '\000' <"${err}" 2>/dev/null | wc -c)" || return 2
  [ -n "${sz}" ] && [ "${sz}" = "${nonul}" ] || return 2
  if [ "${rc}" -eq 0 ]; then
    if [ -s "${out}" ]; then
      echo HIT
      return 0
    fi
    n="$(grep -v -e '^[[:space:]]*$' -e "${LOCKWAIT_RE}" -e '^To find dependencies that require' "${err}" 2>/dev/null | grep -cvx 'warning: nothing to print\.' || true)"
    if [ "${n}" = "0" ] && grep -qx 'warning: nothing to print\.' "${err}" 2>/dev/null; then
      echo ABSENT
      return 0
    fi
    return 2
  fi
  [ -s "${out}" ] && return 2
  # help: の行・空行・ロック待ちの行は無視する。残りは rsa についての一致なしの 1 種類だけ。
  n="$(grep -v -e '^[[:space:]]*$' -e "${LOCKWAIT_RE}" -e '^help:' "${err}" 2>/dev/null | grep -cvxF "${NOMATCH_MSG}" || true)"
  if [ "${n}" = "0" ] && grep -qxF "${NOMATCH_MSG}" "${err}" 2>/dev/null; then
    echo NONE
    return 0
  fi
  return 2
}

# run_tree_rsa <dir> <outfile> <errfile> [追加引数...]: 終了コードを RC に入れる。cargo が起動できなければ 2。
run_tree_rsa() {
  local dir="$1" out="$2" err="$3"
  shift 3
  RC=0
  (cd "${dir}" && cargo tree --locked -e normal,build --target all "$@" -i rsa) >"${out}" 2>"${err}" || RC=$?
  [ "${RC}" -lt 126 ] || return 2
}

# run_bans <dir> <errfile>: cargo-deny の bans を --format json で流す。終了コードを RC に入れる。
# cargo-deny 0.19.8 は JSON の診断を標準エラーに出し、標準出力は空（実測）。そのため標準エラーを読む。
run_bans() {
  RC=0
  (cd "$1" && cargo deny --locked --format json check --config "${ROOT_DIR}/deny.toml" --disable-fetch bans) >/dev/null 2>"$2" || RC=$?
}

# bexpect <id> <rc> <本文> <期待の終了コード> [期待の行...]: 合成の出力の判定が期待と違えば 1 で止める。
bexpect() {
  local id="$1" rc="$2" body="$3" want="$4" got grc=0
  shift 4
  printf '%s' "${body}" >"${WORK}/b.err"
  got="$(judge_bans "${rc}" "${WORK}/b.err")" || grc=$?
  if [ "${grc}" -ne "${want}" ] || { [ "${want}" -eq 0 ] && [ "${got}" != "$(printf '%s\n' "$@")" ]; }; then
    log "FAIL selftest ${id}: rc=${grc} (expected ${want})"
    exit 1
  fi
}

# cexpect <id> <TOML 本文> <期待の終了コード>
cexpect() {
  local grc=0
  printf '%s' "$2" >"${WORK}/c.toml"
  "${PY}" -I -c "${CFG_PY}" "${WORK}/c.toml" >/dev/null 2>&1 || grc=$?
  if [ "${grc}" -ne "$3" ]; then
    log "FAIL selftest $1: rc=${grc} (expected $3)"
    exit 1
  fi
}

# texpect <id> <終了コード> <stdout> <stderr> <期待: HIT|ABSENT|NONE|ERR>
texpect() {
  local grc=0 got
  printf '%s' "$3" >"${WORK}/t.out"
  printf '%s' "$4" >"${WORK}/t.err"
  got="$(classify_tree "$2" "${WORK}/t.out" "${WORK}/t.err")" || grc=$?
  [ "${grc}" -eq 0 ] || got=ERR
  if [ "${got}" != "$5" ]; then
    log "FAIL selftest $1: got ${got} (expected $5)"
    exit 1
  fi
}

# texpect_nul <id> <終了コード> <stderr の printf 書式（\0 で NUL を入れる）> <期待>: NUL を含む標準エラーの合成（bash の変数は NUL を持てないため書式で渡す）。
texpect_nul() {
  local grc=0 got
  : >"${WORK}/t.out"
  # shellcheck disable=SC2059
  printf "$3" >"${WORK}/t.err"
  got="$(classify_tree "$2" "${WORK}/t.out" "${WORK}/t.err")" || grc=$?
  [ "${grc}" -eq 0 ] || got=ERR
  if [ "${got}" != "$4" ]; then
    log "FAIL selftest $1: got ${got} (expected $4)"
    exit 1
  fi
}

# fixture <名> <app の Cargo.toml の追加本文>: 偽の rsa・rsa-x・mid を持つ app を作り、lockfile を生成する。
fixture() {
  local f="${WORK}/fx/$1"
  mkpkg "${f}/rsa" "rsa" ""
  mkpkg "${f}/rsa-x" "rsa-x" ""
  mkpkg "${f}/mid" "mid" $'[dependencies]\nrsa = { path = "../rsa", version = "0.1.0" }'
  mkpkg "${f}/app" "app" "$2"
  if ! (cd "${f}/app" && cargo generate-lockfile --offline) >/dev/null 2>&1; then
    log "error: cannot generate lockfile for fixture $1; cannot inspect"
    exit 2
  fi
}

# fexpect <名> <app の Cargo.toml の追加本文> <期待の banned の件数> <期待の T1: HIT|ABSENT|NONE>
fexpect() {
  local f="${WORK}/fx/$1/app" n got t grc=0
  fixture "$1" "$2"
  run_bans "${f}" "${WORK}/f.err"
  got="$(judge_bans "${RC}" "${WORK}/f.err")" || {
    log "FAIL selftest $1: bans output unreadable"
    exit 1
  }
  n="$(printf '%s\n' "${got}" | sed -n 's/^BANNED //p')"
  run_tree_rsa "${f}" "${WORK}/f.out" "${WORK}/f.tree" || {
    log "error: cargo tree could not run for fixture $1; cannot inspect"
    exit 2
  }
  t="$(classify_tree "${RC}" "${WORK}/f.out" "${WORK}/f.tree")" || grc=$?
  if [ "${grc}" -ne 0 ] || [ "${n}" != "$3" ] || [ "${t}" != "$4" ]; then
    log "FAIL selftest $1: banned=${n} tree=${t:-ERR} (expected banned=$3 tree=$4)"
    exit 1
  fi
}

selftest() {
  local r='rsa = { path = "../rsa", version = "0.1.0" }'
  if ! mkdir -p "${WORK}/fx" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi
  # F: 偽 crate（実物の deny.toml を使う）
  fexpect F1 $'[dependencies]\n'"${r}" 1 HIT
  fexpect F2 $'[dependencies]\nmid = { path = "../mid", version = "0.1.0" }' 1 HIT
  fexpect F3 $'[dependencies]\nr = { package = "rsa", path = "../rsa", version = "0.1.0" }' 1 HIT
  fexpect F4 $'[dev-dependencies]\n'"${r}" 1 ABSENT
  fexpect F5 $'[dependencies]\nrsa = { path = "../rsa", version = "0.1.0", optional = true }' 1 NONE
  fexpect F6 "" 0 NONE
  fexpect F7 $'[dependencies]\nrsa-x = { path = "../rsa-x", version = "0.1.0" }' 0 NONE

  # C: deny.toml の形
  local ok=$'[graph]\nall-features = true\n[bans]\ndeny = [{ crate = "rsa", reason = "x" }]\n'
  cexpect C1ok "${ok}" 0
  cexpect C1a $'[graph]\nall-features = true\n[bans]\ndeny = []\n' 1
  cexpect C1b $'[graph]\nall-features = true\n[bans]\ndeny = [{ crate = "rsa", reason = "x", wrappers = ["jsonwebtoken"] }]\n' 1
  cexpect C1c $'[graph]\nall-features = true\n[bans]\ndeny = [{ crate = "rsa@0.9", reason = "x" }]\n' 1
  cexpect C1d $'[graph]\nall-features = true\nexclude = ["rsa"]\n[bans]\ndeny = [{ crate = "rsa", reason = "x" }]\n' 1
  cexpect C1e $'[bans]\ndeny = [{ crate = "rsa", reason = "x" }]\n' 1
  cexpect C1f $'[graph]\nall-features = true\n[bans]\ndeny = [{ crate = "rsa" }, { crate = "rsa" }]\n' 1
  cexpect C1g $'[graph\n' 2

  # T: cargo tree の出力の分類（合成）
  local nm="${NOMATCH_MSG}"
  texpect T1a 0 $'rsa v0.1.0\n' "" HIT
  texpect T1b 0 "" $'warning: nothing to print.\n\nTo find dependencies that require specific target platforms, try x\n' ABSENT
  texpect T1b2 0 "" $'warning: nothing to print.\nerror: other\n' ERR
  texpect T1c 101 "" "${nm}"$'\n\nhelp: a package with a similar name exists: `psl`\n' NONE
  texpect T1d 101 "" $'error: package ID specification `serde` did not match any packages\n' ERR
  texpect T1e 101 "" $'error: failed to parse lock file\n' ERR
  texpect T1f 101 "" "${nm}"$'\nerror: failed to get `x`\n' ERR
  texpect T1g 0 "" "" ERR
  # 一致なしの文と木の出力が同時にある（標準出力が空でない失敗）は検査不能
  texpect T1h 101 $'rsa v0.1.0\n' "${nm}"$'\n' ERR
  # NUL を含む標準エラーは検査不能（他が合格する本文に NUL の行を足す）
  texpect_nul T1i 101 "${nm}"'\n\0x\n' ERR
  texpect_nul T1j 101 "${nm}"'\n\0\n' ERR
  texpect_nul T1k 101 '\0'"${nm}"'\n' ERR
  texpect_nul T1l 0 'warning: nothing to print.\n\0x\n' ERR
  texpect_nul T1m 0 'warning: nothing to print.\n' ABSENT
  texpect_nul T1n 101 "${nm}"'\n' NONE
  # T2: 他の cargo とのロック待ちの行（LOCKWAIT_RE が無視する 1 種類だけ。ERR の各行は他が合格する本文と組んで、類似の行だけが ERR の理由になる）
  local lw=$'    Blocking waiting for file lock on package cache\n'
  texpect T2a 101 "" "${lw}${nm}"$'\n\nhelp: a package with a similar name exists: `psl`\n' NONE
  texpect T2b 0 "" "${lw}"$'warning: nothing to print.\n\nTo find dependencies that require specific target platforms, try x\n' ABSENT
  texpect T2c 0 $'rsa v0.1.0\n' "${lw}" HIT
  texpect T2d 101 "" "${lw}"$'error: failed to parse lock file\n' ERR
  texpect T2e 0 "" "${lw}"$'warning: nothing to print.\nerror: other\n' ERR
  texpect T2f 0 "" "${lw}" ERR
  texpect T2g 101 "" "${lw}" ERR
  texpect T2h 101 "" "${lw}${lw}${nm}"$'\n' NONE
  texpect T2i 101 "" $'    Blocking waiting for file lock on package cache x\n'"${nm}"$'\n' ERR
  texpect T2j 0 "" $'    Blocking waiting for file lock on package cache x\nwarning: nothing to print.\n' ERR
  texpect T2k 101 "" $'    Blocking waiting for file lock on package cache.\n'"${nm}"$'\n' ERR
  texpect T2l 101 "" $'    Blocking waiting for file lock on the package cache\n'"${nm}"$'\n' ERR
  texpect T2m 0 "" $'x Blocking waiting for file lock on package cache\nwarning: nothing to print.\n' ERR

  # B: cargo-deny の出力の読み（合成）
  local s='{"fields":{"bans":{"errors":0,"helps":0,"notes":0,"warnings":0}},"type":"summary"}'$'\n'
  local bn='{"fields":{"code":"banned","graphs":[{"Krate":{"name":"rsa","version":"0.1.0"}}],"message":"crate \u0027rsa = 0.1.0\u0027 is explicitly banned","severity":"error"},"type":"diagnostic"}'$'\n'
  local sb='{"fields":{"bans":{"errors":1,"helps":0,"notes":0,"warnings":0}},"type":"summary"}'$'\n'
  bexpect B1a 0 "${s}" 0 "BANNED 0"
  bexpect B1b 2 "${bn}${sb}" 0 "BANNED 1" "INFO banned error 1"
  bexpect B1c 2 "${bn}" 2
  bexpect B1d 0 "${bn}${sb}" 2
  bexpect B1e 0 "" 2
  bexpect B1f 0 $'not json\n'"${s}" 2
  bexpect B1g 0 $'{"fields":{"level":"WARN","message":"falling back to default config"},"type":"log"}\n'"${s}" 2
  bexpect B1h 1 "${s}" 2
  bexpect B1i 0 "${s}${s}" 2

  log "selftest ok (F1-F7, C1, T1, T2, B1)"
}

# rb_fixture <id> <RP の Cargo.toml の追加本文> <other の追加本文>: 偽 workspace（RP と other）を ws に作る。偽の rsa・mid は workspace の外。失敗は 2。
# shellcheck disable=SC2031 # RP_PKGS を書き換えるのは rp_selftest の部分シェルだけ。
rb_fixture() {
  local f="${WORK}/rbfx/$1" rp="${RP_PKGS[0]}"
  mkpkg "${f}/rsa" "rsa" ""
  mkpkg "${f}/mid" "mid" $'[dependencies]\nrsa = { path = "../rsa", version = "0.1.0" }'
  rp_mkws "${f}/ws" "${rp}" other
  if ! printf '[workspace]\nmembers = ["%s", "other"]\nresolver = "3"\n' "${rp}" 2>/dev/null >"${f}/ws/Cargo.toml" ||
    ! printf '%s\n' "$2" 2>/dev/null >>"${f}/ws/${rp}/Cargo.toml" ||
    ! printf '%s\n' "$3" 2>/dev/null >>"${f}/ws/other/Cargo.toml" ||
    ! (cd "${f}/ws" && cargo generate-lockfile --offline) >/dev/null 2>&1; then
    log "error: cannot write fixture for $1; cannot inspect"
    exit 2
  fi
}

# rb_expect <id> <根の dir> <期待の終了コード> <期待の banned の件数> [期待の行]
rb_expect() {
  local got rc=0 nl=$'\n' miss=0
  got="$(rb_check "$2" "${WORK}/rb.err")" || rc=$?
  # パイプで grep -q に流さない（先に終わると書き手が Broken pipe になり、pipefail で判定が化ける。#7537）。
  case "${nl}${got}${nl}" in *"${nl}BANNED $4${nl}"*) ;; *) miss=1 ;; esac
  if [ -n "${5-}" ]; then
    case "${nl}${got}${nl}" in *"${nl}$5${nl}"*) ;; *) miss=1 ;; esac
  fi
  if [ "${rc}" -ne "$3" ] || [ "${miss}" -ne 0 ]; then
    log "FAIL selftest $1: rc=${rc} (expected rc=$3 banned=$4)"
    exit 1
  fi
}

# RB の自己試験: 範囲が RP だけであること（RB1）・rsa の検出（RB2-RB4）・banned 以外の error の検出（RB5）・解決の失敗（RB6）。
# shellcheck disable=SC2031 # RP_PKGS を書き換えるのは rp_selftest の部分シェルだけ。
rb_selftest() {
  local rp="${RP_PKGS[0]}" f="${WORK}/rbfx" r='rsa = { path = "../../rsa", version = "0.1.0" }' d rc=0
  rb_fixture RB1 "" $'[dependencies]\n'"${r}"
  d="$(pkg_dir "${f}/RB1/ws" "${rp}")" || { log "FAIL selftest RB1: package dir not resolved"; exit 1; }
  rb_expect RB1 "${d}" 0 0
  rb_expect RB1ws "${f}/RB1/ws" 1 1
  rb_fixture RB2 $'[dependencies]\n'"${r}" ""
  rb_expect RB2 "${f}/RB2/ws/${rp}" 1 1
  rb_fixture RB3 $'[dependencies]\nmid = { path = "../../mid", version = "0.1.0" }' ""
  rb_expect RB3 "${f}/RB3/ws/${rp}" 1 1
  rb_fixture RB4 $'[dependencies]\nrsa = { path = "../../rsa", version = "0.1.0", optional = true }' ""
  rb_expect RB4 "${f}/RB4/ws/${rp}" 1 1
  rb_fixture RB5 $'[dependencies]\nother = { path = "../other" }' ""
  rb_expect RB5 "${f}/RB5/ws/${rp}" 1 0 "INFO wildcard error 1"
  pkg_dir "${f}/RB1/ws" no-such-crate >/dev/null || rc=$?
  if [ "${rc}" -ne 2 ]; then
    log "FAIL selftest RB6: rc=${rc} (expected 2)"
    exit 1
  fi
  log "selftest ok (RB1-RB6)"
}

cleanup() { chmod -R u+rwx "${WORK}" 2>/dev/null || true; rm -rf "${WORK}" 2>/dev/null || true; }

# lock_count <Cargo.lock>: package `rsa` の件数（参考。有効にならない optional の依存が残り得るため合否に入れない）。
lock_count() {
  if [ -r "$1" ]; then grep -c '^name = "rsa"$' "$1" || true; else echo "n/a"; fi
}

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo cargo-deny mktemp mkdir rm grep sed sort dirname basename python3 chmod awk; do
    require_cmd "${c}" || exit 2
  done
  if ! python3 -I -c 'import tomllib' >/dev/null 2>&1; then
    log "error: python3 with tomllib (3.11+) required; cannot inspect"
    exit 2
  fi
  resolve_python
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/rsa-absent.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  local bad=0 unfit=0 rc brc b_out b_banned b_info t_cls nerr
  # C1
  rc=0
  b_out="$("${PY}" -I -c "${CFG_PY}" "${ROOT_DIR}/deny.toml" 2>/dev/null)" || rc=$?
  if [ "${rc}" -eq 1 ]; then
    printf '%s\n' "${b_out}" | while read -r rule why; do log "violation: ${rule} ${why}"; done
    bad=1
  elif [ "${rc}" -ne 0 ]; then
    log "error: cannot read deny.toml; cannot inspect"
    exit 2
  else
    log "C1 deny.toml shape: ok"
  fi
  selftest
  rp_selftest
  rb_selftest
  check_member_classification
  build_feature_args "${PROD_FEATURES:-}"
  check_rp_scope

  # B1
  run_bans "${ROOT_DIR}" "${WORK}/b.real"
  brc="${RC}"
  rc=0
  b_out="$(judge_bans "${brc}" "${WORK}/b.real")" || rc=$?
  b_banned=""
  if [ "${rc}" -ne 0 ]; then
    log "error: cannot read cargo-deny bans output (exit ${brc}); cannot inspect"
    unfit=1
  else
    b_banned="$(printf '%s\n' "${b_out}" | sed -n 's/^BANNED //p')"
    b_info="$(printf '%s\n' "${b_out}" | sed -n 's/^INFO //p')"
    log "B1 banned rsa: ${b_banned}"
    printf '%s\n' "${b_info}" | while read -r code sev n; do
      if [ -n "${code}" ]; then
        log "info (not gated): bans ${code} ${sev} ${n}"
      fi
    done
    case "${b_banned}" in
      '' | *[!0-9]*)
        log "error: cannot read banned count from cargo-deny bans output; cannot inspect"
        unfit=1
        b_banned=0
        ;;
    esac
    if [ "${b_banned}" -ne 0 ]; then
      log "violation: B1 rsa is banned in the dependency graph (${b_banned})"
      bad=1
    fi
  fi
  # RB
  local p d n_err
  # shellcheck disable=SC2031
  for p in "${RP_PKGS[@]}"; do
    if ! d="$(pkg_dir "${ROOT_DIR}" "${p}")"; then
      log "error: cannot resolve RP crate directory (${p}); cannot inspect"
      unfit=1
      continue
    fi
    rc=0
    b_out="$(rb_check "${d}" "${WORK}/rb.real")" || rc=$?
    if [ "${rc}" -ne 0 ] && [ "${rc}" -ne 1 ]; then
      log "error: cannot read cargo-deny bans output for ${p}; cannot inspect"
      unfit=1
      continue
    fi
    n_err="$(printf '%s\n' "${b_out}" | awk '$1 == "INFO" && $3 == "error" { n += $4 } END { print n + 0 }')"
    log "RB ${p} bans errors: ${n_err}"
    if [ "${rc}" -eq 1 ]; then
      printf '%s\n' "${b_out}" | while read -r kind code sev n; do
        if [ "${kind}" = BANNED ] && [ "${code}" -ne 0 ]; then
          log "violation: RB ${p} rsa is banned (${code})"
        elif [ "${sev}" = error ]; then
          log "violation: RB ${p} bans ${code} error ${n}"
        fi
      done
      bad=1
    fi
  done
  # T1
  t_cls=""
  if run_tree_rsa "${ROOT_DIR}" "${WORK}/t.real" "${WORK}/t.realerr" --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"}; then
    rc=0
    t_cls="$(classify_tree "${RC}" "${WORK}/t.real" "${WORK}/t.realerr")" || rc=$?
    if [ "${rc}" -ne 0 ]; then
      log "error: cannot classify cargo tree result (exit ${RC}); cannot inspect"
      unfit=1
    else
      log "T1 production tree: ${t_cls}"
      if [ "${t_cls}" = HIT ]; then
        nerr="$(grep -c . "${WORK}/t.real" || true)"
        log "violation: T1 rsa is in the production tree (${nerr} lines)"
        bad=1
      fi
    fi
  else
    log "error: cargo tree could not run; cannot inspect"
    unfit=1
  fi
  log "info (not gated): Cargo.lock rsa packages: $(lock_count "${ROOT_DIR}/Cargo.lock"), fuzz lock: $(lock_count "${ROOT_DIR}/crates/trial-deps/fuzz/Cargo.lock")"

  if [ "${bad}" -ne 0 ]; then
    log "FAIL: rsa is not absent or an RP crate has bans errors (DPOL-18, DPOL-21)"
    exit 1
  fi
  if [ "${unfit}" -ne 0 ]; then
    exit 2
  fi
  if [[ "${b_info}" == *' error '* ]]; then
    log "ok: rsa is absent in bans and production tree; other bans errors remain, so DPOL-18 is not satisfied"
  else
    log "ok: rsa is absent in bans and production tree"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
