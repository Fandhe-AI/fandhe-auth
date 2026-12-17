#!/usr/bin/env bash
# 基準の rev との公開 API の差分を検査する（TASK-717 (2/8)・LIB-8）。
# 主は cargo-semver-checks（破壊的変更の合否を決める）。base と版が同じ crate は --release-type minor、版を上げた crate だけ --release-type を付けず上げ幅から判定する（D-2026-12-17-2・D-2026-12-17-3）。
# 走った検査が 0 件の結果は、版を major に上げた crate（道具の表示が "major change"）のときだけ合格にし、それ以外は検査不能（2）にする（空振りを合格にしない。D-2026-12-17-3 の (4)(a)）。補完は cargo-public-api の署名一覧で、同じ経路の公開関数の署名の文字列が変わったものを数えるだけにする。
# 補完は互換か破壊的かを判定しない（互換の規則を文字列で足さない）。道具では決められないので、人が確かめる（終了コード 3）。
# 補完の理由: 主は引数の型の変更を見逃す版がある（B2）。経路ごと無い項目は数えない（主の担当）。
# 基準は環境変数 API_BASELINE_REV で明示する。既定値は置かない。比較の相手は base（D-2026-12-17-2。CI は merge commit の第 1 親を渡す）。
# 対象は本体の 4 crate。基準の木に無い crate は「基準なし」として比較から外し、数を出す。実際に比べた数が足りなければ 2。
# major を許す・対象を減らす引数や環境変数は作らない（DPOL-30〜32 の向き）。major を通すのは Cargo.toml の版を上げたとき（X.Y.Z の数字だけで、base より大きい）だけ。
# 実行のたびに自己試験（workspace 外の見本 crate での陰性・陽性対照）を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 道具の版は出すだけで止めない（版は人が確定する）。基準の木・target は mktemp の下だけに置き、作業ツリーを変えない。
# 出力は crate 名・道具名・件数・lint 名・判定と、変わった公開関数の経路・旧新の署名だけ（生の出力・絶対パスは出さない）。
# CI では API_DIFF_SEMVER_ONLY=1 で cargo-semver-checks だけを流す（cargo-public-api と nightly は CI に載せない。利用者の決定 2026-12-14）。
# cargo-public-api の補完（署名の変化の人の確認）はローカルで人が確かめる補助のまま残す。API_DIFF_SEMVER_ONLY=1 のときは補完を流さず、終了コード 3 は出ない（署名の変化は検査されない。0 は「semver-checks が破壊的変更を検出しなかった」だけを指す）。
# 値は 1 だけを受け付け（ほかは 2）、GITHUB_ACTIONS=true のときだけ有効（ほかは 2。ローカルでは補完を省けない）。道具を減らす口はこの 1 つだけで、major を許す・crate を減らす口ではない。
# 終了コード: 0 破壊的変更も未判定の署名の変化も無い / 1 cargo-semver-checks が破壊的と判定、または自己試験の異常（3 と重なれば 1）/ 2 検査不能（fail-closed）/ 3 semver-checks は検出しないが公開関数の署名が変わっていて、互換かどうかを人が確かめる（非 0 なので make は止まる）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
# lib.sh は git rev-parse を使うので、その前に git の有無を確かめる（無ければ 2）。
command -v git >/dev/null 2>&1 || { echo "error: required command not found on PATH: git (run \`make doctor\` for details)" >&2; exit 2; }
source "${DIR}/lib.sh"
cd "${ROOT_DIR}"
export LC_ALL=C

reject_args "check-api-diff.sh" "$@"

TARGET_PKGS=(
  fandhe-auth-core
  fandhe-auth-secret
  fandhe-auth-db-tests
  fandhe-auth-client
)

TMP=""
ACTIVE_REPO=""
ACTIVE_WT=""
cleanup() {
  if [ -n "${ACTIVE_WT}" ] && [ -n "${ACTIVE_REPO}" ]; then
    git -C "${ACTIVE_REPO}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
    git -C "${ACTIVE_REPO}" worktree prune >/dev/null 2>&1 || true
  fi
  if [ -n "${TMP}" ]; then
    rm -rf "${TMP}"
  fi
}
trap cleanup EXIT

die2() {
  echo "error: $*" >&2
  exit 2
}

require_cmd git || exit 2
require_cmd cargo || exit 2
require_cmd cargo-semver-checks || exit 2
SEMVER_ONLY=0
case "${API_DIFF_SEMVER_ONLY-}" in
  "") ;;
  1) SEMVER_ONLY=1 ;;
  *) die2 "API_DIFF_SEMVER_ONLY must be unset or 1" ;;
esac
# 補完を省く口は CI（GITHUB_ACTIONS=true）だけで開く。ローカルの make api-diff は常に補完まで流す。
if [ "${SEMVER_ONLY}" -eq 1 ] && [ "${GITHUB_ACTIONS-}" != "true" ]; then
  die2 "API_DIFF_SEMVER_ONLY=1 is accepted only in CI (GITHUB_ACTIONS=true); run make api-diff without it locally"
fi
if [ "${SEMVER_ONLY}" -eq 0 ]; then
  require_cmd cargo-public-api || exit 2
fi
require_cmd sort || exit 2

REV_IN="${API_BASELINE_REV:-}"
if [ -z "${REV_IN}" ]; then
  echo "usage: API_BASELINE_REV=<rev> scripts/check-api-diff.sh (基準の rev を明示する。既定値は無い)" >&2
  exit 2
fi
case "${REV_IN}" in
  -*) die2 "API_BASELINE_REV must not start with '-'" ;;
esac
BASE_SHA="$(git rev-parse --verify --end-of-options "${REV_IN}^{commit}" 2>/dev/null)" || die2 "API_BASELINE_REV does not resolve to a commit"

TMP="$(mktemp -d)"
export CARGO_TARGET_DIR="${TMP}/target"
# 版は変数で受け、失敗は 2 にする。先頭行は head を使わず取り出す（SIGPIPE で中断させない）。
# 結果は VER_LINE へ置く（コマンド置換の中で die2 しても親が止まらないため）。
VER_LINE=""
ver_line() {
  local v
  v="$("$@" --version 2>/dev/null)" || die2 "cannot run: $1 $2"
  v="${v%%$'\n'*}"
  VER_LINE="$(printf '%s' "${v}" | tr -cd "[:alnum:]. -")"
}
ver_line cargo semver-checks
log "${VER_LINE}"
if [ "${SEMVER_ONLY}" -eq 0 ]; then
  ver_line cargo public-api
  log "${VER_LINE}"
else
  log "API_DIFF_SEMVER_ONLY=1: cargo-public-api is not run (signature changes are not checked; verify locally with make api-diff)"
fi

# sig_list <base一覧> <今の一覧>: 同じ経路（最初の '(' の前まで。ジェネリクスの <...> は除く）の公開関数で、署名の文字列が違うものを「経路<TAB>旧<TAB>新（複数なら ' | ' 区切り）」で 1 行ずつ出す。
# 互換かどうかは判定しない（人が確かめる）。表記の正規化は const・unsafe の修飾子の除去だけ（C1・C2。async の付け外しは違いに数える）。
# 経路ごと無い行は数えない（主の担当）。基準の署名と同じ行が今の一覧に 1 つでもあれば数えない。
sig_list() {
  awk '
    function norm(l) { gsub(/^pub (const |unsafe )+/, "pub ", l); return l }
    function key(l, i, h) {
      sub(/^pub async fn /, "pub fn ", l); i = index(l, "("); h = i ? substr(l, 1, i - 1) : l
      while (h ~ /<[^<>]*>/) gsub(/<[^<>]*>/, "", h)
      return h
    }
    FNR == NR { if ($0 ~ /^pub (const |unsafe |async )*fn /) { n = norm($0); cur[n] = 1; k = key(n); cl[k] = (k in cl) ? cl[k] " | " n : n } next }
    $0 ~ /^pub (const |unsafe |async )*fn / {
      n = norm($0); k = key(n)
      if ((k in cl) && !(n in cur)) print k "\t" n "\t" cl[k]
    }
  ' "$2" "$1"
}
# sig_changed <base一覧> <今の一覧>: 上の行数を出す。
sig_changed() {
  sig_list "$1" "$2" | awk 'END { print NR }'
}

# api_check <repo> <sha> <pkg>...: repo の作業ツリーを sha の木と比べる。結果はグローバルへ置く。
#   R_SEMVER / R_PUBAPI: 0 合格・1 破壊的変更・2 道具の誤り。 R_COMPARED: semver-checks が比べた数。
#   R_SKIPPED: 基準なしで外した数。 R_RULES: 当たった lint 名（空白区切り）。 R_SIGCHG: 同じ経路で署名が変わった公開関数の数（補完）。
R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_SIGCHG=0 R_NOTRAISED=0
# semver_class <rc> <req> <checks> <mode> <label>: 1 回の cargo-semver-checks の結果を 0 合格・1 破壊的・2 検査不能に分ける。
#   req は出力に "semver requires new" があれば 1。checks は走った検査の数（空は読めない）。mode は minor（版が同じ）か bump（版を上げた）。
#   走った検査が 0 件で合格にするのは、mode=bump かつ label が "major change" のときだけ（D-2026-12-17-3 の (4)(a)）。
# ver_raised <base の版> <今の版>: 両方が X.Y.Z（数字だけ）で、今の版が base より大きければ 1、ほかは 0（下げた・同じ・pre-release・build metadata・読めない形）。
ver_raised() {
  local a="$1" b="$2" a1 a2 a3 b1 b2 b3
  case "${a}" in *[!0-9.]* | "" | .* | *. | *..*) echo 0; return 0 ;; esac
  case "${b}" in *[!0-9.]* | "" | .* | *. | *..*) echo 0; return 0 ;; esac
  IFS=. read -r a1 a2 a3 <<EOT
${a}
EOT
  IFS=. read -r b1 b2 b3 <<EOT
${b}
EOT
  case "${a3}${b3}" in *.*) echo 0; return 0 ;; esac
  if [ -z "${a3}" ] || [ -z "${b3}" ]; then echo 0; return 0; fi
  if [ "$((10#${b1}))" -ne "$((10#${a1}))" ]; then
    [ "$((10#${b1}))" -gt "$((10#${a1}))" ] && echo 1 || echo 0
  elif [ "$((10#${b2}))" -ne "$((10#${a2}))" ]; then
    [ "$((10#${b2}))" -gt "$((10#${a2}))" ] && echo 1 || echo 0
  elif [ "$((10#${b3}))" -gt "$((10#${a3}))" ]; then
    echo 1
  else
    echo 0
  fi
}
semver_class() {
  local rc="$1" req="$2" checks="$3" mode="$4" label="$5"
  if [ "${rc}" -ne 0 ]; then
    if [ "${req}" -eq 1 ]; then echo 1; else echo 2; fi
    return 0
  fi
  case "${checks}" in
    "" | *[!0-9]*) echo 2; return 0 ;;
  esac
  if [ "${checks}" -gt 0 ]; then
    echo 0
  elif [ "${mode}" = "bump" ] && [ "${label}" = "major change" ]; then
    echo 0
  else
    echo 2
  fi
}
api_check() {
  local repo="$1" sha="$2" pkg d out rc n mode vers label checks req cls
  shift 2
  R_SEMVER=0 R_PUBAPI=0 R_COMPARED=0 R_SKIPPED=0 R_RULES="" R_SIGCHG=0 R_NOTRAISED=0
  : >"${TMP}/sigdetail.txt"
  local work
  work="$(mktemp -d "${TMP}/w.XXXXXX")"
  ACTIVE_REPO="${repo}"
  ACTIVE_WT="${work}/base"
  git -C "${repo}" worktree add --detach "${ACTIVE_WT}" "${sha}" >/dev/null 2>&1 || { R_SEMVER=2; R_PUBAPI=2; return 0; }
  for pkg in "$@"; do
    d="crates/${pkg#fandhe-auth-}"
    if ! git -C "${repo}" cat-file -e "${sha}:${d}/Cargo.toml" 2>/dev/null; then
      R_SKIPPED=$((R_SKIPPED + 1))
      continue
    fi
    # 主: cargo-semver-checks。まず --release-type minor で流し、表示された版（base -> 今）が同じならその結果を使う。
    # 版を上げていれば、--release-type を付けずに流し直し、上げ幅から判定させる（D-2026-12-17-3 の (3)(a)）。
    out="${work}/semver.txt"
    mode="minor"
    rc=0
    (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}" --release-type minor) >"${out}" 2>&1 || rc=$?
    n="$(grep -c '^ *Checking ' "${out}" || true)"
    vers="$(sed -n 's/^ *Checking [^ ]* v\([^ ]*\) -> v\([^ ]*\) (.*/\1 \2/p' "${out}")"
    if [ "${n}" -ne 1 ] || [ -z "${vers}" ]; then
      R_SEMVER=2
      continue
    fi
    if [ "${vers% *}" != "${vers#* }" ]; then
      # 版を上げたときだけ上げ幅で判定する。下げた・pre-release／build metadata を含む・形が読めないときは 2（D-2026-12-17-3 の「上げたら」）。
      if [ "$(ver_raised "${vers% *}" "${vers#* }")" != "1" ]; then
        log "${pkg}: v${vers% *} -> v${vers#* } is not a plain version raise (cannot inspect)"
        R_NOTRAISED=$((R_NOTRAISED + 1))
        R_SEMVER=2
        continue
      fi
      mode="bump"
      rc=0
      (cd "${repo}" && cargo semver-checks -p "${pkg}" --baseline-rev "${sha}") >"${out}" 2>&1 || rc=$?
      n="$(grep -c '^ *Checking ' "${out}" || true)"
      if [ "${n}" -ne 1 ]; then
        R_SEMVER=2
        continue
      fi
    fi
    R_COMPARED=$((R_COMPARED + 1))
    label="$(sed -n 's/^ *Checking .*(\(.*\))$/\1/p' "${out}")"
    checks="$(sed -n 's/^ *Checked \[[^]]*\] *\([0-9][0-9]*\) checks:.*/\1/p' "${out}")"
    req=0
    if grep -q 'semver requires new' "${out}"; then req=1; fi
    cls="$(semver_class "${rc}" "${req}" "${checks}" "${mode}" "${label}")"
    log "${pkg}: v${vers% *} -> v${vers#* } mode=${mode} (${label}) checks=${checks:-unknown} result=${cls}"
    case "${cls}" in
      0) ;;
      1)
        [ "${R_SEMVER}" -eq 2 ] || R_SEMVER=1
        R_RULES="${R_RULES} $(sed -n 's/^--- failure \([a-z_0-9]*\):.*/\1/p' "${out}" | sort -u | tr '\n' ' ')"
        ;;
      *) R_SEMVER=2 ;;
    esac
    # 補完: cargo-public-api。同じ経路の公開関数で、署名の文字列が違うものを数える（互換かどうかは判定しない。B2）。
    # 行が消えただけ（経路ごと無い）は主が見るので数えない。道具が動かない・出力が空のときは 2（fail-closed）。
    if [ "${SEMVER_ONLY}" -eq 1 ]; then
      continue
    fi
    if (cd "${ACTIVE_WT}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/base.txt" \
      && (cd "${repo}" && cargo public-api -sss -p "${pkg}") 2>/dev/null | sort >"${work}/cur.txt" \
      && [ -s "${work}/base.txt" ] && [ -s "${work}/cur.txt" ]; then
      sig_list "${work}/base.txt" "${work}/cur.txt" >"${work}/sig.txt"
      n="$(awk 'END { print NR }' "${work}/sig.txt")"
      awk -F '\t' -v p="${pkg}" '{ print p ": " $1 "\n    old: " $2 "\n    new: " $3 }' "${work}/sig.txt" >>"${TMP}/sigdetail.txt"
      R_SIGCHG=$((R_SIGCHG + n))
      if [ "${n}" -gt 0 ]; then
        [ "${R_PUBAPI}" -eq 2 ] || R_PUBAPI=1
        R_RULES="${R_RULES} signature_changed"
      fi
    else
      R_PUBAPI=2
    fi
  done
  git -C "${repo}" worktree remove --force "${ACTIVE_WT}" >/dev/null 2>&1 || true
  git -C "${repo}" worktree prune >/dev/null 2>&1 || true
  ACTIVE_WT=""
  ACTIVE_REPO=""
  rm -rf "${work}"
}

verdict() {
  if [ "${R_SEMVER}" -eq 2 ] || [ "${R_PUBAPI}" -eq 2 ]; then
    echo 2
  elif [ "${R_SEMVER}" -eq 1 ]; then
    echo 1
  elif [ "${R_PUBAPI}" -eq 1 ]; then
    echo 3
  else
    echo 0
  fi
}

# 自己試験の見本（version 1.0.0 の workspace 外の crate）。ケースごとに src/lib.rs を作り直す。
fixture_src() {
  local cfn="" ufn="unsafe " keep="a: u32" gone="pub fn gone() {}" tmeth="" evar="A, B" nvar="A" extra=""
  case "$1" in
    base) ;;
    A1) extra="pub fn added() {}" ;;
    A2) tmeth="fn d(&self) {}" ;;
    A3) nvar="A, B" ;;
    B1) tmeth="fn req(&self);" ;;
    B2) keep="a: u64" ;;
    B3) gone="" ;;
    B4) evar="A, B, C" ;;
    B5) keep="a: u64"; gone="" ;;
    C1) cfn="const " ;;
    C2) ufn="" ;;
    *) die2 "unknown fixture case" ;;
  esac
  printf 'pub %sfn keep(%s) -> u32 { 0 }\npub %sfn soon(a: u32) -> u32 { a }\n%s\npub trait T { fn m(&self); %s }\npub enum E { %s }\n#[non_exhaustive]\npub enum N { %s }\npub struct S;\n%s\n' \
    "${cfn}" "${keep}" "${ufn}" "${gone}" "${tmeth}" "${evar}" "${nvar}" "${extra}"
}

# B2（引数の型の変更）は、主が見逃す版では 3（補完の署名比較で人の確認）、検知する版では 1。期待は "S"（semver の結果から決める。下の expect_for）で、
# 補完が署名の変化を 1 件以上と数えることを必ず確かめる（SIG_CASES）。B5 は B2 と B3 が重なるので 1（B3 は主が必ず検知する）。C1・C2（const 化・unsafe を外す）は互換で 0。
SELF_CASES="A1:0 A2:0 A3:0 B1:1 B2:S B3:1 B4:1 B5:1 C1:0 C2:0"
SIG_CASES=" B2 B5 "
# expect_for <期待>: S は semver=1 なら 1、semver=0 なら 3。ほかの値はそのまま。
expect_for() {
  if [ "$1" = "S" ]; then
    if [ "${R_SEMVER}" -eq 1 ]; then echo 1; elif [ "${SEMVER_ONLY}" -eq 1 ]; then echo 0; else echo 3; fi
  else
    echo "$1"
  fi
}
# verdict の割り当ての単体試験（道具を使わない）: semver・public-api の結果から 0・1・2・3 が決まる。
verdict_unit_test() {
  local c got exp
  # semver public-api 期待
  for c in "0 0 0" "0 1 3" "1 0 1" "1 1 1" "2 0 2" "0 2 2" "1 2 2" "2 1 2"; do
    read -r R_SEMVER R_PUBAPI exp <<EOT
${c}
EOT
    got="$(verdict)"
    [ "${got}" = "${exp}" ] || { echo "error: verdict unit test mismatch: ${c} got ${got}" >&2; exit 1; }
  done
  # B2 の期待: semver=1 なら 1、semver=0 なら 3。
  R_SEMVER=1 R_PUBAPI=1
  [ "$(expect_for S)" = "1" ] || { echo "error: expect_for S (semver=1)" >&2; exit 1; }
  # semver=0 の期待は、補完を流すなら 3、semver-only なら 0（署名の変化は検査されない）。
  R_SEMVER=0 R_PUBAPI=1
  if [ "${SEMVER_ONLY}" -eq 1 ]; then
    [ "$(expect_for S)" = "0" ] || { echo "error: expect_for S (semver-only)" >&2; exit 1; }
  else
    [ "$(expect_for S)" = "3" ] || { echo "error: expect_for S (semver=0)" >&2; exit 1; }
  fi
  R_SEMVER=0 R_PUBAPI=0 R_SIGCHG=0
  # semver_class: 走った検査が 0 件は、版を major に上げたときだけ合格。ほかの 0 件・読めない数は 2（空振りを合格にしない）。
  for c in "0|0|5|minor|assume minor change|0" "100|1|208|minor|assume minor change|1" "100|0|208|minor|assume minor change|2" \
    "0|0|0|minor|assume minor change|2" "0|0|0|minor|no change; assume major|2" "0|0|0|bump|minor change|2" \
    "0|0|0|bump|major change|0" "0|0||bump|major change|2" "0|0|x|minor|assume minor change|2" "100|1|208|bump|minor change|1"; do
    IFS='|' read -r a1 a2 a3 a4 a5 exp <<EOT
${c}
EOT
    [ "$(semver_class "${a1}" "${a2}" "${a3}" "${a4}" "${a5}")" = "${exp}" ] || { echo "error: semver_class unit test mismatch: ${c}" >&2; exit 1; }
  done
  # ver_raised: 上げたときだけ 1。下げた・同じ・pre-release・build metadata・読めない形は 0。
  for c in "0.0.0|0.0.1|1" "0.1.0|0.2.0|1" "1.0.0|2.0.0|1" "1.9.0|1.10.0|1" "1.0.0|1.0.0|0" "2.0.0|1.0.0|0" "0.1.0|0.0.9|0" \
    "0.0.0|0.0.0-alpha|0" "0.0.0|0.0.1-alpha|0" "0.0.0|0.0.0+x|0" "0.0.0|0.0|0" "0.0.0|1.0.0.0|0" "unknown|1.0.0|0" "0.0.0||0"; do
    IFS='|' read -r a1 a2 exp <<EOT
${c}
EOT
    [ "$(ver_raised "${a1}" "${a2}")" = "${exp}" ] || { echo "error: ver_raised unit test mismatch: ${c}" >&2; exit 1; }
  done
}
self_test() {
  local fx="${TMP}/fixture" c exp got
  mkdir -p "${fx}/crates/fixture/src"
  printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "1.0.0"\nedition = "2021"\n' >"${fx}/crates/fixture/Cargo.toml"
  fixture_src base >"${fx}/crates/fixture/src/lib.rs"
  git -C "${fx}" init -q
  git -C "${fx}" add -A
  git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  local sha
  sha="$(git -C "${fx}" rev-parse HEAD)"
  for c in ${SELF_CASES}; do
    exp="${c#*:}"
    c="${c%%:*}"
    fixture_src "${c}" >"${fx}/crates/fixture/src/lib.rs"
    api_check "${fx}" "${sha}" fandhe-auth-fixture
    got="$(verdict)"
    exp="$(expect_for "${exp}")"
    log "self-test ${c}: semver=${R_SEMVER} public-api=${R_PUBAPI} verdict=${got} expected=${exp}"
    if [ "${got}" = "2" ]; then
      die2 "self-test ${c}: a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
    fi
    if [ "${R_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    case "${SIG_CASES}" in
      *" ${c} "*)
        if [ "${SEMVER_ONLY}" -eq 0 ] && [ "${R_SIGCHG}" -lt 1 ]; then
          echo "error: self-test ${c}: cargo-public-api did not count a signature change (detector abnormal)" >&2
          exit 1
        fi
        ;;
    esac
    if [ "${got}" != "${exp}" ]; then
      echo "error: self-test ${c} mismatch (detector abnormal)" >&2
      exit 1
    fi
  done
  rm -rf "${fx}"
}
# 版の切り替えの自己試験（D-2026-12-17-3）。ケースは 名前:基準の版:今の版:ソースのケース:期待。
#   V1: 0.0.0 のまま公開関数を消すと 1（版を上げない破壊的変更は落ちる。0.0.x の空振りを防ぐ）。V2: 0.0.0 のまま追加は 0。
#   V3: 1.0.0 -> 2.0.0 で消すのは 0（major に上げれば通る。走る検査は 0 件）。V4: 1.0.0 -> 1.1.0 で消すのは 1（minor の上げでは通らない）。
#   V5: 0.0.0 -> 0.0.1 で消すのは 0（cargo の読みで 0.0.x の上げは major。D-2026-12-17-3 の (4)(b)）。
#   V6: 1.0.0 -> 0.9.0（版を下げた）で消すのは 2。V7: 0.0.0 -> 0.0.1-alpha（pre-release）で消すのは 2（どちらも「上げた」に当たらないので検査不能）。
VER_CASES="V1:0.0.0:0.0.0:B3:1 V2:0.0.0:0.0.0:A1:0 V3:1.0.0:2.0.0:B3:0 V4:1.0.0:1.1.0:B3:1 V5:0.0.0:0.0.1:B3:0 V6:1.0.0:0.9.0:B3:2 V7:0.0.0:0.0.1-alpha:B3:2"
self_test_versions() {
  local fx c rest v0 v1 src exp got sha
  for c in ${VER_CASES}; do
    rest="${c#*:}"
    v0="${rest%%:*}"; rest="${rest#*:}"
    v1="${rest%%:*}"; rest="${rest#*:}"
    src="${rest%%:*}"; exp="${rest#*:}"
    c="${c%%:*}"
    fx="${TMP}/vfixture-${c}"
    mkdir -p "${fx}/crates/fixture/src"
    printf '[workspace]\nmembers = ["crates/fixture"]\nresolver = "2"\n' >"${fx}/Cargo.toml"
    printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v0}" >"${fx}/crates/fixture/Cargo.toml"
    fixture_src base >"${fx}/crates/fixture/src/lib.rs"
    git -C "${fx}" init -q
    git -C "${fx}" add -A
    git -C "${fx}" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
    sha="$(git -C "${fx}" rev-parse HEAD)"
    printf '[package]\nname = "fandhe-auth-fixture"\nversion = "%s"\nedition = "2021"\n' "${v1}" >"${fx}/crates/fixture/Cargo.toml"
    fixture_src "${src}" >"${fx}/crates/fixture/src/lib.rs"
    api_check "${fx}" "${sha}" fandhe-auth-fixture
    got="${R_SEMVER}"
    log "self-test ${c} (${v0} -> ${v1}, ${src}): semver=${R_SEMVER} expected=${exp}"
    if [ "${exp}" != "2" ] && [ "${R_COMPARED}" -ne 1 ]; then
      die2 "self-test ${c}: cargo-semver-checks did not compare the fixture"
    fi
    # 期待 2 のケース（版を下げた・pre-release）は、版の比較の分岐で止まったことを確かめる（ほかの検査不能と区別する）。
    if [ "${exp}" = "2" ] && [ "${R_NOTRAISED}" -ne 1 ]; then
      echo "error: self-test ${c}: the version raise check did not stop it (detector abnormal)" >&2
      exit 1
    fi
    if [ "${got}" != "${exp}" ]; then
      echo "error: self-test ${c} mismatch (detector abnormal)" >&2
      exit 1
    fi
    rm -rf "${fx}"
  done
}

# 署名比較の単体の試験: 同じ経路で署名の文字列が違えば 1 件と数える（互換かどうかは見ない）。同じなら 0、経路の追加・削除は数えない。
sig_unit_test() {
  local b="${TMP}/sig-b.txt" n="${TMP}/sig-n.txt" got c
  # 基準の行 | 今の行 | 件数
  for c in \
    "pub fn f(a: u32) -> u32|pub fn f(a: u32) -> u32|0" \
    "pub fn h(a: impl Clone) -> u32|pub fn h(a: impl Clone + Send) -> u32|1" \
    "pub fn h(a: impl Clone + Send) -> u32|pub fn h(a: impl Clone) -> u32|1" \
    "pub fn q() -> impl Clone|pub fn q() -> impl Clone + Debug|1" \
    "pub fn g(a: &'a str) -> u32|pub fn g(a: &'static str) -> u32|1" \
    "pub fn g(a: &str) -> &str|pub fn g(a: &str) -> &'static str|1" \
    "pub fn k(a: u32) -> u32|pub fn k(a: u64) -> u32|1" \
    "pub fn k(a: u32) -> u32|pub async fn k(a: u32) -> u32|1" \
    "pub fn k(a: u32) -> u32|pub const fn k(a: u32) -> u32|0" \
    "pub unsafe fn k(a: u32) -> u32|pub fn k(a: u32) -> u32|0" \
    "pub fn f<T: Clone>(a: T) -> u32|pub fn f<T: Clone + Send>(a: T) -> u32|1"; do
    printf '%s\n' "${c%%|*}" >"${b}"
    c="${c#*|}"
    printf '%s\n' "${c%|*}" >"${n}"
    got="$(sig_changed "${b}" "${n}")"
    [ "${got}" = "${c##*|}" ] || { echo "error: sig unit test mismatch: ${c} got ${got}" >&2; exit 1; }
  done
  # 経路の追加・削除は数えない。
  printf 'pub fn a() -> u32\npub fn b() -> u32\n' >"${b}"
  printf 'pub fn a() -> u32\npub fn c() -> u32\n' >"${n}"
  got="$(sig_changed "${b}" "${n}")"
  [ "${got}" = "0" ] || { echo "error: sig unit test mismatch: path added/removed got ${got}" >&2; exit 1; }
}

sig_unit_test
verdict_unit_test
self_test
self_test_versions
log "self-test passed"

api_check "${ROOT_DIR}" "${BASE_SHA}" "${TARGET_PKGS[@]}"
EXPECT=$(( ${#TARGET_PKGS[@]} - R_SKIPPED ))
log "targets=${#TARGET_PKGS[@]} no-baseline=${R_SKIPPED} compared=${R_COMPARED} public-api-signature-changes=${R_SIGCHG}"
V="$(verdict)"
if [ "${R_COMPARED}" -lt "${EXPECT}" ] || [ "${EXPECT}" -lt 1 ]; then
  die2 "compared ${R_COMPARED} crate(s), expected ${EXPECT}"
fi
if [ "${V}" = "2" ]; then
  die2 "a tool failed (semver=${R_SEMVER} public-api=${R_PUBAPI})"
fi
if [ -s "${TMP}/sigdetail.txt" ]; then
  log "public function signatures changed (compatibility must be checked by a human; the tools cannot decide):"
  while IFS= read -r line; do log "  ${line}"; done <"${TMP}/sigdetail.txt"
fi
if [ "${V}" = "1" ]; then
  log "breaking change detected by cargo-semver-checks: semver=${R_SEMVER} public-api=${R_PUBAPI} rules:${R_RULES:- none}"
  exit 1
fi
if [ "${V}" = "3" ]; then
  log "needs human review: cargo-semver-checks found no breaking change, but ${R_SIGCHG} public function signature(s) changed; confirm whether each change is compatible"
  exit 3
fi
if [ "${SEMVER_ONLY}" -eq 1 ]; then
  log "no breaking change detected by cargo-semver-checks against the baseline (signature changes were not checked)"
  exit 0
fi
log "no breaking change and no unresolved signature change against the baseline"
