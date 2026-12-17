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
# lint の水準の書き換えの検査（TASK-717。2026-12-17 の利用者の選択。spec の記録は D-2026-12-17-4〔記録中〕）: HEAD 側（作業ツリー）と基準の木の両方の、workspace のメンバーとルートの Cargo.toml（cargo metadata --no-deps の集合。メンバー外は数えない）を TOML として読み、
# cargo-semver-checks の設定（package.metadata・workspace.metadata の cargo-semver-checks 以下、[lints]・[workspace.lints] 系の同名のキー。ドット付きキー・インラインの表・引用キーも含む）が 1 つでもあれば 2 にする（基準側にあっても 2。緩めは人の例外の承認が要るため）。
# [lints] workspace = true だけは水準を変えないので数えない（継承の元の workspace.metadata を見つけることで覆う）。読めない・判断できない形（cargo が workspace を読めない・TOML として不正・シンボリックリンク・側ごとに 1 件も読めない）も 2。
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
# lint の水準の検査は TOML を構造として読む（引用キーの Unicode エスケープを文字列検索では見落とすため）。tomllib（python3 の 3.11 以上）が無ければ検査不能（2）。
require_cmd python3 || exit 2
python3 -I -c 'import tomllib' >/dev/null 2>&1 || die2 "python3 with tomllib (3.11+) is required to inspect lint-level configuration"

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

# lint の水準の書き換えの検査（TASK-717。D-2026-12-17-4〔記録中〕）。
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

# lintcfg_unit_test: lintcfg_count_stdin の単体の試験（道具を使わない）。ケースは 名前|期待（数字は件数、E は 2）|TOML。陽性は 1 以上（P で始まる名前）、陰性は 0（N）。
lintcfg_unit_test() {
  local c name exp body got rc
  local pk='[package]\nname = "x"\nversion = "1.0.0"\n'
  for c in \
    "P1 table|1|${pk}[package.metadata.cargo-semver-checks.lints]\nfunction_missing = \"warn\"\n" \
    "P2 workspace table|1|[workspace]\nmembers = []\n[workspace.metadata.cargo-semver-checks.lints]\nfunction_missing = \"allow\"\n" \
    "P3 empty table|1|${pk}[package.metadata.cargo-semver-checks]\n" \
    "P4 lints only|1|${pk}[package.metadata.cargo-semver-checks.lints]\nworkspace = true\n" \
    "P5 inline package.metadata|1|[package]\nname = \"x\"\nmetadata = { cargo-semver-checks = { lints = { function_missing = \"allow\" } } }\n" \
    "P6 dotted keys|1|package.metadata.cargo-semver-checks.lints.function_missing = \"allow\"\n" \
    "P7 key in metadata table|1|${pk}[package.metadata]\ncargo-semver-checks = { lints = { workspace = true } }\n" \
    "P8 quoted key|1|${pk}[package.metadata.\"cargo-semver-checks\".lints]\nfunction_missing = \"warn\"\n" \
    "P9 single-quoted key|1|${pk}[package.metadata.'cargo-semver-checks'.lints]\nfunction_missing = \"warn\"\n" \
    "P10 unicode-escaped key|1|${pk}[package.metadata.\"cargo-semver\\\\u002dchecks\".lints]\nfunction_missing = \"warn\"\n" \
    "P11 underscore spelling|1|${pk}[package.metadata.cargo_semver_checks.lints]\nfunction_missing = \"warn\"\n" \
    "P12 lints table|1|${pk}[lints.cargo-semver-checks]\nfunction_missing = \"warn\"\n" \
    "P13 workspace.lints table|1|[workspace]\nmembers = []\n[workspace.lints.cargo-semver-checks]\nfunction_missing = \"warn\"\n" \
    "P14 lints inline|1|${pk}[lints]\nworkspace = true\ncargo-semver-checks = { function_missing = \"warn\" }\n" \
    "P15 array of tables|1|${pk}[package.metadata.x]\n[[package.metadata.x.y]]\ncargo-semver-checks = 1\n" \
    "P16 two keys|2|${pk}[package.metadata.cargo-semver-checks.lints]\nfunction_missing = \"warn\"\n[workspace.metadata.cargo-semver-checks]\n" \
    "N1 lints.workspace|0|${pk}[lints]\nworkspace = true\n" \
    "N2 workspace.lints.rust|0|[workspace]\nmembers = []\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n" \
    "N3 semver dependency|0|${pk}[dependencies]\nsemver = \"1\"\n" \
    "N4 comment|0|${pk}# [package.metadata.cargo-semver-checks.lints]\n" \
    "N5 string value|0|[package]\nname = \"x\"\ndescription = \"mentions cargo-semver-checks lints\"\n" \
    "N6 other tool metadata|0|${pk}[package.metadata.docs.rs]\nall-features = true\n" \
    "N7 dependency named like the tool|0|${pk}[dependencies]\ncargo-semver-checks = \"0.52\"\n[target.'cfg(unix)'.dev-dependencies]\ncargo-semver-checks = \"0.52\"\n[workspace.dependencies]\ncargo-semver-checks = \"0.52\"\n" \
    "E1 broken table|E|[package\n" \
    "E2 duplicate key|E|[package]\nname = \"x\"\nname = \"y\"\n"; do
    name="${c%%|*}"
    c="${c#*|}"
    exp="${c%%|*}"
    body="${c#*|}"
    rc=0
    got="$(printf '%b' "${body}" | lintcfg_count_stdin)" || rc=$?
    if [ "${exp}" = "E" ]; then
      [ "${rc}" -eq 2 ] || { echo "error: lintcfg unit test (${name}): expected cannot-inspect (2), got rc=${rc}" >&2; exit 1; }
    else
      { [ "${rc}" -eq 0 ] && [ "${got}" = "${exp}" ]; } || { echo "error: lintcfg unit test (${name}): expected ${exp}, got '${got}' rc=${rc} (detector abnormal)" >&2; exit 1; }
    fi
  done
  # UTF-8 でない入力は 2。
  rc=0
  got="$(printf '[package]\nname = "\377"\n' | lintcfg_count_stdin)" || rc=$?
  [ "${rc}" -eq 2 ] || { echo "error: lintcfg unit test (invalid UTF-8): expected 2, got rc=${rc}" >&2; exit 1; }
}

# （lc_repo の commit の core.hooksPath=/dev/null は、TMP の使い捨ての見本 repo の中だけの指定。この repo のコミットの迂回ではない。既存の自己試験の見本と同じ。）
# lc_case <名前> <期待> <基準の member の追記> <基準の root の追記> <HEAD の member の追記> <HEAD の root の追記>: 見本の repo を作り、基準の commit と作業ツリーを別々に組んで lintcfg_guard を当てる。
#   期待: clean（0・件数 0・読めない 0）、found（2・設定のキー 1 以上・読めない 0）、err（2・設定のキー 0・読めない 1 以上）。
#   member は [package] と [lints] workspace = true を持ち、root は [workspace]（members は crates/*）・[workspace.lints.rust] を持つ（この repo の形）。追記は member では [package] の欄の末尾（[lints] の前）、root では末尾へ足す。
lc_write() { # <dir> <member の追記> <root の追記>
  printf '[workspace.lints.rust]\nunsafe_code = "forbid"\n[workspace]\nmembers = ["crates/*"]\nresolver = "2"\n%b' "$3" >"$1/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-fixture"\nversion = "1.0.0"\nedition = "2021"\n%b[lints]\nworkspace = true\n' "$2" >"$1/crates/fixture/Cargo.toml"
}
lc_repo() { # <dir> <member の追記> <root の追記>: 作って commit し、LC_SHA へ commit を置く
  mkdir -p "$1/crates/fixture/src"
  lc_write "$1" "$2" "$3"
  : >"$1/crates/fixture/src/lib.rs"
  git -C "$1" init -q
  git -C "$1" add -A
  git -C "$1" -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q -m base
  LC_SHA="$(git -C "$1" rev-parse HEAD)"
}
LC_N=0
lc_new() { # 見本の repo の置き場（空のディレクトリ）を作り、パスを LC_DIR へ置く（サブシェルで呼ばない。LC_N を親に残す）
  LC_N=$((LC_N + 1))
  LC_DIR="${TMP}/lcfixture-${LC_N}"
  mkdir "${LC_DIR}"
}
lc_extra() { # <dir> <相対ディレクトリ> <追記>: 追加の package（src/lib.rs つき）を作る（git add はしない）
  mkdir -p "$1/$2/src"
  printf '[package]\nname = "fandhe-auth-%s"\nversion = "1.0.0"\nedition = "2021"\n%b' "${2//[^a-z0-9]/-}" "$3" >"$1/$2/Cargo.toml"
  : >"$1/$2/src/lib.rs"
}
lc_case() {
  local name="$1" exp="$2" fx rc=0
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "$3" "$4"
  lc_write "${fx}" "$5" "$6"
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect "${name}" "${exp}" "${rc}"
  rm -rf "${fx}"
}
lc_expect() { # <名前> <期待> <rc>
  local ok=0
  case "$2" in
    clean) [ "$3" -eq 0 ] && [ "${LINTCFG_FOUND}" -eq 0 ] && [ "${LINTCFG_ERR}" -eq 0 ] && ok=1 ;;
    found) [ "$3" -eq 2 ] && [ "${LINTCFG_FOUND}" -ge 1 ] && [ "${LINTCFG_ERR}" -eq 0 ] && ok=1 ;;
    err) [ "$3" -eq 2 ] && [ "${LINTCFG_FOUND}" -eq 0 ] && [ "${LINTCFG_ERR}" -ge 1 ] && ok=1 ;;
    *) die2 "lintcfg self-test: unknown expectation" ;;
  esac
  log "self-test $1: lint-level guard rc=$3 found=${LINTCFG_FOUND} unreadable=${LINTCFG_ERR} expected=$2"
  if [ "${ok}" -ne 1 ]; then
    echo "error: self-test $1 mismatch (detector abnormal)" >&2
    exit 1
  fi
}
# V8 以降: lint の水準の書き換えの検査の自己試験（陽性・陰性。D-2026-12-17-4〔記録中〕）。見本の root は members = ["crates/*"]。
#   V8 設定なし（この repo の形）は通る。V9 HEAD の member の package.metadata・V10 HEAD の root の workspace.metadata（member は [lints] workspace = true で継承）・V11 基準側にだけある（HEAD で消しても 2）・
#   V11b 基準の root の workspace.metadata（2）・V12 HEAD の member にインラインの表・V13 HEAD の member にドット付きキー・V14 root の [workspace.lints] 系（member が継承）・V14b member の [lints] に書くと cargo が読めず 2・V15 他の道具の metadata は通る・
#   V16 HEAD の TOML が不正（cargo も読めず 2）・V17 基準の TOML が不正（2）・V18 HEAD の member がシンボリックリンク（2）・V19 未追跡の member の設定（glob のメンバーなので 2）・
#   V20 追跡されていた member の Cargo.toml が作業ツリーで消えた（cargo が workspace を読めないので 2）。
#   V21 メンバー外の Cargo.toml（members に当たらない）に設定があっても 0・V22 exclude したディレクトリの設定も 0・V23 member が path 依存で引く workspace 内の crate は暗黙のメンバーなので設定があれば 2・
#   V24 基準の木のメンバー外の設定は 0・V25 そのうえで HEAD の root に workspace.metadata を足すと 2・V26 側ごとに 1 件も読めなければ 2（両側で数える）・V27 メンバーのパスの特殊文字を log へ出さない。
self_test_lintcfg() {
  local fx rc
  lintcfg_unit_test
  local M='[package.metadata.cargo-semver-checks.lints]\nfunction_missing = "warn"\n'
  local W='[workspace.metadata.cargo-semver-checks.lints]\nfunction_missing = "warn"\n'
  lc_case V8 clean "" "" "" ""
  lc_case V9 found "" "" "${M}" ""
  lc_case V10 found "" "" "" "${W}"
  lc_case V11 found "${M}" "" "" ""
  lc_case V11b found "" "${W}" "" ""
  lc_case V12 found "" "" '[package.metadata]\ncargo-semver-checks = { lints = { function_missing = "allow" } }\n' ""
  lc_case V13 found "" "" 'metadata.cargo-semver-checks.lints.function_missing = "allow"\n' ""
  lc_case V14 found "" "" "" '[workspace.lints.cargo-semver-checks]\nfunction_missing = "warn"\n'
  lc_case V14b err "" "" '[lints.cargo-semver-checks]\nfunction_missing = "warn"\n' ""
  lc_case V15 clean "" "" '[package.metadata.docs.rs]\nall-features = true\n' '[workspace.metadata.other]\nx = 1\n'
  lc_case V16 err "" "" '[package.metadata\n' ""
  lc_case V17 err '[package.metadata\n' "" "" ""
  # V18: HEAD の member がシンボリックリンク。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  rm -f "${fx}/crates/fixture/Cargo.toml"
  printf '[package]\nname = "fandhe-auth-other"\nversion = "1.0.0"\n' >"${fx}/other.toml"
  ln -s ../../other.toml "${fx}/crates/fixture/Cargo.toml"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V18 err "${rc}"
  rm -rf "${fx}"
  # V19: 未追跡の member（git add していない）に設定がある。glob のメンバーなので道具も読む。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  lc_extra "${fx}" crates/extra "${M}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V19 found "${rc}"
  rm -rf "${fx}"
  # V20: 追跡されていた member の Cargo.toml が作業ツリーで消えた（cargo が読めず 2）。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  rm -f "${fx}/crates/fixture/Cargo.toml"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V20 err "${rc}"
  rm -rf "${fx}"
  # V26: 側ごとの読んだ件数が 0 なら 2（メンバーの一覧が空になる形。一覧を作る python を空の出力に差し替えて確かめる）。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  local saved_py="${LINTCFG_MEMBERS_PY}"
  LINTCFG_MEMBERS_PY='import sys'
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  LINTCFG_MEMBERS_PY="${saved_py}"
  lc_expect V26 err "${rc}"
  [ "${LINTCFG_ERR}" -ge 2 ] || { echo "error: self-test V26: both sides must count as unreadable (detector abnormal)" >&2; exit 1; }
  rm -rf "${fx}"
  # V27: メンバーのパスに ":" を含むディレクトリ名があっても、log には英数字と ._/- だけが出る（"::error::" 等の注釈を出さない）。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  lc_extra "${fx}" 'crates/ev:il' "${M}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >"${fx}.log" 2>&1 || rc=$?
  lc_expect V27 found "${rc}"
  if grep -q 'ev:il' "${fx}.log" || ! grep -q 'crates/evil/Cargo.toml has' "${fx}.log"; then
    echo "error: self-test V27: the member path was not sanitized in the log (detector abnormal)" >&2
    exit 1
  fi
  rm -rf "${fx}" "${fx}.log"
  # V21: メンバー外（members に当たらない）の Cargo.toml の設定は数えない。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  lc_extra "${fx}" other "${M}"
  lc_extra "${fx}" crates/fixture/fuzz "${M}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V21 clean "${rc}"
  rm -rf "${fx}"
  # V22: exclude したディレクトリの設定は数えない。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  lc_write "${fx}" "" 'exclude = ["crates/excluded"]\n'
  lc_extra "${fx}" crates/excluded "${M}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V22 clean "${rc}"
  rm -rf "${fx}"
  # V23: member が path 依存で引く workspace 内の crate は暗黙のメンバー（cargo の規則）。設定があれば数える。
  lc_new
  fx="${LC_DIR}"
  lc_repo "${fx}" "" ""
  lc_write "${fx}" '[dependencies]\nfandhe-auth-dep = { path = "../../dep" }\n' ""
  lc_extra "${fx}" dep "${M}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V23 found "${rc}"
  rm -rf "${fx}"
  # V24: 基準の木のメンバー外に設定があっても 0（コミット済みの non-member）。
  lc_new
  fx="${LC_DIR}"
  lc_extra "${fx}" other "${M}"
  lc_repo "${fx}" "" ""
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V24 clean "${rc}"
  rm -rf "${fx}"
  # V25: 基準の木のメンバー外の設定は 0、HEAD で workspace.metadata を足すと 2。
  lc_new
  fx="${LC_DIR}"
  lc_extra "${fx}" other "${M}"
  lc_repo "${fx}" "" ""
  lc_write "${fx}" "" "${W}"
  rc=0
  lintcfg_guard "${fx}" "${LC_SHA}" >/dev/null 2>&1 || rc=$?
  lc_expect V25 found "${rc}"
  rm -rf "${fx}"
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
self_test_lintcfg
log "self-test passed"

# lint の水準の書き換えの検査（HEAD 側と基準の両方。見つかれば・読めなければ 2）。cargo-semver-checks の前に流し、設定で緩められた結果を合格にしない。
if ! lintcfg_guard "${ROOT_DIR}" "${BASE_SHA}"; then
  die2 "cargo-semver-checks lint-level configuration found or unreadable (found=${LINTCFG_FOUND} unreadable=${LINTCFG_ERR}); changing lint levels needs a human exception, so the check is not run"
fi
log "lint-level check: no cargo-semver-checks configuration in ${LINTCFG_SCANNED} workspace manifest(s) of the HEAD tree and the baseline tree"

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
