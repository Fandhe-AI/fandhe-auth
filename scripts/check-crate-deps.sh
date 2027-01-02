#!/usr/bin/env bash
# workspace 内の crate 間の依存の向きを許可表と照らして検査する（TASK-3 (5/6)）。
# 本体（core）から Plugin・組込み先へ矢印を引かない境界を機械的に守る（LIB-2・LIB-4・PLG-26・LIB-16）。
# normal・build・dev のすべて、全 target を見る（試験の都合でも逆向きの依存を足さない。LIB-2・LIB-4）。
# 表に無い member・表に無い fandhe-auth-* の依存は失敗にする（fail-closed）。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
# 呼び出し元: scripts/lint.sh・`make crate-deps`。
#
# 表の値は spec の〔提案〕（LIB は検討中）から引いた暫定。表を変える（crate・辺を足す）ときは利用者に確かめる。
# 外部の禁止 crate（非同期ランタイム・DB ドライバー・HTTP の枠組み・SDK 等）の検査は scripts/check-lib-deps.sh（TASK-714。こちらは workspace 内の辺だけ）。
# 外部の禁止の表（check-lib-deps.sh）の CI への結線（lint.sh の末尾から呼ぶ。#5164）と、HTTP クライアント・web-sys の 5 行の追加（#6213・#6204・#6209）は済んだ。
# ほかの候補は今は足さない（check-lib-deps.sh の表のコメントを見よ）。
# #5163: client が本体のサーバー側（core・db-tests）に依存しないことは、この許可表で見る（client の行は secret だけ。LIB-16）。試験は test-hooks-7.sh。
# #6356（TASK-714 の追記。D-2026-11-21-7・D-2026-11-21-8・LIB-14・LIB-15）: crate の区分の対応表は .claude/rules/coding-rust.md の「workspace と crate」の表を直接読む（複製しない）。
# 表が読めない・節が無い・crates/ の行が 0 件・同じディレクトリが 2 行は検査不能で 2。member が表に無い・表のディレクトリが member に無い・区分が workspace に置けない形は 1。
# 区分が試験専用でない member から試験専用の member への辺は、許可表に関わらず 1（許可表を緩めない）。
# #6510（TASK-714 の追記。D-2026-12-09-2 の (3)(P-20)・LIB-14）: publish の形も区分と照合する。段階 1 は publish.workspace = true の継承だけ、
# それ以外の区分は各 Cargo.toml の publish = false の直書きだけを合格にし、未知の形は全て 1。python3（tomllib）が無い・manifest が読めないときは 2。
# 推移の到達（LIB-6・TASK-716 (9/10)）: 段階 1・2 の member の依存解決（全深さ）に試験専用の crate が現れたら 1。検査できなければ 2。
# DB 非依存（DPOL-7・TASK-663）の検査は scripts/check-db-deps.sh（lint から呼ぶ）と scripts/check-db-writes.sh（check から呼ぶ）
set -euo pipefail
# 相対パスの cd が CDPATH に左右されない（CDPATH=. で cd が移動先を標準出力へ出し DIR が 2 行になる）ように、DIR の解決より前に外す（#6173）。
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd cargo

cd "${ROOT_DIR}"

# db-tests -> client は通常の辺（緩める向き。保存の口の契約ケースを組込み先が流すため。TASK-325・#8151。利用者の決定。`D-2026-12-28-1` の (3)(i) に記録済み）。
# client -> db-tests・core は今までどおり拒否する（LIB-16）。
# allowed_deps <crate>: 依存してよい workspace の crate を空白区切りで返す。表に無ければ失敗する。
# 根拠: secret は小さな葉（DPOL-41）、core は secret のみ（DPOL-1・LIB-2）、db-tests は契約の操作を呼ぶ
# （LIB-11・LIB-12・DPOL-37）、client は秘密値の型だけ（LIB-16・DPOL-7）、plugin-oidc は本体の公開 API へ
# 一方向（PLG-26・PLG-28・LIB-19。client には依存しない）、rp-stub は試験専用で secret のみ（秘密値の型。SECR-31）
# （TASK-7。本体・Plugin から rp-stub への辺は無い。LIB-2・LIB-4 の向き）、
# console-stub も試験専用で workspace 内の依存なし（TASK-8。同じ向き。依存されるのは it-harness からだけ）。
# it-harness も試験専用で secret・rp-stub・console-stub（DB のパスワードを秘密値の型で持つ。SECR-30。RP・console の
# stub を構成要素に組み込む。TASK-10 (3/6)・(4/6)。どの crate からも依存されない。この行は人の確認待ち。
# it-harness -> minimal-host は通常の依存（TASK-716・#7886。緩める向き。利用者の決定 D-2026-12-25-3 の (3)(h)）。逆向きは無い）。
# e2e-harness も試験専用で secret のみ（TASK-11。セッション ID を秘密値の型で持つ。SECR-30・SECR-31。どの crate からも
# 依存されない。e2e-harness → secret の辺は利用者が 2026-11-20 に承認済み〔#5975〕）。
# e2e-harness から it-harness・minimal-host への辺は無い。足すなら利用者の新しい決定が要る（D-2026-12-25-3 の (3)(h) の 3 本に入らない）。
# 2026-12-21 の追記: e2e-harness → core は dev の辺だけ（tests の中で csrf_gate::decide を当てる。TASK-524 3/8。#627 のコメントの決定で、spec に記録なし。dev_only_deps の表）。
# 2026-12-31 の追記（#8328）: 上の「e2e-harness から it-harness・minimal-host への辺は無い」のうち、minimal-host への dev の辺を 1 本だけ足した
# （緩める向き。2026-12-31 15:10 UTC の利用者の答え。番号 269。dev に限るのは Claude の案）。it-harness への辺は無いまま。
# load-harness も試験専用で、通常（normal・build）の依存は workspace 内になし。試験（dev）だけ it-harness・rp-stub・secret に
# 依存する（secret は試験で作る署名鍵の秘密値を共有の秘密値型で持つため。#6050・SECR-31。dev_only_deps の表。dev の辺に限って許可し、normal・build に現れたら拒否する）
# （TASK-12 (5/10)。it-harness の上で構成要素へ負荷をかける。どの crate からも依存されない。この行は人の確認待ち）。
# 2026-12-26 の追記（#7891）: 試験（dev）だけ minimal-host にも依存する（下の minimal-host の説明）。
# trial-deps も試験専用で secret のみ（TASK-4 (6/6)・#35。どの crate からも依存されない。D-2026-11-20-8〜10。
# この行（trial-deps → secret の辺）は利用者が 2026-11-20 に確認済み〔#35〕）。
# minimal-host も試験専用（TASK-716 (1/10)）。依存は core・secret（依存ポートの代替実装を渡すため。TASK-716 (3/10)・#5204。この行は人の確認待ち）。
# db-tests への辺は契約テストを流す試験（dev）だけで、normal・build に現れたら拒否する（TASK-716 (6/10)・#5207。dev_only_deps の表。この辺は人の確認待ち）。plugin-oidc・rp-stub・console-stub・it-harness・backend へは足さない（この crate の方針。2026-12-01 の利用者の決定）。
# 本番の crate・Plugin からは依存されない（試験専用の crate からの辺は後続で足しうる。本番の crate からの辺は拒否する）。
# 2026-12-26 の追記: it-harness の通常の依存の辺を足した（D-2026-12-25-3 の (3)(h)。#7886）。
# 上の「後続で足しうる」の残りは、minimal-host への load-harness・adapter-pg の試験の依存だけ（同じ (3)(h)）。
# load-harness -> minimal-host は dev の辺だけ（#7891。緩める向き。同じ (3)(h)）。adapter-pg の dev の辺も足した（#7888。下の adapter-pg の行）。残りは無い。
# adapter-pg も試験専用（TASK-587 2/4・#714）。通常の依存は core のみ（CredentialStore の実装）。試験（dev）だけ it-harness・db-tests・secret（dev_only_deps の表。TASK-590 2/4 で secret も足した。この辺は利用者の承認済み（2026-12-14。PR #6741 のコメント）。db-tests は契約テストを参照実装に流すため。LIB-11）。
# 本番の crate・Plugin からは依存されない。この行は人の確認待ち。名前・置き場は仮称。
# adapter-pg -> minimal-host は dev の辺だけ（DB 版の組込み先を試験で組む。TASK-716・#7888。利用者の決定 D-2026-12-25-3 の (3)(h)）。
# adapter-pg を本番用に公開するときは、先にこの辺を外す（D-2026-12-25-5 の (3)(b)）。
# backend は差し替え点の枠だけで workspace 内の依存なし（TASK-9。辺を足すのは中身の TASK で、足すときに確かめる）。
# third-party-host も試験専用（TASK-718 (2/10)・#5232）。通常の依存は core・secret（secret は TASK-718 3/10 で宣言）、db-tests は試験（dev）だけ（D-2026-12-24-9 の (3)(a)）。
# third-party-host -> client も dev の辺だけ（緩める向き。組込み先の側から保存の口の契約ケースを流すため。TASK-325・#8152。D-2026-12-28-1 の (3)(i)）。
# 辺の種別は同決定に無く、dev に限るのは Claude の案。normal・build に現れたら拒否する。
# 2026-12-30 の追記（#8202）: third-party-host -> plugin-oidc は dev の辺だけ（緩める向き）。
# 利用者の決定 D-2026-12-30-3 の (3)(b)（2026-12-30）。本番のビルドに現れたら検査で落とす。
allowed_deps() {
  case "$1" in
    fandhe-auth-secret) echo "" ;;
    fandhe-auth-core) echo "fandhe-auth-secret" ;;
    fandhe-auth-db-tests) echo "fandhe-auth-core fandhe-auth-secret fandhe-auth-client" ;;
    fandhe-auth-client) echo "fandhe-auth-secret" ;;
    fandhe-auth-plugin-oidc) echo "fandhe-auth-core fandhe-auth-secret" ;;
    fandhe-auth-rp-stub) echo "fandhe-auth-secret" ;;
    fandhe-auth-console-stub) echo "" ;;
    fandhe-auth-it-harness) echo "fandhe-auth-secret fandhe-auth-rp-stub fandhe-auth-console-stub fandhe-auth-minimal-host" ;;
    fandhe-auth-e2e-harness) echo "fandhe-auth-secret" ;;
    fandhe-auth-load-harness) echo "" ;;
    fandhe-auth-trial-deps) echo "fandhe-auth-secret" ;;
    fandhe-auth-adapter-pg) echo "fandhe-auth-core" ;;
    fandhe-auth-minimal-host) echo "fandhe-auth-core fandhe-auth-secret" ;;
    fandhe-auth-third-party-host) echo "fandhe-auth-core fandhe-auth-secret" ;;
    fandhe-auth-backend) echo "" ;;
    *) return 1 ;;
  esac
}

# dev_only_deps <crate>: dev-dependencies の辺に限って追加で許可する workspace の crate（空白区切り）。
# normal・build の辺で現れたら allowed_deps だけで判定し、ここに書いた crate でも拒否する（試験用の許可を本体側へ広げない）。
dev_only_deps() {
  case "$1" in
    fandhe-auth-load-harness) echo "fandhe-auth-it-harness fandhe-auth-rp-stub fandhe-auth-secret fandhe-auth-minimal-host" ;;
    fandhe-auth-adapter-pg) echo "fandhe-auth-db-tests fandhe-auth-it-harness fandhe-auth-secret fandhe-auth-minimal-host" ;;
    fandhe-auth-e2e-harness) echo "fandhe-auth-core fandhe-auth-minimal-host" ;;
    fandhe-auth-minimal-host) echo "fandhe-auth-db-tests" ;;
    fandhe-auth-third-party-host) echo "fandhe-auth-db-tests fandhe-auth-client fandhe-auth-plugin-oidc" ;;
    *) echo "" ;;
  esac
}

TREE_EDGES="normal,build,dev"
# normal・build だけの辺（dev を含まない）。dev の許可と区別するために使う。
PROD_EDGES="normal,build"
# --all-features は依存の列挙だけに使う（ビルド・clippy には使わない。DPOL-31）。optional 依存を feature の
# 後ろに置いても逆向きの依存を見逃さない（LIB-16・DPOL-7）。
TREE_ARGS=(--locked --all-features --prefix none --format '{p}' -e "${TREE_EDGES}" --target all)
PROD_ARGS=(--locked --all-features --prefix none --format '{p}' -e "${PROD_EDGES}" --target all)

# 対応表（#6356）。各行は「区分<TAB>crates/<名前>」。パスは固定で、変える引数・環境変数は作らない（DPOL-30〜32）。
MAP_FILE="${ROOT_DIR}/.claude/rules/coding-rust.md"
MAP_HEADING="## workspace と crate"
if [ ! -f "${MAP_FILE}" ] || [ ! -r "${MAP_FILE}" ]; then
  log "error: cannot read crate mapping table: .claude/rules/coding-rust.md"
  exit 2
fi
if ! grep -q -x -F "${MAP_HEADING}" "${MAP_FILE}"; then
  log "error: crate mapping table section not found: ${MAP_HEADING}"
  exit 2
fi
# 節（見出しから次の「## 」まで）の表の行から、1 列目の区分と 2 列目の crates/<名前> を全て取る。
map_rows="$(awk -v heading="${MAP_HEADING}" '
  $0 == heading { insec = 1; next }
  insec && /^## / { exit }
  insec && /^\| / {
    n = split($0, c, "|")
    if (n < 3) next
    cat = c[2]; gsub(/^[ \t]+|[ \t]+$/, "", cat)
    if (cat == "区分" || cat ~ /^-+$/) next
    cell = c[3]
    while (match(cell, /`crates\/[a-z0-9-]+`/)) {
      d = substr(cell, RSTART + 1, RLENGTH - 2)
      printf "%s\t%s\n", cat, d
      cell = substr(cell, RSTART + RLENGTH)
    }
  }' "${MAP_FILE}")"
if [ -z "${map_rows}" ]; then
  log "error: crate mapping table has no crates/ rows: ${MAP_HEADING}"
  exit 2
fi
map_dup="$(printf '%s\n' "${map_rows}" | cut -f2 | sort | uniq -d)"
if [ -n "${map_dup}" ]; then
  log "error: crate mapping table lists a directory more than once: $(printf '%s' "${map_dup}" | tr '\n' ' ')"
  exit 2
fi
map_count="$(printf '%s\n' "${map_rows}" | wc -l | tr -d ' ')"
# map_category <crates/名前>: 表の区分を返す。無ければ失敗する。
# awk は途中で exit しない（書き手の printf が Broken pipe になる。#7537）。ディレクトリの重複は上で 2 にしているので、一致は高々 1 件。
map_category() {
  printf '%s\n' "${map_rows}" | awk -F'\t' -v d="$1" '$2 == d { print $1; found = 1 } END { exit found ? 0 : 1 }'
}

members_out="$(cargo tree "${TREE_ARGS[@]}" --workspace --depth 0)"
members=()
member_dirs=()
# member のパスは ROOT_DIR 直下の crates/<名前> だけをディレクトリとして取る（D-2026-10-27-8）。
root_real="$(pwd -P)"
while IFS= read -r line; do
  if [ -n "${line}" ]; then
    members+=("${line%% *}")
    # 括弧の中のパスの末尾が crates/<名前>（1 段）のときだけディレクトリとして取る。それ以外は空（表に無い扱い）。
    mpath="${line##* (}"
    mpath="${mpath%)}"
    mdir=""
    case "${mpath}" in
      "${root_real}"/crates/*)
        mname="${mpath#"${root_real}"/crates/}"
        case "${mname}" in
          */* | "" | *[!a-z0-9-]*) ;;
          *) mdir="crates/${mname}" ;;
        esac
        ;;
    esac
    member_dirs+=("${mdir}")
  fi
# here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
done <<<"${members_out}"

if [ "${#members[@]}" -eq 0 ]; then
  log "error: no workspace members found"
  exit 1
fi

violations=0
# member の crate 名から表の区分を返す（member に無い・表に無ければ失敗）。
category_of_crate() {
  local i
  for i in "${!members[@]}"; do
    if [ "${members[$i]}" = "$1" ] && [ -n "${member_dirs[$i]}" ]; then
      map_category "${member_dirs[$i]}"
      return
    fi
  done
  return 1
}
# 表と members の照合（両方向）と、区分が workspace に置けるものかの確認（#6356）。
for i in "${!members[@]}"; do
  if ! mcat="$(map_category "${member_dirs[$i]:-}")"; then
    log "error: workspace member not in crate mapping table: ${members[$i]} (${member_dirs[$i]:-unknown dir})"
    violations=$((violations + 1))
    continue
  fi
  case "${mcat}" in
    "段階 1" | "段階 2" | "試験専用") ;;
    *)
      log "error: workspace member has a category that must not be in the workspace: ${members[$i]} (${mcat})"
      violations=$((violations + 1))
      ;;
  esac
done
while IFS=$'\t' read -r _ tdir; do
  found=0
  for md in "${member_dirs[@]}"; do
    [ "${md}" = "${tdir}" ] && found=1
  done
  if [ "${found}" -eq 0 ]; then
    log "error: crate mapping table lists a directory that is not a workspace member: ${tdir}"
    violations=$((violations + 1))
  fi
# here-string: 中身は表の行（区分とディレクトリ名）だけで、秘密値の登録簿の値は含まない（Claude の読み。#6203 の扱いに揃える）。
done <<<"${map_rows}"
# publish の形の照合（#6510）。manifest を構造として読み（解決後の値は継承と直書きを区別できない）、区分ごとの許容の形だけを合格にする。
require_cmd python3 || exit 2
if ! python3 -I -c 'import tomllib' >/dev/null 2>&1; then
  log "error: python3 with tomllib (3.11+) is required; cannot inspect publish settings"
  exit 2
fi
PUBLISH_PY='
import sys, tomllib
root = sys.argv[1]
args = sys.argv[2:]
for i in range(0, len(args), 2):
    cat, d = args[i], args[i + 1]
    try:
        with open(root + "/" + d + "/Cargo.toml", "rb") as f:
            pkg = tomllib.load(f).get("package")
    except (OSError, tomllib.TOMLDecodeError) as e:
        print("unreadable\t" + d + "\t" + type(e).__name__)
        continue
    if not isinstance(pkg, dict):
        print("unreadable\t" + d + "\tno-package")
        continue
    v = pkg.get("publish")
    if cat == "段階 1":
        ok = isinstance(v, dict) and set(v) == {"workspace"} and v["workspace"] is True
    else:
        ok = v is False
    if not ok:
        print("violation\t" + d + "\t" + cat)
'
publish_args=()
for i in "${!members[@]}"; do
  if [ -n "${member_dirs[$i]}" ] && pcat="$(map_category "${member_dirs[$i]}")"; then
    publish_args+=("${pcat}" "${member_dirs[$i]}")
  fi
done
publish_out="$(python3 -I -c "${PUBLISH_PY}" "${ROOT_DIR}" ${publish_args[@]+"${publish_args[@]}"})" || {
  log "error: publish setting inspection failed"
  exit 2
}
publish_unreadable=0
while IFS=$'\t' read -r pkind pdir pcat; do
  [ -n "${pkind}" ] || continue
  if [ "${pkind}" = "unreadable" ]; then
    log "error: cannot read package table of ${pdir}/Cargo.toml (${pcat})"
    publish_unreadable=1
  elif [ "${pcat}" = "段階 1" ]; then
    log "error: publish setting does not match the stage: ${pdir} (${pcat}): expected publish.workspace = true"
    violations=$((violations + 1))
  else
    log "error: publish setting does not match the stage: ${pdir} (${pcat}): expected publish = false (not inherited from the workspace)"
    violations=$((violations + 1))
  fi
# here-string: 中身は crate のディレクトリ名と区分だけで、秘密値の登録簿の値は含まない（Claude の読み。#6203 の扱いに揃える）。
done <<<"${publish_out}"
if [ "${publish_unreadable}" -ne 0 ]; then
  exit 2
fi
for member in "${members[@]}"; do
  if ! allowed="$(allowed_deps "${member}")"; then
    log "error: unknown workspace member: ${member} (add it to the allow table after confirming with the owner)"
    violations=$((violations + 1))
    continue
  fi
  dev_allowed="$(dev_only_deps "${member}")"
  deps_out="$(cargo tree "${TREE_ARGS[@]}" -p "${member}" --depth 1)"
  # normal・build の辺に現れる依存（dev の許可の対象外）
  prod_out="$(cargo tree "${PROD_ARGS[@]}" -p "${member}" --depth 1)"
  prod_deps=" "
  while IFS= read -r pline; do
    [ -n "${pline}" ] && prod_deps="${prod_deps}${pline%% *} "
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"${prod_out}"
  while IFS= read -r line; do
    [ -n "${line}" ] || continue
    dep="${line%% *}"
    [ "${dep}" = "${member}" ] && continue
    case "${dep}" in
      fandhe-auth-*) ;;
      *) continue ;;
    esac
    ok=0
    for a in ${allowed}; do
      [ "${a}" = "${dep}" ] && ok=1
    done
    if [ "${ok}" -eq 0 ]; then
      # dev だけで現れる依存（normal・build の辺に無い）に限り、dev_only_deps の許可を使う
      case "${prod_deps}" in
        *" ${dep} "*) ;;
        *)
          for a in ${dev_allowed}; do
            [ "${a}" = "${dep}" ] && ok=1
          done
          ;;
      esac
    fi
    if [ "${ok}" -eq 0 ]; then
      log "error: forbidden dependency: ${member} -> ${dep}"
      violations=$((violations + 1))
    else
      # 区分による追加の拒否（許可表を緩めない）: 試験専用でない member から試験専用の member への辺（LIB-2・LIB-4・LIB-6）。
      mcat_m="$(category_of_crate "${member}" || true)"
      dcat_d="$(category_of_crate "${dep}" || true)"
      if [ "${dcat_d}" = "試験専用" ] && [ -n "${mcat_m}" ] && [ "${mcat_m}" != "試験専用" ]; then
        log "error: forbidden dependency by category: ${member} (${mcat_m}) -> ${dep} (試験専用)"
        violations=$((violations + 1))
      fi
    fi
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"${deps_out}"
done

# 推移の到達の検査（LIB-4・LIB-6。形は Claude の案）。上の直接の辺の検査は fandhe-auth-* でない crate の経由を見ない。
test_only=" "
non_test=()
for member in "${members[@]}"; do
  case "$(category_of_crate "${member}" || true)" in
    "試験専用") test_only="${test_only}${member} " ;;
    "段階 1" | "段階 2") non_test+=("${member}") ;;
  esac
done
# reachable_test_only <crate>: 依存解決に現れる試験専用の crate 名を 1 行ずつ返す。cargo の失敗・起点の行が無い出力は失敗。
# awk は途中で exit しない（#7537）。
reachable_test_only() {
  local out
  out="$(cargo tree "${TREE_ARGS[@]}" -p "$1")" || return 2
  printf '%s\n' "${out}" | awk -v want="${test_only}" -v root="$1" '
    BEGIN { n = split(want, w, " "); for (i = 1; i <= n; i++) t[w[i]] = 1 }
    $1 == root { found = 1 }
    ($1 in t) && !($1 in seen) { seen[$1] = 1; print $1 }
    END { exit found ? 0 : 2 }'
}
# 陽性対照: 試験専用の crate を起点にすると自分の名前が返る（名前の照合が働くことだけを確かめる）。
control="${test_only# }"
control="${control%% *}"
if [ -n "${control}" ]; then
  if ! hits="$(reachable_test_only "${control}")" || [[ " ${hits//$'\n'/ } " != *" ${control} "* ]]; then
    log "error: test-only reachability inspection failed (positive control: ${control})"
    exit 2
  fi
fi
for member in ${non_test[@]+"${non_test[@]}"}; do
  if ! hits="$(reachable_test_only "${member}")"; then
    log "error: test-only reachability inspection failed: ${member}"
    exit 2
  fi
  # hits は crate 名だけ（空白・glob の文字を含まない）。
  for dep in ${hits}; do
    log "error: test-only crate is reachable from a non-test crate: ${member} -> ... -> ${dep}"
    violations=$((violations + 1))
  done
done

if [ "${violations}" -ne 0 ]; then
  log "crate dependency direction check failed (${violations} violation(s))"
  exit 1
fi
log "crate dependency direction ok (${#members[@]} members, crate mapping table: ${map_count} rows, publish: $((${#publish_args[@]} / 2)) manifests, test-only reachability: ${#non_test[@]} crates)"
