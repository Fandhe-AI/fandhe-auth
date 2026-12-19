#!/usr/bin/env bash
# openssl-sys の `vendored` feature が依存解決に 0 件であることを `cargo tree -e features` で検査する（TASK-667 (1/4)・DPOL-13）。
# D-2026-10-17-34 の (1): `vendored` は採らない。版は固定できるが、脆弱性の修正が OS の更新で直らず再ビルドが要るため。
# 検査を外す引数・環境変数は作らない（DPOL-30〜32）。呼び出し元: scripts/lint.sh・`make no-vendored`。
#
# 検出の規則（どれか 1 件でも違反。安全側）:
#   R1: `openssl-sys feature "vendored"`（DPOL-13 の本体）
#   R2: `openssl feature "vendored"`（openssl-sys/vendored を有効にする上流の経路）
#   R3: package `openssl-src`（vendored の build 依存が木に入った痕跡）
# 走査 A は本番の feature 構成（既定の feature + 環境変数 PROD_FEATURES）で、試験専用メンバーを除いた本番対象のメンバーだけを起点にし、合否に入る。
# PROD_FEATURES は dependency-policy.md の手順と同じ `<crate>/<feature>` のカンマ区切り（無ければ空）。本番で有効にする非既定 feature を足す変更では、
# 同じ変更で PROD_FEATURES の既定（CI・make の呼び出し側）も更新する。PROD_FEATURES は検査を足すだけで、外す効果は無い。形式が違う値は検査不能（2）。
# 試験専用メンバー（TEST_ONLY_PKGS）は自身の normal・build 依存が残るため、含めると試験専用 crate だけの vendored を本番の違反として
# 落としてしまう。そのため合否の起点から外し、含めた走査 C は参考の警告だけにする（合否に入れない）。
# メンバーの分類は TEST_ONLY_PKGS と PROD_PKGS の 2 表で持ち、workspace のメンバーがどちらにも無い、または両方にあれば検査不能（2）で止める
# （分類の漏れで本番のメンバーが合否から外れる道を塞ぐ）。新しいメンバーはどちらかに足す。本番の crate が試験専用 crate に依存しても、
# その依存の木は走査 A に含まれる。走査 B は --all-features の上位集合で、参考の警告だけ出し合否に入れない
# （optional の feature の後ろに隠した vendored の早期発見用）。dependency-policy.md は本番の依存の監査に --all-features を使わないと
# 定めるため、試験専用 feature だけの経路で本番の違反として落とさない。
# B は依存の列挙にだけ使い、ビルド・clippy には使わない（DPOL-31。check-crate-deps.sh と同じ扱い）。
# 本番の範囲は normal・build（dev は見ない）。`cargo tree -i` は一致が無いと非 0 のため使わない。
# 実行のたびに、R4 の設定の読み取りを最初の Cargo の前に済ませ（include 等は Cargo を起動せず 2）、自己試験（陰性対照 F1〜F12）を先に流し、検出器が常に 0 を返す状態を防ぐ。
# 出力は件数と規則名だけ。cargo tree の生の出力には絶対パスが入るため出さない。
# 限界: dev の依存・別 workspace の crates/trial-deps/fuzz・組込み先の最終バイナリは対象外。
#
# 動的リンクと版の記録の対応（TASK-667 (2/4)・DPOL-13）:
#   R4: 静的リンクを強いる設定が無いこと（合否）。openssl-sys の build script は環境変数 OPENSSL_STATIC と <TARGET>_OPENSSL_STATIC を見て、
#       `0` 以外なら静的にリンクする。pkg-config crate は変数が存在すれば値が `0` でも静的リンクを選ぶため、値によらず違反にする。`vendored` でなくても配備先の OpenSSL へ動的にリンクしない道になるため、検査の環境変数と
#       repo の `.cargo/config.toml`・`.cargo/config` の `[env]` のキー（TOML を構造として読み、引用キーのエスケープを復号した後の名前）の
#       `OPENSSL_STATIC` と `<TARGET>_OPENSSL_STATIC` を値によらず違反にする（安全側）。コメントや他の設定値の中の文字列は数えない。
#       TOML が読めない・不正なら検査不能（2）。名前と値は出さず件数だけ出す。
#       PKG_CONFIG_ALL_STATIC も存在だけで静的を選ぶため同じく違反にする（上流が読む名前の正確な一覧と、多めに数える分は count_static_env のコメント）。同じ .cargo に config と config.toml が
#       共存する場合は両方を検査する（片方が消えると残りが有効になるため。dependency-policy.md の配置禁止に合わせ、優先順位で無視される側も見ない道を作らない）。
#       `include` のキー（Cargo の設定の読み込み。Cargo が受ける形（配列・テーブルの配列）に加え、受けない形も安全側に止める）がある設定は、読み込み先を追わず検査不能（2。"include is not supported"）。
#       `[env]` が存在してテーブルでない（`env = []` 等）場合は検査不能（2）。
#   報告: 本番の依存の木の openssl-sys の件数（package ごと。(*) の付記は除いて重複排除）を出す（参考。合否に入れない）。
#       依存の木だけではリンク方式（動的か静的か）を断定できない。1 件以上なら版の記録の要否と最終バイナリのリンク方式の確認は
#       組込み先で行う（本体は記録を持たない。D-2026-10-30-1）。0 件なら本体の依存の木から組込み先の記録に載せるものは無い。
#   限界: 親ディレクトリ・CARGO_HOME の cargo 設定と --config の指定は呼び出し側の環境のため見ない。配備先に静的ライブラリしか無い場合と
#       最終バイナリのリンクの実機での確認（ldd 等）は組込み先の担当。
#
# 終了コード: 0 合格 / 1 違反または自己試験の異常 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

# 本番対象から外す試験専用メンバー（Cargo.toml の注記・check-crate-deps.sh の試験専用の表と同じ。TASK-667）。
TEST_ONLY_PKGS=(
  fandhe-auth-rp-stub
  fandhe-auth-console-stub
  fandhe-auth-it-harness
  fandhe-auth-e2e-harness
  fandhe-auth-load-harness
  fandhe-auth-trial-deps
  fandhe-auth-adapter-pg
  fandhe-auth-minimal-host
)
EXCLUDE_ARGS=()
for p in "${TEST_ONLY_PKGS[@]}"; do EXCLUDE_ARGS+=(--exclude "${p}"); done

# 本番対象のメンバー（段階 1・段階 2 の枠。db-tests は契約の試験の crate だが本番側に置き、合否に入れる＝安全側）。
PROD_PKGS=(
  fandhe-auth-core
  fandhe-auth-secret
  fandhe-auth-db-tests
  fandhe-auth-client
  fandhe-auth-plugin-oidc
  fandhe-auth-backend
)

# build_feature_args <PROD_FEATURES 相当の文字列>: FA に `--features` の引数を作る。空なら空配列。
# 形式は `<crate>/<feature>` のカンマ区切り（dependency-policy.md）。違えば検査不能（2）。
FA=()
build_feature_args() {
  FA=()
  [ -z "$1" ] && return 0
  # 文字列全体を bash の正規表現で照合する（grep は行ごとのため、改行入りの値の 1 行目だけが通り得る）。
  # 区切り（カンマ）・空要素・`/` の有無・空白と制御文字（改行・CR・タブ等）は拒否する。名前の文字の妥当性（`+` 等）と
  # 未知の feature は Cargo に任せる（未知の feature は cargo tree の失敗として run_tree が 2 にする）。
  local c='[^[:space:][:cntrl:],/]'
  local re="^${c}+/${c}+(,${c}+/${c}+)*\$"
  if ! [[ "$1" =~ $re ]]; then
    log "error: PROD_FEATURES must be comma-separated <crate>/<feature>; cannot inspect"
    exit 2
  fi
  FA=(--features "$1")
}

# prod_tree <dir> <locked|offline> <features>: 走査 A の木（本番メンバーだけを起点。features は PROD_FEATURES 形式）。
prod_tree() {
  build_feature_args "$3"
  run_tree "$1" "$2" --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"}
}

# check_member_classification: workspace のメンバーが PROD_PKGS・TEST_ONLY_PKGS のどちらか 1 つだけにあることを確かめる。
check_member_classification() {
  local out line name rest p known
  out="$(run_tree "${ROOT_DIR}" locked --workspace --depth 0)" || exit 2
  for p in "${PROD_PKGS[@]}"; do
    for known in "${TEST_ONLY_PKGS[@]}"; do
      if [ "${p}" = "${known}" ]; then
        log "error: member classified as both production and test-only: ${p}; cannot inspect"
        exit 2
      fi
    done
  done
  while IFS= read -r line; do
    name="${line%% *}"
    rest="${line#* }"
    case "${rest}" in v[0-9]*) ;; *) continue ;; esac
    known=0
    for p in "${PROD_PKGS[@]}" "${TEST_ONLY_PKGS[@]}"; do
      [ "${p}" = "${name}" ] && known=1
    done
    if [ "${known}" -eq 0 ]; then
      log "error: workspace member not classified (add to PROD_PKGS or TEST_ONLY_PKGS): ${name}; cannot inspect"
      exit 2
    fi
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"${out}"
}

# RP 向け crate（TASK-669 3/4・DPOL-17・DPOL-18）。走査の範囲の根に入っていることを求める表。
RP_PKGS=(fandhe-auth-client)

# rp_missing <根の一覧（`<名> v<版> ...` の行）>: 一覧に無い RP 向け crate 名を出す。表か一覧が空なら終了コード 2。
rp_missing() {
  local p
  [ "${#RP_PKGS[@]}" -gt 0 ] || return 2
  [ -n "$1" ] || return 2
  for p in "${RP_PKGS[@]}"; do
    case $'\n'"$1"$'\n' in *$'\n'"${p} v"[0-9]*) ;; *) printf '%s\n' "${p}" ;; esac
  done
}

# check_rp_scope: 走査と同じ引数（build_feature_args の後に呼ぶ）の根の一覧に RP 向け crate があることを確かめる。無ければ 2。
check_rp_scope() {
  local roots missing rc=0
  roots="$(run_tree "${ROOT_DIR}" locked --workspace "${EXCLUDE_ARGS[@]}" ${FA[@]+"${FA[@]}"} --depth 0)" || exit 2
  missing="$(rp_missing "${roots}")" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    log "error: cannot read scan roots; cannot inspect"
    exit 2
  fi
  if [ -n "${missing}" ]; then
    printf '%s\n' "${missing}" | while read -r p; do log "error: RP crate not in the inspected scope (${p}); cannot inspect"; done
    exit 2
  fi
  log "RP scope: ${RP_PKGS[*]}"
}

# rp_mkws <dir> <member...>: 名前だけの偽 member から成る workspace を作る（最後の引数以外は members）。失敗は 2。
rp_mkws() {
  local d="$1" m
  shift
  if ! mkdir -p "${d}" 2>/dev/null; then
    log "error: cannot write fixture; cannot inspect"
    exit 2
  fi
  for m in "$@"; do
    if ! mkdir -p "${d}/${m}/src" 2>/dev/null ||
      ! printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "${m}" 2>/dev/null >"${d}/${m}/Cargo.toml" ||
      ! : 2>/dev/null >"${d}/${m}/src/lib.rs"; then
      log "error: cannot write fixture; cannot inspect"
      exit 2
    fi
  done
}

# rp_selftest: 判定の合成の試験と、偽 workspace での実際の cargo tree の試験。期待と違えば 1。WORK を使う。
rp_selftest() {
  local rp="${RP_PKGS[0]}" r rc d roots
  local L=$'other v0.1.0 (/x)\n'"${rp} v0.1.0 (/x)"
  r="$(rp_missing "${L}")" || { log "FAIL selftest RP1: rc"; exit 1; }
  [ -z "${r}" ] || { log "FAIL selftest RP1: false missing"; exit 1; }
  r="$(rp_missing $'other v0.1.0 (/x)')" || { log "FAIL selftest RP2: rc"; exit 1; }
  [ "${r}" = "${rp}" ] || { log "FAIL selftest RP2: not detected"; exit 1; }
  r="$(rp_missing "${rp}-x v0.1.0 (/x)"$'\n'"x${rp} v0.1.0 (/x)")" || { log "FAIL selftest RP3: rc"; exit 1; }
  [ "${r}" = "${rp}" ] || { log "FAIL selftest RP3: similar name accepted"; exit 1; }
  rc=0
  rp_missing "" >/dev/null || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest RP4: empty list"; exit 1; }
  rc=0
  (RP_PKGS=() && rp_missing "${L}" >/dev/null) || rc=$?
  [ "${rc}" -eq 2 ] || { log "FAIL selftest RP5: empty table"; exit 1; }
  # 実際の cargo tree: 含む → 不足なし、--exclude → 不足、members に無い → 不足
  d="${WORK}/rpfx"
  rp_mkws "${d}/a" "${rp}" other
  printf '[workspace]\nmembers = ["%s", "other"]\nresolver = "3"\n' "${rp}" >"${d}/a/Cargo.toml" 2>/dev/null || { log "error: cannot write fixture; cannot inspect"; exit 2; }
  rp_roots "${d}/a" || exit 2
  roots="${RPR}"
  r="$(rp_missing "${roots}")" || { log "FAIL selftest RP6: rc"; exit 1; }
  [ -z "${r}" ] || { log "FAIL selftest RP6: member not found"; exit 1; }
  rp_roots "${d}/a" --exclude "${rp}" || exit 2
  r="$(rp_missing "${RPR}")" || { log "FAIL selftest RP7: rc"; exit 1; }
  [ "${r}" = "${rp}" ] || { log "FAIL selftest RP7: exclude not detected"; exit 1; }
  printf '[workspace]\nmembers = ["other"]\nexclude = ["%s"]\nresolver = "3"\n' "${rp}" >"${d}/a/Cargo.toml" 2>/dev/null || { log "error: cannot write fixture; cannot inspect"; exit 2; }
  rp_roots "${d}/a" || exit 2
  r="$(rp_missing "${RPR}")" || { log "FAIL selftest RP8: rc"; exit 1; }
  [ "${r}" = "${rp}" ] || { log "FAIL selftest RP8: non-member not detected"; exit 1; }
  log "selftest ok (RP1-RP8)"
}

# rp_roots <dir> [追加引数...]: 偽 workspace の根の一覧を RPR に入れる。失敗は 1 以上の終了コード（cargo の生の出力は出さない）。
rp_roots() {
  local dir="$1"
  shift
  RPR=""
  if ! RPR="$({ cd "${dir}" && cargo tree --offline -e normal,build --target all --workspace --depth 0 --prefix none --format '{p}' "$@"; } 2>/dev/null)"; then
    log "error: cargo tree failed for RP fixture; cannot inspect"
    return 2
  fi
}

# run_tree <dir> <locked|offline> [追加引数...]: cargo tree の出力を stdout に返す。失敗は 2（生の出力は出さない）。
# 失敗の原因は分類名だけ出す（絶対パス・認証情報を含み得る生の stderr は出さない）。
run_tree() {
  local dir="$1" mode="$2" out flag="--offline" err="${WORK}/tree.err" kind="other"
  shift 2
  [ "${mode}" = "locked" ] && flag="--locked"
  if ! out="$({ { cd "${dir}" && cargo tree "${flag}" -e features,normal,build --target all --prefix none "$@"; } 2>"${err}"; } 2>/dev/null)"; then
    if grep -qi 'lock file' "${err}" 2>/dev/null; then
      kind="lockfile"
    elif grep -qiE 'failed to (download|get|fetch)|network|registry|index' "${err}" 2>/dev/null; then
      kind="fetch"
    elif grep -qiE 'failed to (parse|load) manifest|could not find|no matching package' "${err}" 2>/dev/null; then
      kind="manifest"
    fi
    log "error: cargo tree failed (${dir##*/}, cause: ${kind}); cannot inspect"
    exit 2
  fi
  printf '%s\n' "${out}"
}

# count_rule <R1|R2|R3> <tree_output>: 規則に当たる行数を返す。(*) 等の付記は後ろの空白から許す。
count_rule() {
  local rule="$1" tree="$2" line n=0
  while IFS= read -r line; do
    case "${rule}" in
      R1) case "${line}" in 'openssl-sys feature "vendored"' | 'openssl-sys feature "vendored" '*) n=$((n + 1)) ;; esac ;;
      R2) case "${line}" in 'openssl feature "vendored"' | 'openssl feature "vendored" '*) n=$((n + 1)) ;; esac ;;
      R3) case "${line}" in 'openssl-src v'*) n=$((n + 1)) ;; esac ;;
    esac
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"${tree}" || return 2
  echo "${n}"
}

# count_static_env [前置コマンド...]: 環境変数のうち、名前が次のどれかの形のものの数を返す（R4。count_static_config の `[env]` のキーも同じ規則）。
#   (a) 接頭辞なし: OPENSSL_STATIC・PKG_CONFIG_ALL_STATIC
#   (b) 末尾一致: <TARGET>_OPENSSL_STATIC・<TARGET>_PKG_CONFIG_ALL_STATIC（HOST_・TARGET_ の接頭辞の形を含む）
#   (c) 接尾辞: OPENSSL_STATIC_<target>・PKG_CONFIG_ALL_STATIC_<target>（<target> は `-` のままでも `_` でもよい）
# 上流が実際に読む名前（openssl-sys 0.9.117 の build/main.rs、pkg-config 0.3.34 の lib.rs で確認）:
#   openssl-sys: `OPENSSL_STATIC` と、<TARGET> を大文字にして `-` を `_` に替えた <TARGET>_OPENSSL_STATIC の 2 つ（env 関数）。
#   pkg-config: infer_static が `<LIB>_STATIC`（OPENSSL_STATIC。接頭辞なし）と PKG_CONFIG_ALL_STATIC を接頭辞なしで読むだけ。
#     targeted_env_var（PKG_CONFIG_PATH 等の他の変数用）がターゲット付きで読む形は、接尾辞の <VAR>_<target>（`-` のままと `_` に替えた形）と
#     HOST_・TARGET_ の接頭辞。infer_static はこれを通さないが、上流の版が変わっても漏らさないよう (c) も数える。
#   <TARGET>_PKG_CONFIG_ALL_STATIC と、ハイフン入りの名前は上流が読まない。見えれば安全側に多めに数える分で、検査契約の中心ではない。
# 上流の版を上げたら、読む名前の形（上の 2 crate の箇所）が変わっていないか確かめ直す。
# pkg-config crate は存在だけで静的を選ぶため、値が `0` でも数える。名前も値も出さない。値は判定に使わず、eval やコマンドの引数にも展開しない。
# bash の変数名にならない名前も見落とさないよう、compgen ではなく python の os.environ で列挙する。
# 前置コマンドは試験用（env -i で子の環境を作る）。bash を経ず、解決済みの Python の実体（PY）を直接起動する。
# 出力が数字でなければ検査不能（2）。python が 0 で何も出さない場合を 0 件として扱わない（fail-closed）。
count_static_env() {
  local c
  c="$("$@" "${PY}" -I -c '
import os
n = 0
for k in os.environ:
    if k in ("OPENSSL_STATIC", "PKG_CONFIG_ALL_STATIC") or k.endswith(("_OPENSSL_STATIC", "_PKG_CONFIG_ALL_STATIC")) or k.startswith(("OPENSSL_STATIC_", "PKG_CONFIG_ALL_STATIC_")):
        n += 1
print(n)
' 2>/dev/null)" || return 2
  case "${c}" in '' | *[!0-9]*) return 2 ;; esac
  echo "${c}"
}

# count_static_config <root>: <root>/.cargo/config.toml・config の `[env]` のキーのうち、count_static_env と同じ規則の名前
# （OPENSSL_STATIC・PKG_CONFIG_ALL_STATIC、末尾一致 _OPENSSL_STATIC・_PKG_CONFIG_ALL_STATIC、接尾辞 OPENSSL_STATIC_<target>・PKG_CONFIG_ALL_STATIC_<target>）の数を返す
# （`include` のキーがあれば検査不能）。Python は resolve_python が解決した ${PY} を使う。
# （R4。値が 0 でも数える＝安全側）。TOML を tomllib で構造として読み、復号後のキー名で判定する。コメント・他の値の文字列は数えない。
# 読めない・TOML として不正なファイルは検査不能（2）。python の診断（パスを含み得る）は出さない。
count_static_config() {
  local f c rc n=0
  # .cargo 自体を先に確かめる。検索権限（x）が無いと配下の -e・-L が偽になり、設定が有っても「0 件」で通ってしまう（fail-closed）。
  # ディレクトリでない（通常のファイル・リンク切れ等）も、設定ファイルのリンク切れを 2 にする扱いと同じく安全側に止める。
  # 一覧の読み取り（r）は名前を指定した参照に要らないため求めない。
  if [ -e "$1/.cargo" ] || [ -L "$1/.cargo" ]; then
    [ -d "$1/.cargo" ] || return 2
    [ -x "$1/.cargo" ] || return 2
  fi
  # 優先順位で片方が無視されても、消えると残りが有効になるため、存在する両方のファイルを検査する（安全側）。
  for f in "$1/.cargo/config" "$1/.cargo/config.toml"; do
    # リンク切れのシンボリックリンクは -e が偽になるため -L も見て、読み取り検査（失敗は 2）へ進める。
    [ -e "${f}" ] || [ -L "${f}" ] || continue
    {
    [ -r "${f}" ] || return 2
    rc=0
    c="$("${PY}" -I -c '
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as fh:
        d = tomllib.load(fh)
except Exception:
    sys.exit(2)
# Cargo の include（Cargo が受ける形（配列・テーブルの配列）に加え、受けない形も安全側に止める。どの形でもキー名は include）は読み込み先を追わず、検査不能（3 を bash が 2 にする）。
if "include" in d:
    sys.exit(3)
e = d.get("env", {})
if not isinstance(e, dict):
    sys.exit(2)
n = sum(1 for k in e if k in ("OPENSSL_STATIC", "PKG_CONFIG_ALL_STATIC") or k.endswith(("_OPENSSL_STATIC", "_PKG_CONFIG_ALL_STATIC")) or k.startswith(("OPENSSL_STATIC_", "PKG_CONFIG_ALL_STATIC_")))
print(n)
' "${f}" 2>/dev/null)" || rc=$?
    if [ "${rc}" -eq 3 ]; then
      log "error: cargo config include is not supported (loaded files are not followed); cannot inspect"
      return 2
    fi
    [ "${rc}" -eq 0 ] || return 2
    case "${c}" in '' | *[!0-9]*) return 2 ;; esac
    n=$((n + c))
    }
  done
  echo "${n}"
}

# count_openssl_sys <tree>: 木に出る openssl-sys の package の数。参考の報告用。feature 行は数えず、(*)（重複の省略印）等の
# 末尾の付記を除いてから重複を排除する（付記の有無で同じ package が別行になり水増しされるのを防ぐ）。
count_openssl_sys() {
  local line key seen=$'\n' n=0
  while IFS= read -r line; do
    case "${line}" in 'openssl-sys v'*) ;; *) continue ;; esac
    key="${line}"
    while :; do
      case "${key}" in
        *' (*)') key="${key% (*)}" ;;
        *' (proc-macro)') key="${key% (proc-macro)}" ;;
        *) break ;;
      esac
    done
    case "${seen}" in *$'\n'"${key}"$'\n'*) continue ;; esac
    seen="${seen}${key}"$'\n'
    n=$((n + 1))
  # here-string（bash 5.1 未満、または入力がパイプの容量を超えるときは TMPDIR の一時ファイルを使う）: 中身は cargo tree の stdout（crate 名・版・feature 名・path 依存のローカルの絶対パス）で、秘密値の登録簿の値は含まない（Claude の読み）。秘密値には当たらない（2026-12-12 の利用者の答え。#6203）。
  done <<<"$1"
  echo "${n}"
}

# mkpkg <dir> <name> <Cargo.toml の追加本文>: path 依存の偽 crate を作る。[workspace] は repo の workspace に取り込まれないため。
# 書き込みの失敗（ENOSPC 等）は検査不能（2）。set -e の 1 では「違反」と区別できないため明示する。
mkpkg() {
  if ! mkdir -p "$1/src" 2>/dev/null ||
    ! printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n%s\n[workspace]\nresolver = "3"\n' "$2" "$3" 2>/dev/null >"$1/Cargo.toml" ||
    ! : 2>/dev/null >"$1/src/lib.rs"; then
    log "error: cannot write fixture ($2); cannot inspect"
    exit 2
  fi
}

# expect_count <label> <rule> <tree> <eq0|ge1>: 自己試験の期待と違えば 1 で止める。
expect_count() {
  local n
  n="$(count_rule "$2" "$3")" || exit 2
  if [ "$4" = "eq0" ] && [ "${n}" -ne 0 ]; then
    log "FAIL selftest $1: false positive ${2}"
    exit 1
  fi
  if [ "$4" = "ge1" ] && [ "${n}" -lt 1 ]; then
    log "FAIL selftest $1: ${2} not detected"
    exit 1
  fi
}

# f10c_child_count [NAME=VALUE...]: env -i で隔離した子の bash にこのスクリプトを source させ、R4 の環境変数の件数を返す（F10c 用）。
# PATH は最上位の dirname に要る。PY は親で解決済みの実体を渡し、子では resolve_python を呼ばない（shim が HOME 無しで失敗する道を避ける）。
# shellcheck disable=SC2016 # 単引用符の中身は子の bash が展開する（$1 は子の引数）。
f10c_child_count() {
  env -i "PATH=${PATH}" "PY=${PY}" "$@" "${BASH}" -c '. "$1"; count_static_env' _ "${DIR}/check-openssl-vendored.sh" 2>&1
}

selftest() {
  local f="${WORK}/fx" t a b r
  if ! mkdir -p "${f}" 2>/dev/null; then
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  fi
  mkpkg "${f}/openssl-src" "openssl-src" ""
  mkpkg "${f}/openssl-sys" "openssl-sys" $'[features]\nvendored = ["dep:openssl-src"]\n[build-dependencies]\nopenssl-src = { path = "../openssl-src", optional = true }'
  mkpkg "${f}/openssl" "openssl" $'[features]\nvendored = ["openssl-sys/vendored"]\n[dependencies]\nopenssl-sys = { path = "../openssl-sys" }'

  # F1: openssl-sys の vendored を直接有効にする → R1
  mkpkg "${f}/f1" "f1" $'[dependencies]\nopenssl-sys = { path = "../openssl-sys", features = ["vendored"] }'
  t="$(run_tree "${f}/f1" offline)" || exit 2
  expect_count F1 R1 "${t}" ge1

  # F2: openssl 経由の vendored → R1・R2・R3
  mkpkg "${f}/f2" "f2" $'[dependencies]\nopenssl = { path = "../openssl", features = ["vendored"] }'
  t="$(run_tree "${f}/f2" offline)" || exit 2
  for r in R1 R2 R3; do expect_count F2 "${r}" "${t}" ge1; done

  # F3: vendored なしの openssl → 0 件
  mkpkg "${f}/f3" "f3" $'[dependencies]\nopenssl = { path = "../openssl" }'
  t="$(run_tree "${f}/f3" offline)" || exit 2
  for r in R1 R2 R3; do expect_count F3 "${r}" "${t}" eq0; done

  # F4: 依存なし → 0 件
  mkpkg "${f}/f4" "f4" ""
  t="$(run_tree "${f}/f4" offline)" || exit 2
  for r in R1 R2 R3; do expect_count F4 "${r}" "${t}" eq0; done

  # F5: 既定外の feature の後ろに vendored → 走査 A で 0 件、走査 B で検出。cargo tree は feature 行を出さず openssl-src の package だけを出すため R3 で拾う
  mkpkg "${f}/f5" "f5" $'[features]\nx = ["openssl-sys/vendored"]\n[dependencies]\nopenssl-sys = { path = "../openssl-sys" }'
  a="$(run_tree "${f}/f5" offline)" || exit 2
  b="$(run_tree "${f}/f5" offline --all-features)" || exit 2
  for r in R1 R2 R3; do expect_count F5A "${r}" "${a}" eq0; done
  expect_count F5B R3 "${b}" ge1

  # F7: 同じ openssl-sys を normal 依存と dev 依存で共有し、dev 側だけが vendored を要求 → 走査 A（dev を見ない）で 0 件。
  # 辺指定に dev が混入すると本番の依存を誤って違反にするため、その回帰を防ぐ（DPOL-13・resolver は本番と同じ 3）。
  mkpkg "${f}/f7" "f7" $'[dependencies]\nopenssl-sys = { path = "../openssl-sys" }\n[dev-dependencies]\nopenssl-sys = { path = "../openssl-sys", features = ["vendored"] }'
  a="$(run_tree "${f}/f7" offline)" || exit 2
  for r in R1 R2 R3; do expect_count F7A "${r}" "${a}" eq0; done

  # F6: 本番メンバーと試験専用メンバーを含む workspace → 走査 A（--exclude）で 0 件、全メンバーの走査 C で検出
  local w="${f}/f6" tp="${TEST_ONLY_PKGS[0]}"
  if ! mkdir -p "${w}/prod/src" "${w}/${tp}/src" 2>/dev/null ||
    ! printf '[workspace]\nresolver = "3"\nmembers = ["prod", "%s"]\n' "${tp}" 2>/dev/null >"${w}/Cargo.toml" ||
    ! printf '[package]\nname = "prod"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nopenssl-sys = { path = "../../openssl-sys" }\n' 2>/dev/null >"${w}/prod/Cargo.toml" ||
    ! printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nopenssl-sys = { path = "../../openssl-sys", features = ["vendored"] }\n' "${tp}" 2>/dev/null >"${w}/${tp}/Cargo.toml" ||
    ! : 2>/dev/null >"${w}/prod/src/lib.rs" || ! : 2>/dev/null >"${w}/${tp}/src/lib.rs"; then
    log "error: cannot write fixture (f6); cannot inspect"
    exit 2
  fi
  a="$(prod_tree "${w}" offline "")" || exit 2
  b="$(run_tree "${w}" offline --workspace)" || exit 2
  for r in R1 R2 R3; do expect_count F6A "${r}" "${a}" eq0; done
  expect_count F6C R1 "${b}" ge1

  # F8: 本番メンバーの非既定 feature が openssl-sys/vendored を引く → PROD_FEATURES なしは 0 件、PROD_FEATURES ありは走査 A で検出
  local w8="${f}/f8"
  if ! mkdir -p "${w8}/prod8/src" 2>/dev/null ||
    ! printf '[workspace]\nresolver = "3"\nmembers = ["prod8"]\n' 2>/dev/null >"${w8}/Cargo.toml" ||
    ! printf '[package]\nname = "prod8"\nversion = "0.1.0"\nedition = "2021"\n[features]\nx = ["openssl-sys/vendored"]\n[dependencies]\nopenssl-sys = { path = "../../openssl-sys" }\n' 2>/dev/null >"${w8}/prod8/Cargo.toml" ||
    ! : 2>/dev/null >"${w8}/prod8/src/lib.rs"; then
    log "error: cannot write fixture (f8); cannot inspect"
    exit 2
  fi
  a="$(prod_tree "${w8}" offline "")" || exit 2
  for r in R1 R2 R3; do expect_count F8A "${r}" "${a}" eq0; done
  a="$(prod_tree "${w8}" offline "prod8/x")" || exit 2
  expect_count F8B R3 "${a}" ge1

  # F9: PROD_FEATURES の形式検査。改行・CR・タブ・空白・末尾のカンマ入りの値は検査不能（2）で止まる（1 行目だけが通る穴を塞ぐ）
  local bad rc
  for bad in $'prod8/x\nevil' $'prod8/x\r' $'prod8/x\t' $'prod8/x\n' 'prod8/x,' 'prod8 /x' 'prod8'; do
    rc=0
    (build_feature_args "${bad}") 2>/dev/null || rc=$?
    if [ "${rc}" -ne 2 ]; then
      log "FAIL selftest F9: malformed PROD_FEATURES accepted"
      exit 1
    fi
  done
  rc=0
  (build_feature_args "prod8/x,prod8/y,prod8/x+y") 2>/dev/null || rc=$?
  if [ "${rc}" -ne 0 ]; then
    log "FAIL selftest F9: valid PROD_FEATURES rejected"
    exit 1
  fi

  # F10: 静的リンクの環境変数（R4）。env -i で外側の環境（PATH・HOME も）を消し、試験の変数だけを渡して解決済みの Python の実体を直接起動して数える。
  # ハイフンを含む名前（bash の変数名にならない）も数えることを確かめる。
  local ev cnt rc
  for ev in 'OPENSSL_STATIC=1:ge1' 'OPENSSL_STATIC=0:ge1' 'X86_64_UNKNOWN_LINUX_GNU_OPENSSL_STATIC=yes:ge1' 'OPENSSL_STATIC=:ge1' 'PKG_CONFIG_ALL_STATIC=1:ge1' 'x86_64-unknown-linux-gnu_OPENSSL_STATIC=1:ge1' 'aarch64-linux-android_PKG_CONFIG_ALL_STATIC=1:ge1' 'OPENSSL_STATIC_x86_64-unknown-linux-gnu=1:ge1' 'PKG_CONFIG_ALL_STATIC_x86_64_unknown_linux_gnu=1:ge1' 'HOST_PKG_CONFIG_ALL_STATIC=1:ge1' 'OPENSSL_STATICX=1:eq0' 'PKG_CONFIG_ALL_STATICX=1:eq0' 'NOT_OPENSSL_STATIC_X=1:eq0' 'NOT-OPENSSL_STATIC_X=1:eq0'; do
    cnt="$(count_static_env env -i "${ev%:*}")" || exit 2
    case "${cnt}" in '' | *[!0-9]*) log "error: selftest F10: non-numeric count; cannot inspect"; exit 2 ;; esac
    if { [ "${ev##*:}" = "eq0" ] && [ "${cnt}" -ne 0 ]; } || { [ "${ev##*:}" = "ge1" ] && [ "${cnt}" -lt 1 ]; }; then
      log "FAIL selftest F10: static env check wrong (case ${ev##*:})"
      exit 1
    fi
  done

  # F10b: python3 が 0 で終わって何も出さない・数字以外を出すときは検査不能（2）。0 件として扱わない（fail-closed）
  local fk
  for fk in empty junk; do
    # shellcheck disable=SC2016 # 偽スクリプトの $0 は偽の側で展開する（env -i で PATH が無くても動くよう、組み込みの : だけを使う）。
    if ! mkdir -p "${f}/fakepy-${fk}" 2>/dev/null ||
      ! printf '#!/bin/sh\n: >"${0%%/*}/ran"\n' 2>/dev/null >"${f}/fakepy-${fk}/python3" ||
      ! { [ "${fk}" = empty ] && printf 'exit 0\n' || printf 'echo x1\nexit 0\n'; } 2>/dev/null >>"${f}/fakepy-${fk}/python3" ||
      ! chmod +x "${f}/fakepy-${fk}/python3" 2>/dev/null; then
      log "error: cannot write fixture (f10b); cannot inspect"
      exit 2
    fi
    rc=0
    ( PY="${f}/fakepy-${fk}/python3"; count_static_env env -i ) >/dev/null 2>&1 || rc=$?
    if [ "${rc}" -ne 2 ]; then
      log "FAIL selftest F10b: fake python output (${fk}) not treated as cannot-inspect"
      exit 1
    fi
    # 偽の Python が実際に起動したことを目印で確かめる（noexec の場所での起動失敗も 2 になり、空振りで通るのを防ぐ）。
    if [ ! -f "${f}/fakepy-${fk}/ran" ]; then
      log "FAIL selftest F10b: fake python (${fk}) did not run (noexec target dir?); cannot trust selftest"
      exit 1
    fi
  done

  # F10c: 子の bash を、環境に上流が読む正規化した名前（大文字・`-` を `_`）を入れて起動し、スクリプトを source して R4 の環境変数の側を数える。
  # シェルが環境を加工した後に Python が見る経路を通る。出力が数字だけ（source したときに本体が走らず何も出さない）で、件数は厳密に比べる。
  # 子は env -i で隔離する（呼び出し元に別の R4 の対象変数があっても、注入した変数の検出の可否を取り違えない）。
  local out
  rc=0
  out="$(f10c_child_count "X86_64_UNKNOWN_LINUX_GNU_OPENSSL_STATIC=1")" || rc=$?
  if [ "${rc}" -eq 2 ]; then
    log "error: selftest F10c: child exited 2; cannot inspect"
    exit 2
  fi
  if [ "${rc}" -ne 0 ] || [ "${out}" != "1" ]; then
    log "FAIL selftest F10c: normalized target env not counted via sourced shell, or main ran on source"
    exit 1
  fi
  # 対照: 注入しなければちょうど 0（隔離した環境に他の対象が紛れ込まない）
  rc=0
  out="$(f10c_child_count)" || rc=$?
  if [ "${rc}" -eq 2 ]; then
    log "error: selftest F10c: child exited 2; cannot inspect"
    exit 2
  fi
  if [ "${rc}" -ne 0 ] || [ "${out}" != "0" ]; then
    log "FAIL selftest F10c: isolated child env not clean (control)"
    exit 1
  fi
  # 呼び出し元を汚しても、注入した 1 件だけを数える（env -i が外れると 2 になる）
  rc=0
  out="$(OPENSSL_STATIC=1 f10c_child_count "X86_64_UNKNOWN_LINUX_GNU_OPENSSL_STATIC=1")" || rc=$?
  if [ "${rc}" -eq 2 ]; then
    log "error: selftest F10c: child exited 2; cannot inspect"
    exit 2
  fi
  if [ "${rc}" -ne 0 ] || [ "${out}" != "1" ]; then
    log "FAIL selftest F10c: caller environment leaked into isolated child"
    exit 1
  fi

  # F11: repo の .cargo/config の OPENSSL_STATIC（R4）
  local cfg
  if ! mkdir -p "${f}/c1/.cargo" "${f}/c2/.cargo" "${f}/c3/.cargo" "${f}/c4" 2>/dev/null ||
    ! printf '[env]\nOPENSSL_STATIC = "1"\n' 2>/dev/null >"${f}/c1/.cargo/config.toml" ||
    ! printf '[env]\nOPENSSL_STATIC = { value = "1", force = true }\n' 2>/dev/null >"${f}/c2/.cargo/config.toml" ||
    ! printf '[env]\nOTHER = "1"\n' 2>/dev/null >"${f}/c3/.cargo/config.toml" ||
    ! mkdir -p "${f}/c5/.cargo" "${f}/c6/.cargo" "${f}/c7/.cargo" "${f}/c8/.cargo" 2>/dev/null ||
    ! printf '[env]\n"OPENSSL_\\u0053TATIC" = "1"\n' 2>/dev/null >"${f}/c5/.cargo/config.toml" ||
    ! printf '# OPENSSL_STATIC = "1"\n[env]\nOTHER = "OPENSSL_STATIC"\n' 2>/dev/null >"${f}/c6/.cargo/config.toml" ||
    ! printf 'env.X86_OPENSSL_STATIC = "0"\n' 2>/dev/null >"${f}/c7/.cargo/config.toml" ||
    ! mkdir -p "${f}/c9/.cargo" "${f}/c10/.cargo" 2>/dev/null ||
    ! printf '[env]\nPKG_CONFIG_ALL_STATIC = "1"\n' 2>/dev/null >"${f}/c9/.cargo/config.toml" ||
    ! printf '[env]\nOPENSSL_STATIC = "1"\n' 2>/dev/null >"${f}/c10/.cargo/config.toml" ||
    ! printf '[env]\nOTHER = "1"\n' 2>/dev/null >"${f}/c10/.cargo/config" ||
    ! printf '[env\nOPENSSL_STATIC = 1\n' 2>/dev/null >"${f}/c8/.cargo/config.toml" ||
    ! mkdir -p "${f}/c11/.cargo" "${f}/c12/.cargo" "${f}/c13/.cargo" "${f}/c14/.cargo" 2>/dev/null ||
    ! printf '[env]\nOPENSSL_STATIC_x86_64 = "1"\nPKG_CONFIG_ALL_STATICX = "1"\n' 2>/dev/null >"${f}/c14/.cargo/config.toml" ||
    ! printf '[env]\nOPENSSL_STATIC = "1"\n' 2>/dev/null >"${f}/c13/.cargo/config" ||
    ! ln -s missing-target "${f}/c13/.cargo/config.toml" 2>/dev/null ||
    ! printf '[env]\nOTHER = "1"\n' 2>/dev/null >"${f}/c11/.cargo/config.toml" ||
    ! printf '[env]\nOPENSSL_STATIC = "1"\n' 2>/dev/null >"${f}/c11/.cargo/config" ||
    ! printf 'env = []\n' 2>/dev/null >"${f}/c12/.cargo/config.toml"; then
    log "error: cannot write fixture (f11); cannot inspect"
    exit 2
  fi
  for cfg in c1:ge1 c2:ge1 c3:eq0 c4:eq0 c5:ge1 c6:eq0 c7:ge1 c9:ge1 c10:ge1 c11:ge1 c14:ge1; do
    cnt="$(count_static_config "${f}/${cfg%%:*}")" || exit 2
    if { [ "${cfg##*:}" = "eq0" ] && [ "${cnt}" -ne 0 ]; } || { [ "${cfg##*:}" = "ge1" ] && [ "${cnt}" -lt 1 ]; }; then
      log "FAIL selftest F11: static config check wrong (${cfg%%:*})"
      exit 1
    fi
  done

  # F11b: TOML として不正な設定は検査不能（2）で止まる（構文・読み取りの失敗を 0 件に丸めない）
  for cfg in c8 c12 c13; do
    rc=0
    count_static_config "${f}/${cfg}" >/dev/null 2>&1 || rc=$?
    if [ "${rc}" -ne 2 ]; then
      log "FAIL selftest F11: invalid config not treated as cannot-inspect (${cfg})"
      exit 1
    fi
  done

  # F11c: .cargo/config の include（Cargo が受ける形（配列・テーブルの配列）に加え、受けない形も安全側に止める）は読み込み先を追わず検査不能（2）。include が無ければ従来どおり（0 件）
  local ic
  mkdir -p "${f}/i1/.cargo" "${f}/i2/.cargo" "${f}/i3/.cargo" "${f}/i4/.cargo" "${f}/i5/.cargo" "${f}/i6/.cargo" 2>/dev/null || { log "error: cannot write fixture (f11c); cannot inspect"; exit 2; }
  if ! printf 'include = "extra.toml"\n' 2>/dev/null >"${f}/i1/.cargo/config.toml" ||
    ! printf 'include = ["a.toml", "b.toml"]\n' 2>/dev/null >"${f}/i2/.cargo/config.toml" ||
    ! printf '[[include]]\npath = "a.toml"\noptional = true\n' 2>/dev/null >"${f}/i3/.cargo/config.toml" ||
    ! printf '[include]\npath = "a.toml"\n' 2>/dev/null >"${f}/i4/.cargo/config" ||
    ! printf 'include = [{ path = "a.toml" }]\n' 2>/dev/null >"${f}/i5/.cargo/config.toml" ||
    ! printf '[env]\nOTHER = "1"\n' 2>/dev/null >"${f}/i6/.cargo/config.toml" ||
    ! mkdir -p "${f}/i7/.cargo" "${f}/i8/.cargo" "${f}/i9/.cargo" 2>/dev/null ||
    ! printf '"include" = ["a.toml"]\n' 2>/dev/null >"${f}/i7/.cargo/config.toml" ||
    ! printf 'include.path = "a.toml"\n' 2>/dev/null >"${f}/i8/.cargo/config.toml" ||
    ! printf '"incl\\u0075de" = ["a.toml"]\n' 2>/dev/null >"${f}/i9/.cargo/config.toml"; then
    log "error: cannot write fixture (f11c); cannot inspect"
    exit 2
  fi
  for ic in i1 i2 i3 i4 i5 i7 i8 i9; do
    rc=0
    count_static_config "${f}/${ic}" >/dev/null 2>&1 || rc=$?
    if [ "${rc}" -ne 2 ]; then
      log "FAIL selftest F11c: config include not treated as cannot-inspect (${ic})"
      exit 1
    fi
  done
  cnt="$(count_static_config "${f}/i6")" || exit 2
  if [ "${cnt}" -ne 0 ]; then
    log "FAIL selftest F11c: false positive without include"
    exit 1
  fi

  # F11d: .cargo 自体が読めない（検索権限なし）・ディレクトリでない・リンク切れは検査不能（2）。0 件に丸めない（fail-closed）
  local pr
  if ! mkdir -p "${f}/n1/.cargo" "${f}/n2" "${f}/n3" 2>/dev/null ||
    ! printf '[env]\nOPENSSL_STATIC = "1"\n' 2>/dev/null >"${f}/n1/.cargo/config.toml" ||
    ! : 2>/dev/null >"${f}/n2/.cargo" ||
    ! ln -s missing "${f}/n3/.cargo" 2>/dev/null ||
    ! chmod 000 "${f}/n1/.cargo" 2>/dev/null; then
    log "error: cannot write fixture (f11d); cannot inspect"
    exit 2
  fi
  rc=0
  if [ ! -x "${f}/n1/.cargo" ]; then
    count_static_config "${f}/n1" >/dev/null 2>&1 || rc=$?
    pr=2
  else
    # root 等は権限が効かず設定が読める。0 件に丸められないこと（1 以上）だけを確かめる。
    log "info: selftest F11d: search permission not enforced for this user; permission case relaxed"
    cnt="$(count_static_config "${f}/n1" 2>/dev/null)" || rc=$?
    if [ "${rc}" -eq 0 ] && [ "${cnt}" -ge 1 ]; then rc=1; else rc=9; fi
    pr=1
  fi
  chmod u+rwx "${f}/n1/.cargo" 2>/dev/null || true
  if [ "${rc}" -ne "${pr}" ]; then
    log "FAIL selftest F11d: unreadable .cargo not treated as cannot-inspect"
    exit 1
  fi
  for cfg in n2 n3; do
    rc=0
    count_static_config "${f}/${cfg}" >/dev/null 2>&1 || rc=$?
    if [ "${rc}" -ne 2 ]; then
      log "FAIL selftest F11d: non-directory .cargo not treated as cannot-inspect (${cfg})"
      exit 1
    fi
  done

  # F12: openssl-sys の件数の報告。F3（vendored なしの openssl）は 1 以上、F4（依存なし）は 0
  t="$(run_tree "${f}/f3" offline)" || exit 2
  if [ "$(count_openssl_sys "${t}")" -lt 1 ]; then
    log "FAIL selftest F12: openssl-sys not counted"
    exit 1
  fi
  t="$(run_tree "${f}/f4" offline)" || exit 2
  if [ "$(count_openssl_sys "${t}")" -ne 0 ]; then
    log "FAIL selftest F12: openssl-sys false count"
    exit 1
  fi

  # F12b: (*) の付記の有無で同じ package が別行になっても 1 件（feature 行・別名の package は数えない）
  t=$'openssl-sys v0.9.0 (/x/openssl-sys)\nopenssl-sys v0.9.0 (/x/openssl-sys) (*)\nopenssl-sys feature "default"\nopenssl-sys-extras v0.1.0'
  if [ "$(count_openssl_sys "${t}")" -ne 1 ]; then
    log "FAIL selftest F12: duplicate openssl-sys counted"
    exit 1
  fi

  log "selftest ok (F1-F12, F10b, F10c, F11c, F11d)"
}

# F11d の chmod 000 が残っていても消せるよう、先に権限を戻す。
cleanup() { chmod -R u+rwx "${WORK}" 2>/dev/null || true; rm -rf "${WORK}" 2>/dev/null || true; }

# scan_info <ラベル> <追加引数...>: 参考の走査。失敗しても終了コードに影響させず警告だけ出す（A の合否を上書きしない）。
scan_info() {
  local label="$1" t r n
  shift
  if t="$(run_tree "${ROOT_DIR}" locked "$@")"; then
    for r in R1 R2 R3; do
      if ! n="$(count_rule "${r}" "${t}")"; then
        log "warn: scan ${label} (info, not gated) could not be counted; result not affected"
        return 0
      fi
      log "scan ${label} (info, not gated) ${r}: ${n}"
      [ "${n}" -ne 0 ] && log "warn: vendored path found in scan ${label} (${r}); confirm it is not a production dependency"
    done
  else
    log "warn: scan ${label} (info, not gated) could not run; result not affected"
  fi
  return 0
}
# resolve_python: PY に確認済みの Python の実体を解決する。解決できない・実行できないときは検査不能（2）。
resolve_python() {
  # 環境を消した子（試験の env -i）でも動くよう、確認済みの Python の実体を最初に解決する。pyenv・asdf・mise の shim は HOME 等が無いと起動に失敗するため、
  # 試験では名前（python3）ではなくこの実体を直接起動する。解決できない・実行できないときは検査不能（2）。
  PY="$(python3 -I -c 'import sys; print(sys.executable)' 2>/dev/null)" || PY=""
  case "${PY}" in /*) ;; *) PY="" ;; esac
  if [ -z "${PY}" ] || [ ! -x "${PY}" ]; then
    log "error: cannot resolve python3 executable; cannot inspect"
    exit 2
  fi
}

# main: 直接起動したときの本体（引数の拒否・外部コマンドの確認・自己試験・走査の順）。
main() {
  reject_args "$(basename "$0")" "$@"
  # 使う外部コマンドは作業ディレクトリの作成前にすべて確かめる（EXIT トラップの rm の不足で 127 にしない）。
  for c in cargo mktemp mkdir rm grep dirname basename python3 ln env chmod; do
    require_cmd "${c}" || exit 2
  done
  # TOML は構造として読む（引用キーの Unicode エスケープを文字列検索では見落とすため）。tomllib（3.11 以上）が無ければ検査不能（2）。
  if ! python3 -I -c 'import tomllib' >/dev/null 2>&1; then
    log "error: python3 with tomllib (3.11+) required; cannot inspect"
    exit 2
  fi
  resolve_python

  # 生の診断（絶対パス・ホームのパスを含み得る mkdir・mktemp・cd・cargo・redirect の標準エラー）は出さない。
  # 失敗した箇所は固定の英語の文で報告して終了コード 2 にする。出力の抑制は合否を変えず、終了コードで判定する。
  if ! cd "${ROOT_DIR}" 2>/dev/null; then
    log "error: cannot enter repository root; cannot inspect"
    exit 2
  fi

  # R4 の設定の読み取りは、最初の Cargo（selftest）より前に済ませる。Cargo が include の参照先を読んだ後に拒否する順番を避け、
  # include・読み取り不能・不正な TOML は Cargo を起動する前に検査不能（2）で止める。合否の判定とログは selftest・R1〜R3 の後（下）。
  s_env="$(count_static_env)" || exit 2
  s_cfg="$(count_static_config "${ROOT_DIR}")" || {
    log "error: cannot read .cargo config; cannot inspect"
    exit 2
  }

  # 偽 crate は repo の target/ の下に作る。誰でも書ける /tmp の下だと、親の .cargo/config.toml
  # （build.rustc-wrapper 等）を別の利用者に置かれて任意のコードが実行され得るため。
  # 準備の失敗は検査不能（2）。set -e の 1 では「違反」と区別できないため明示する。
  if ! mkdir -p "${ROOT_DIR}/target" 2>/dev/null; then
    log "error: cannot create target/; cannot inspect"
    exit 2
  fi
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/openssl-vendored.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  selftest

  # 走査 A（合否）。検査不能（2）と違反（1）はここで確定し、参考の走査 B より先に返す。
  total=0
  check_member_classification
  tree="$(prod_tree "${ROOT_DIR}" locked "${PROD_FEATURES:-}")" || exit 2
  # 版の記録との対応（参考。合否に入れない）。違反（R1〜R4）で終了する場合でも件数と案内が出るよう、本番の木の取得直後に出す。crate の版は OpenSSL の版ではないため出さない。
  sys_n="$(count_openssl_sys "${tree}")"
  if [ "${sys_n}" -ge 1 ]; then
    log "info: openssl-sys in production tree: ${sys_n} (dependency tree only; confirm version record and final binary link mode in the host)"
  else
    log "info: openssl-sys in production tree: 0 (nothing to record in the host from this tree; final binary link mode is confirmed in the host)"
  fi
  for r in R1 R2 R3; do
    n="$(count_rule "${r}" "${tree}")" || exit 2
    log "scan A ${r}: ${n}"
    total=$((total + n))
  done
  if [ "${total}" -ne 0 ]; then
    log "FAIL: vendored openssl detected in dependency resolution (DPOL-13)"
    exit 1
  fi

  # R4: 静的リンクを強いる設定。読み取り（検査不能の判定）は最初の Cargo の前に済ませてあり、ここでは合否だけを判定する。
  log "scan A R4: $((s_env + s_cfg))"
  if [ $((s_env + s_cfg)) -ne 0 ]; then
    log "FAIL: static OpenSSL link forced (DPOL-13)"
    exit 1
  fi
  # 走査 B（参考）: 本番対象のメンバーの --all-features。非既定 feature の後ろの経路。
  scan_info B --workspace --all-features "${EXCLUDE_ARGS[@]}"
  # 走査 C（参考）: 試験専用メンバーを含む全メンバーの既定 feature。
  scan_info C --workspace
  log "ok: no vendored openssl (DPOL-13)"
}

# source されたときは本体を走らせない（試験が関数だけを使う）。source しても検出の経路と fail-closed の性質は変わらない。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
