#!/usr/bin/env bash
# deny.toml の例外（r-efi@=7.2.0 の LGPL と libfuzzer-sys@=0.4.13 の NCSA）が効く前提を `cargo metadata --locked --all-features` と Cargo.lock で確かめる（TASK-673 (3/6)・TASK-680 2/6・DPOL-22・DPOL-24）。
# 呼び出し元: `make license-exceptions`・scripts/run-dependency-audit.sh（`make audit-run`・定期の監査）。CI へは scripts/lint.sh（`make lint`・lint ジョブ）から呼ばれる。検査を外す引数・環境変数は作らない（DPOL-30〜32）。
# 根拠: 利用者の決定（2026-12-19。AI レビューの P1 への対応の伺い。spec の D-2026-12-19-14 の (3) に記録済み）。cargo-deny の例外は名前と版だけを見るため、
#       出所の差し替え（git・path・[patch]）や式の変化（単独 LGPL）を cargo deny 単独では止められない。ここで補う。
#
# 規則（Claude の読み・案で〔提案〕・暫定。決めるのは人。ACPT-7）。対象は deny.toml の例外の対象の package（名前 r-efi・libfuzzer-sys）を全部:
#   L1 版が例外の版（7.2.0・0.4.13）と一致しない（ビルドメタデータ付き 7.2.0+x も不一致）。
#   L2 source が crates.io の registry でない（git・path・[patch] での差し替えは source が変わる）。
#   L3 license が r-efi では `MIT OR Apache-2.0 OR LGPL-2.1-or-later` の 3 項だけの OR でない（順序の違いは許す。AND・別の項・欠落・license_file だけ・括弧は違反）。
#      libfuzzer-sys では `(MIT OR Apache-2.0) AND NCSA` との完全一致でない。
#   M1 libfuzzer-sys が crates/trial-deps/fuzz 以外の検査する workspace（metadata か Cargo.lock）にある（例外の理由は fuzz の道具に限る）。
#   K1〜K3 Cargo.lock の同じ package で、版・source・checksum（64 桁の 16 進）が合わない。
#   D1〜D6・D9 deny.toml の例外が r-efi@=7.2.0・LGPL-2.1-or-later と libfuzzer-sys@=0.4.13・NCSA の 2 件だけでない（増えた・減った・形が変わった・
#          allow や clarify に LGPL〔D4〕・NCSA〔D9〕が入った・コメント以外の行にバックスラッシュがある。"\u004cGPL…" の形の逃げを塞ぐ）。
#   D7・D8 deny.toml の [licenses] の節の想定外の行（allow の複数行の形・confidence-threshold 以外のキー・別の licenses の見出し・節の外の licenses の語）が D7、
#          allow に既知の一覧（KNOWN_ALLOW）に無い項目があれば D8、allow の配列が閉じない形・配列中の見出しは ID を出さず 2 で止まる。allow の行が無い・2 つ以上ある形も D7。削除・並べ替えと confidence-threshold の値は見ない。
#          [bans] の skip 系・[advisories] の ignore はこの検査の対象外（値は make deny-settings、期限は make deny-expiry）。
#   E1 cargo-deny が自動で読む別の例外のファイル（deny.exceptions.toml・.deny.exceptions.toml・.cargo/deny.exceptions.toml）がある。検査する workspace のディレクトリから
#      リポジトリのルートまでの各ディレクトリで、存在だけで違反にする（未追跡・シンボリックリンク・ディレクトリも含む）。cargo-deny 0.19.8 は --config を渡しても、
#      manifest のディレクトリとその上位の全てのディレクトリにあるこの 3 つの名前を読む（実行で確かめた。リポジトリの外の上位は見ない）。
#   G1 追跡されている Cargo.toml（.agents/ の見本を除く）が、ルートの Cargo.toml でも検査する workspace のメンバーでもない
#      （exclude した Cargo.lock の無い crate など、どの依存の検査も見ないもの）。まだ git add していないものは見ない。
# 利用者の決定（2026-12-31。番号 309。D-2026-12-31-5。#8328 のコメントに記録）: r-efi の 5.3.0 だけを「例外を使わない版」として認める。
#   届いてよいのは試験用の minimal-host だけ（答えの前に示し直した文の範囲。D-2026-12-31-5 の (3)(a)・(4)(a)。N1 の形は Claude の具体化）。
#   L1・K1 は 7.2.0 か 5.3.0 の完全一致（5.3.1・5.3.0+x などは今までどおり違反）。L2・L3・K2・K3 は 5.3.0 にも同じに掛ける。
#   N1 5.3.0 に届く workspace のメンバーが REFI_UNEXCEPTED_MEMBERS 以外（本体の crate を含む。新しいメンバーも違反）。cargo metadata の resolve を
#      辿り、起点のメンバーは dev を含む全ての辺、その先は dev 以外の辺を見る（全 target・--all-features。広めに数える）。
#      `webauthn-`・`openssl` で始まる package に届く場合も、同じ出力の名前（N1 r-efi 5.3.0 <メンバー>）で出す（厳しくする向き。Claude の案）。
#   deny.toml の例外（7.2.0 だけ）と allow は変えないので、5.3.0 は LGPL を使えない。7.2.0 が無く 5.3.0 だけのときは合格（例外が使われないだけ）。
# 例外の対象が依存に 1 つも無いときは合格（例外は使われないだけで、緩みにならない。無いことは情報として出す）。
# 範囲: ルートの workspace と crates/trial-deps/fuzz（別 workspace）。git が追跡する Cargo.lock（.agents/ の見本を除く）がこの 2 つ以外にあれば検査不能（2）。
# 毎回、先に自己試験を流す。出力は規則名・crate 名・版・件数だけ（license・source・パスは出さない。ただし E1 は固定の 3 つの名前の相対パスを出す）。
# 限界: `cargo deny` 単独の実行では例外がそのまま効く（この検査は make lint の中で並べて見る）。.cargo/config の source 置換（vendoring 等）の出所の置換は metadata に出ず見えない（式が変われば
#       L3 で検知する。式が三重のまま中身だけ違う差し替えは残る）。リポジトリの外の上位のディレクトリの例外のファイルは見ない。
#       checksum の値そのものは固定せず形だけ見る。期限（2027-06-12）の切れは make deny-expiry が検出する。発見的な検査で、人のレビュー（TASK-83）の代わりにならない。
# 終了コード: 0 合格 / 1 違反または自己試験の失敗 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

EXC_NAME="r-efi"
EXC_VER="7.2.0"
# 利用者の決定（2026-12-31。番号 309。D-2026-12-31-5。#8328 のコメントに記録）: 例外を使わない版。
# REFI_UNEXCEPTED_MEMBERS はそれに届いてよい workspace のメンバー（空白区切り。試験専用だけ）で、答えの前に示し直した文の範囲（D-2026-12-31-5 の (3)(a)・(4)(a)）。
REFI_UNEXCEPTED_VER="5.3.0"
REFI_UNEXCEPTED_MEMBERS="fandhe-auth-minimal-host"
EXC_CRATE_LINE='crate = "r-efi@=7.2.0"'
EXC_ALLOW_LINE='allow = ["LGPL-2.1-or-later"]'
EXC_REGISTRY='registry+https://github.com/rust-lang/crates.io-index'
EXC_LIC_A="MIT"
EXC_LIC_B="Apache-2.0"
EXC_LIC_C="LGPL-2.1-or-later"
# 2 件目の例外（NCSA）。式は完全一致で、この package は EXC2_WS 以外の workspace に現れてはならない。
EXC2_NAME="libfuzzer-sys"
EXC2_VER="0.4.13"
EXC2_CRATE_LINE='crate = "libfuzzer-sys@=0.4.13"'
EXC2_ALLOW_LINE='allow = ["NCSA"]'
EXC2_LICENSE="(MIT OR Apache-2.0) AND NCSA"
EXC2_WS="crates/trial-deps/fuzz"
# [licenses] allow の既知の項目（DPOL-22 の許可リスト。| 区切り）。足すときは人の承認・記録（DPOL-20・DPOL-22）と同じ PR で直す。
KNOWN_ALLOW="MIT|Apache-2.0|Apache-2.0 WITH LLVM-exception|Unicode-3.0|BSD-3-Clause|ISC|BSD-2-Clause|MPL-2.0|BSL-1.0|CDLA-Permissive-2.0|Zlib"
# 検査する workspace（ルートからの相対）。Cargo.lock の一覧と合わなければ 2。
WORKSPACES=(. crates/trial-deps/fuzz)
EXPECTED_LOCKS=(Cargo.lock crates/trial-deps/fuzz/Cargo.lock)

# pipe_ok <PIPESTATUS の各値>...: パイプの全段が 0 のときだけ 0。
pipe_ok() {
  local st
  for st in "$@"; do
    [ "${st}" -eq 0 ] || return 1
  done
}

# judge_meta <metadata.json>: 違反を 1 行ずつ（L1〜L3 <name> <version>）出す。JSON が壊れている・package が 0 件なら 2。
judge_meta() {
  jq -r --arg name "${EXC_NAME}" --arg v "${EXC_VER}" --arg src "${EXC_REGISTRY}" \
    --arg a "${EXC_LIC_A}" --arg b "${EXC_LIC_B}" --arg c "${EXC_LIC_C}" \
    --arg name2 "${EXC2_NAME}" --arg v2 "${EXC2_VER}" --arg lic2 "${EXC2_LICENSE}" --arg v_un "${REFI_UNEXCEPTED_VER}" '
    def ver: (.version | tostring | gsub("[^A-Za-z0-9.+-]"; "?"));
    if ((.packages | type) != "array") or ((.packages | length) == 0) then error("no packages") else . end
    | .packages[] | select(.name == $name or .name == $name2)
    | (if (if .name == $name then (.version != $v and .version != $v_un) else .version != $v2 end) then "L1 \(.name) \(ver)" else empty end),
      (if .source != $src then "L2 \(.name) \(ver)" else empty end),
      (if (if .name == $name
          then ((.license | type) == "string")
            and (.license | test("^[A-Za-z0-9.+-]+ OR [A-Za-z0-9.+-]+ OR [A-Za-z0-9.+-]+$"))
            and (((.license | split(" ")) | [.[0], .[2], .[4]] | sort) == ([$a, $b, $c] | sort))
          else .license == $lic2 end)
      then empty else "L3 \(.name) \(ver)" end)' "$1" 2>/dev/null | sort -u
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# judge_lock <Cargo.lock>: 違反を 1 行ずつ（K1〜K3 <name> <version>）出す。package が 1 つも読めなければ 2。
judge_lock() {
  awk -v name="${EXC_NAME}" -v ver="${EXC_VER}" -v vun="${REFI_UNEXCEPTED_VER}" -v name2="${EXC2_NAME}" -v ver2="${EXC2_VER}" -v src="${EXC_REGISTRY}" '
    function san(s) { gsub(/[^A-Za-z0-9.+-]/, "?", s); return s }
    function val(s) { sub(/^[a-z]+ = "/, "", s); sub(/"[ \t]*$/, "", s); return s }
    function flush() {
      if (inpkg && nm != "") {
        total++
        if (nm == name || nm == name2) {
          if (nm == name ? (vr != ver && vr != vun) : vr != ver2) print "K1 " nm " " san(vr)
          if (sr != src) print "K2 " nm " " san(vr)
          if (length(ck) != 64 || ck !~ /^[0-9a-f]+$/) print "K3 " nm " " san(vr)
        }
      }
    }
    /^\[\[package\]\]/ { flush(); inpkg = 1; nm = vr = sr = ck = ""; next }
    /^\[/ { flush(); inpkg = 0; next }
    inpkg && /^name = "/ { nm = val($0) }
    inpkg && /^version = "/ { vr = val($0) }
    inpkg && /^source = "/ { sr = val($0) }
    inpkg && /^checksum = "/ { ck = val($0) }
    END { flush(); if (total == 0) exit 2 }' "$1" | sort -u
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# judge_deny <deny.toml>: 違反を 1 行ずつ（D1〜D6・D9）出す。コメント行・空行は読まない。読めなければ 2。
# 例外の塊は「crate の行・allow の行」の 2 行が既知の 2 件のどちらかと完全一致し、各 1 回だけ現れることを求める（順序は問わない）。
judge_deny() {
  [ -r "$1" ] || return 2
  awk -v crate1="${EXC_CRATE_LINE}" -v allow1="${EXC_ALLOW_LINE}" -v crate2="${EXC2_CRATE_LINE}" -v allow2="${EXC2_ALLOW_LINE}" '
    function flush() {
      if (!inblk) return
      if (nb == 2 && b[1] == crate1 && b[2] == allow1) seen1++
      else if (nb == 2 && b[1] == crate2 && b[2] == allow2) seen2++
      else other++
      inblk = 0
    }
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    {
      line = $0
      gsub(/^[ \t]+/, "", line); gsub(/[ \t]+$/, "", line)
      if (line ~ /LGPL/) lgpl++
      if (line ~ /NCSA/) ncsa++
      if (line ~ /clarify/) print "D5"
      if (index(line, "\\") > 0) print "D6"
      if (line == "[[licenses.exceptions]]") { flush(); hdr++; inblk = 1; nb = 0; next }
      if (line ~ /exceptions/) print "D2"
      if (line ~ /^\[/) { flush(); next }
      if (inblk) b[++nb] = line
    }
    END {
      flush()
      if (hdr != 2) print "D1"
      if (other > 0 || seen1 != 1 || seen2 != 1) print "D3"
      if (lgpl != 1) print "D4"
      if (ncsa != 1) print "D9"
    }' "$1" | sort -u
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# judge_scope <workspace> <metadata.json> <Cargo.lock>: EXC2_WS 以外の workspace に EXC2_NAME があれば M1 を出す。読めなければ 2。
judge_scope() {
  local n m
  [ "$1" != "${EXC2_WS}" ] || return 0
  n="$(jq -r --arg name "${EXC2_NAME}" '[.packages[] | select(.name == $name)] | length' "$2" 2>/dev/null)" || return 2
  m="$(awk -v line="name = \"${EXC2_NAME}\"" '$0 == line { n++ } END { print n + 0 }' "$3" 2>/dev/null)" || return 2
  case "${n}:${m}" in
    0:0) ;;
    *[!0-9:]* | :* | *:) return 2 ;;
    *) printf 'M1 %s\n' "${EXC2_NAME}" ;;
  esac
}

# judge_reach <metadata.json>: N1（利用者の決定（2026-12-31。番号 309。#8328 のコメントに記録）。形は Claude の具体化）。r-efi の例外を使わない版か、名前が webauthn-・openssl で始まる package に届くメンバーで、一覧に無いものを `N1 r-efi <版> <メンバー>` で出す。
# resolve が無い・壊れている形は 2。
judge_reach() {
  jq -r --arg name "${EXC_NAME}" --arg v "${REFI_UNEXCEPTED_VER}" --arg ok "${REFI_UNEXCEPTED_MEMBERS}" '
    if ((.workspace_members | type) != "array") or ((.workspace_members | length) == 0) then error("no members") else . end
    | ([.packages[] | select((.name == $name and .version == $v) or (.name | test("^(webauthn-|openssl)"))) | .id]) as $t
    | if ($t | length) == 0 then empty else
        (if (.resolve.nodes | type) != "array" then error("no resolve") else . end)
        | (.resolve.nodes | map({key: .id, value: .deps}) | from_entries) as $n
        | (.packages | map({key: .id, value: .name}) | from_entries) as $names
        | def next($id; $root):
            if $n[$id] == null then error("missing node") else
              [$n[$id][] | select($root or any(.dep_kinds[]; .kind != "dev")) | .pkg] end;
          .workspace_members[] as $m
          | ({seen: {}, q: next($m; true)}
              | until((.q | length) == 0;
                  .q[0] as $x | .q |= .[1:]
                  | if .seen[$x] then . else .seen[$x] = true | .q += next($x; false) end)
              | .seen) as $seen
          | select(any($t[]; $seen[.] == true))
          | $names[$m] as $mn
          | select(($ok | split(" ")) | index($mn) | not)
          | "N1 \($name) \($v) \($mn)"
      end' "$1" 2>/dev/null | sort -u
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# judge_licenses <deny.toml>: [licenses] の節の想定外の行（D7）と allow の既知でない項目（D8）を出す。拒否を既定にし、認める形だけを列挙する。
# 読めない・allow の配列が閉じない形・配列中の見出しは ID を出さず 2。項目の削除・並べ替えは見ない（削除の扱いは記録 task-673 の未決）。出力は規則の ID だけ。
judge_licenses() {
  [ -r "$1" ] || return 2
  awk -v known="|${KNOWN_ALLOW}|" '
    /^[ \t]*#/ || /^[ \t]*$/ { next }
    {
      line = $0
      gsub(/^[ \t]+/, "", line); gsub(/[ \t]+$/, "", line)
      if (line ~ /^\[/) {
        if (inarr) { bad = 1; exit }
        if (line == "[licenses]") { nlic++; sec = "lic" }
        else if (line == "[[licenses.exceptions]]") sec = "exc"
        else { sec = "other"; if (line ~ /licenses/) print "D7" }
        next
      }
      if (inarr) {
        if (line == "]") { inarr = 0; next }
        if (line ~ /^"[A-Za-z0-9.+ -]+",?$/) {
          el = line; sub(/,$/, "", el); gsub(/"/, "", el)
          if (index(known, "|" el "|") == 0) print "D8"
        } else print "D7"
        next
      }
      if (sec == "") { print "D7"; next }
      if (sec == "lic") {
        if (line == "allow = [") { inarr = 1; nallow++ }
        else if (line !~ /^confidence-threshold = [0-9.]+$/) print "D7"
      } else if (sec == "other" && line ~ /licenses/) print "D7"
    }
    END {
      if (bad || inarr) exit 2
      if (nlic != 1 || nallow != 1) print "D7"
    }' "$1" | sort -u
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# run_meta <dir> <locked|offline> <out> <err>: cargo metadata の標準出力を <out>、標準エラー（file lock の待ちの表示を含む）を <err> に分ける。
# 結果は終了コードと <out> の JSON だけで決め、標準エラーの中身は見ない。失敗は 2（生の出力は出さない）。
run_meta() {
  local dir="$1" mode="$2" out="$3" err="$4" flag="--locked" kind="other"
  [ "${mode}" = "offline" ] && flag="--offline"
  if ! (cd "${dir}" && cargo metadata "${flag}" --format-version 1 --all-features >"${out}" 2>"${err}"); then
    if grep -qi 'lock file' "${err}" 2>/dev/null; then
      kind="lockfile"
    elif grep -qiE 'failed to (download|get|fetch)|network|registry|index' "${err}" 2>/dev/null; then
      kind="fetch"
    elif grep -qiE 'failed to (parse|load) manifest|could not find' "${err}" 2>/dev/null; then
      kind="manifest"
    fi
    log "error: cargo metadata failed (${dir##*/}, cause: ${kind}); cannot inspect"
    return 2
  fi
}

# ---- 自己試験 ----

# expect <id> <rc> <期待の出力（sort 済み）> <実際の rc> <実際の出力>
expect() {
  if [ "$4" -ne "$2" ] || { [ "$2" -eq 0 ] && [ "$5" != "$3" ]; }; then
    log "FAIL selftest $1: rc=$4 (expected rc=$2 and output match)"
    exit 1
  fi
}

# pkj <name> <version> <source|null> <license|null>: metadata の package 1 件の JSON。
pkj() {
  jq -cn --arg n "$1" --arg v "$2" --arg s "$3" --arg l "$4" \
    '{name: $n, version: $v, source: (if $s == "null" then null else $s end), license: (if $l == "null" then null else $l end), license_file: "LICENSE"}'
}

# mexpect <id> <rc> <出力> <package JSON>...: judge_meta の試験。
mexpect() {
  local id="$1" rc="$2" want="$3" got grc=0 f="${WORK}/m.json"
  shift 3
  printf '%s\n' "$@" | jq -cs '{packages: .}' >"${f}"
  got="$(judge_meta "${f}")" || grc=$?
  expect "${id}" "${rc}" "${want}" "${grc}" "${got}"
}

# lexpect <id> <rc> <出力> <Cargo.lock の本文>: judge_lock の試験。
lexpect() {
  local id="$1" rc="$2" want="$3" got grc=0 f="${WORK}/l.lock"
  printf '%s\n' "$4" >"${f}"
  got="$(judge_lock "${f}")" || grc=$?
  expect "${id}" "${rc}" "${want}" "${grc}" "${got}"
}

# dexpect <id> <rc> <出力> <deny.toml の本文>: judge_deny の試験。
dexpect() {
  local id="$1" rc="$2" want="$3" got grc=0 f="${WORK}/d.toml"
  printf '%s\n' "$4" >"${f}"
  got="$(judge_deny "${f}")" || grc=$?
  expect "${id}" "${rc}" "${want}" "${grc}" "${got}"
}

# lockpkg <name> <version> <source|-> <checksum|->: Cargo.lock の [[package]] 1 件。
lockpkg() {
  printf '[[package]]\nname = "%s"\nversion = "%s"\n' "$1" "$2"
  [ "$3" = "-" ] || printf 'source = "%s"\n' "$3"
  [ "$4" = "-" ] || printf 'checksum = "%s"\n' "$4"
  printf '\n'
}

# mkfix <dir> <name> <version> <license> <path 依存の相対パス|->: path の package を作る。
mkfix() {
  mkdir -p "$1/src" || return 1
  printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2024"\npublish = false\nlicense = "%s"\n\n[workspace]\n' "$2" "$3" "$4" >"$1/Cargo.toml"
  [ "$5" = "-" ] || printf '\n[dependencies]\nr-efi = { path = "%s" }\n' "$5" >>"$1/Cargo.toml"
  : >"$1/src/lib.rs"
}

selftest() {
  local TRI="MIT OR Apache-2.0 OR LGPL-2.1-or-later" T="${EXC_REGISTRY}" CK f="${WORK}/fx" i rc out base want
  CK="$(printf '%064d' 0)"
  # judge_meta（M）: 単独 LGPL・出所・AND・版違い・別の項・欠落・順序・無関係な package
  mexpect S1 0 "" "$(pkj r-efi 7.2.0 "${T}" "${TRI}")"
  mexpect S2 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "LGPL-2.1-or-later")"
  mexpect S3 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "MIT AND LGPL-2.1-or-later")"
  mexpect S4 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "MIT OR Apache-2.0 OR LGPL-2.1-or-later OR GPL-3.0-only")"
  mexpect S5 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "MIT OR Apache-2.0")"
  mexpect S6 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "null")"
  mexpect S7 0 "L2 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "git+https://example.invalid/x#abc" "${TRI}")"
  mexpect S8 0 "L2 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "null" "${TRI}")"
  mexpect S9 0 $'L2 r-efi 7.2.0\nL3 r-efi 7.2.0' "$(pkj r-efi 7.2.0 "null" "LGPL-2.1-or-later")"
  mexpect S10 0 "L1 r-efi 7.2.1" "$(pkj r-efi 7.2.1 "${T}" "${TRI}")"
  mexpect S11 0 "L1 r-efi 7.2.0+x" "$(pkj r-efi "7.2.0+x" "${T}" "${TRI}")"
  mexpect S12 0 "" "$(pkj r-efi 7.2.0 "${T}" "LGPL-2.1-or-later OR MIT OR Apache-2.0")"
  mexpect S13 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "MIT OR MIT OR LGPL-2.1-or-later")"
  mexpect S14 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "(MIT OR Apache-2.0) OR LGPL-2.1-or-later")"
  mexpect S15 0 "" "$(pkj r-efi-alloc 0.1.0 "${T}" "LGPL-2.1-or-later")" "$(pkj serde 1.0.0 "${T}" "MIT")"
  mexpect S16 0 "L3 r-efi 7.2.0" "$(pkj r-efi 7.2.0 "${T}" "${TRI}")" "$(pkj r-efi 7.2.0 "${T}" "LGPL-2.1-or-later")"
  mexpect S17 0 "" "$(pkj serde 1.0.0 "${T}" "MIT")"
  # 前の例外の版（6.0.0）は、式と出所が合っていても違反にする
  mexpect S104 0 "L1 r-efi 6.0.0" "$(pkj r-efi 6.0.0 "${T}" "${TRI}")"
  # 利用者の決定（2026-12-31。番号 309。#8328 のコメントに記録）: 例外を使わない版 5.3.0（L）。5.3.1・5.2.0・5.3.0+x は違反のまま。
  mexpect S105 0 "" "$(pkj r-efi 5.3.0 "${T}" "${TRI}")"
  mexpect S106 0 "L2 r-efi 5.3.0" "$(pkj r-efi 5.3.0 "git+https://example.invalid/x#abc" "${TRI}")"
  mexpect S107 0 "L3 r-efi 5.3.0" "$(pkj r-efi 5.3.0 "${T}" "LGPL-2.1-or-later")"
  mexpect S108 0 "L1 r-efi 5.3.1" "$(pkj r-efi 5.3.1 "${T}" "${TRI}")"
  mexpect S109 0 "L1 r-efi 5.2.0" "$(pkj r-efi 5.2.0 "${T}" "${TRI}")"
  mexpect S110 0 "L1 r-efi 5.3.0+x" "$(pkj r-efi "5.3.0+x" "${T}" "${TRI}")"
  mexpect S111 0 "" "$(pkj r-efi 7.2.0 "${T}" "${TRI}")" "$(pkj r-efi 5.3.0 "${T}" "${TRI}")"
  printf '%s\n' '{"packages": []}' >"${WORK}/m.json"
  rc=0
  judge_meta "${WORK}/m.json" >/dev/null || rc=$?
  expect S18 2 "" "${rc}" ""
  printf '%s\n' 'not json' >"${WORK}/m.json"
  rc=0
  judge_meta "${WORK}/m.json" >/dev/null || rc=$?
  expect S19 2 "" "${rc}" ""
  # judge_meta（2 件目の例外）: 版・出所・式の一致
  local N="${EXC2_LICENSE}"
  mexpect S71 0 "" "$(pkj libfuzzer-sys 0.4.13 "${T}" "${N}")"
  mexpect S72 0 "L1 libfuzzer-sys 0.4.14" "$(pkj libfuzzer-sys 0.4.14 "${T}" "${N}")"
  mexpect S73 0 "L1 libfuzzer-sys 0.4.13+x" "$(pkj libfuzzer-sys "0.4.13+x" "${T}" "${N}")"
  mexpect S74 0 "L2 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "git+https://example.invalid/x#abc" "${N}")"
  mexpect S75 0 "L2 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "null" "${N}")"
  mexpect S76 0 "L3 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "${T}" "NCSA")"
  mexpect S77 0 "L3 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "${T}" "(MIT OR Apache-2.0) AND NCSA AND GPL-3.0-only")"
  mexpect S78 0 "L3 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "${T}" "MIT OR Apache-2.0 OR NCSA")"
  mexpect S79 0 "L3 libfuzzer-sys 0.4.13" "$(pkj libfuzzer-sys 0.4.13 "${T}" "null")"
  # judge_lock（K）
  lexpect S20 0 "" "$(lockpkg r-efi 7.2.0 "${T}" "${CK}")"
  lexpect S21 0 "K2 r-efi 7.2.0" "$(lockpkg r-efi 7.2.0 "git+https://example.invalid/x#abc" "${CK}")"
  lexpect S22 0 $'K2 r-efi 7.2.0\nK3 r-efi 7.2.0' "$(lockpkg r-efi 7.2.0 - -)"
  lexpect S23 0 "K3 r-efi 7.2.0" "$(lockpkg r-efi 7.2.0 "${T}" "abc")"
  lexpect S24 0 "K1 r-efi 7.2.1" "$(lockpkg r-efi 7.2.1 "${T}" "${CK}")"
  # 利用者の決定（2026-12-31。番号 309。#8328 のコメントに記録）: 例外を使わない版 5.3.0（K）
  lexpect S112 0 "" "$(lockpkg r-efi 5.3.0 "${T}" "${CK}")"
  lexpect S113 0 "K2 r-efi 5.3.0" "$(lockpkg r-efi 5.3.0 "git+https://example.invalid/x#abc" "${CK}")"
  lexpect S114 0 "K3 r-efi 5.3.0" "$(lockpkg r-efi 5.3.0 "${T}" "abc")"
  lexpect S115 0 "K1 r-efi 5.3.1" "$(lockpkg r-efi 5.3.1 "${T}" "${CK}")"
  lexpect S128 0 "K1 r-efi 5.3.0+x" "$(lockpkg r-efi "5.3.0+x" "${T}" "${CK}")"
  lexpect S25 0 "" "$(lockpkg serde 1.0.0 "${T}" "${CK}")"
  lexpect S26 2 "" ""
  lexpect S80 0 "" "$(lockpkg libfuzzer-sys 0.4.13 "${T}" "${CK}")"
  lexpect S81 0 "K1 libfuzzer-sys 0.4.14" "$(lockpkg libfuzzer-sys 0.4.14 "${T}" "${CK}")"
  lexpect S82 0 $'K2 libfuzzer-sys 0.4.13\nK3 libfuzzer-sys 0.4.13' "$(lockpkg libfuzzer-sys 0.4.13 - -)"
  # judge_deny（D）: 正しい形・増えた／減った例外・形の変化・allow や clarify への LGPL・NCSA
  local b1 b2 bh bt
  bh=$'[licenses]\nallow = [\n    "MIT",\n]\n\n# note'
  b1=$'[[licenses.exceptions]]\ncrate = "r-efi@=7.2.0"\nallow = ["LGPL-2.1-or-later"]'
  b2=$'[[licenses.exceptions]]\ncrate = "libfuzzer-sys@=0.4.13"\nallow = ["NCSA"]'
  bt=$'[bans]\nwildcards = "deny"'
  base="${bh}"$'\n'"${b1}"$'\n\n'"${b2}"$'\n\n'"${bt}"
  dexpect S27 0 "" "${base}"
  dexpect S28 0 $'D1\nD3\nD4' "${base}"$'\n\n[[licenses.exceptions]]\ncrate = "other"\nallow = ["LGPL-2.1-or-later"]'
  dexpect S29 0 $'D1\nD3' "${base}"$'\n[[licenses.exceptions]]\ncrate = "x"\nallow = ["MIT"]'
  dexpect S30 0 "D3" "${base/@=7.2.0/@7.2.0}"
  dexpect S31 0 "D3" "${base/@=7.2.0/}"
  dexpect S32 0 "D3" "${base/'allow = ["LGPL-2.1-or-later"]'/'allow = ["LGPL-2.1-or-later", "GPL-3.0-only"]'}"
  dexpect S33 0 "D4" "${base/'    "MIT",'/'    "MIT",
    "LGPL-2.1-or-later",'}"
  dexpect S34 0 $'D1\nD3' "${base/'[[licenses.exceptions]]'/'# [[licenses.exceptions]]'}"
  dexpect S35 0 $'D2\nD5' "${base}"$'\n[[licenses.clarify]]\ncrate = "r-efi"\nexpression = "MIT"\n[licenses.exceptions]'
  dexpect S36 0 "D2" "${base}"$'\n[licenses]\nexceptions = []'
  dexpect S83 0 "" "${bh}"$'\n'"${b2}"$'\n\n'"${b1}"$'\n\n'"${bt}"
  dexpect S84 0 $'D1\nD3\nD9' "${bh}"$'\n'"${b1}"$'\n\n'"${bt}"
  dexpect S85 0 $'D1\nD3\nD4' "${bh}"$'\n'"${b2}"$'\n\n'"${bt}"
  dexpect S86 0 $'D3\nD4\nD9' "${bh}"$'\n'"${b1}"$'\n\n'"${b1}"
  dexpect S87 0 "D3" "${base/@=0.4.13/@0.4.13}"
  dexpect S88 0 "D3" "${base/@=0.4.13/}"
  dexpect S89 0 "D3" "${base/'allow = ["NCSA"]'/'allow = ["NCSA", "GPL-3.0-only"]'}"
  dexpect S90 0 "D9" "${base/'    "MIT",'/'    "MIT",
    "NCSA",'}"
  dexpect S91 0 $'D1\nD3\nD9' "${base}"$'\n\n'"${b2}"
  # crate 行と allow 行の組の取り違えは、数が全部合うので D3 だけが止める
  local x1 x2
  x1=$'[[licenses.exceptions]]\ncrate = "r-efi@=7.2.0"\nallow = ["NCSA"]'
  x2=$'[[licenses.exceptions]]\ncrate = "libfuzzer-sys@=0.4.13"\nallow = ["LGPL-2.1-or-later"]'
  dexpect S96 0 "D3" "${bh}"$'\n'"${x1}"$'\n\n'"${x2}"$'\n\n'"${bt}"
  # judge_scope（M1）: fuzz の workspace の外に現れたら違反
  local sm="${WORK}/s.json" sl="${WORK}/s.lock" sempty="${WORK}/s0.json" slempty="${WORK}/s0.lock" sws swant sj sk got grc
  printf '%s\n' "$(pkj libfuzzer-sys 0.4.13 "${T}" "${N}")" | jq -cs '{packages: .}' >"${sm}"
  printf '%s\n' "$(pkj serde 1.0.0 "${T}" "MIT")" | jq -cs '{packages: .}' >"${sempty}"
  lockpkg libfuzzer-sys 0.4.13 "${T}" "${CK}" >"${sl}"
  lockpkg serde 1.0.0 "${T}" "${CK}" >"${slempty}"
  for sws in . "${EXC2_WS}"; do
    swant="M1 libfuzzer-sys"
    [ "${sws}" = "." ] || swant=""
    for sj in "${sm}:${sl}" "${sm}:${slempty}" "${sempty}:${sl}"; do
      sk="${sj#*:}"
      grc=0
      got="$(judge_scope "${sws}" "${sj%:*}" "${sk}")" || grc=$?
      expect "S92-${sws}" 0 "${swant}" "${grc}" "${got}"
    done
    grc=0
    got="$(judge_scope "${sws}" "${sempty}" "${slempty}")" || grc=$?
    expect "S93-${sws}" 0 "" "${grc}" "${got}"
  done
  grc=0
  judge_scope . "${WORK}/no-such-file" "${slempty}" >/dev/null || grc=$?
  expect S94 2 "" "${grc}" ""
  grc=0
  judge_scope . "${sempty}" "${WORK}/no-such-file" >/dev/null || grc=$?
  expect S95 2 "" "${grc}" ""
  rc=0
  judge_deny "${WORK}/no-such-file" >/dev/null || rc=$?
  expect S37 2 "" "${rc}" ""
  # 実の cargo metadata（path の package で差し替えを再現）。標準エラーに file lock の待ちが混じっても結果は変わらない。
  mkdir -p "${f}" || {
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  }
  mkfix "${f}/q1" q1 0.1.0 MIT ../r1 && mkfix "${f}/r1" r-efi 7.2.0 "${TRI}" -
  mkfix "${f}/q2" q2 0.1.0 MIT ../r2 && mkfix "${f}/r2" r-efi 7.2.0 "LGPL-2.1-or-later" -
  mkfix "${f}/q3" q3 0.1.0 MIT - || exit 2
  for i in q1 q2 q3; do
    (cd "${f}/${i}" && cargo generate-lockfile --offline >/dev/null 2>&1) || {
      log "error: cannot create selftest lockfile (${i}); cannot inspect"
      exit 2
    }
  done
  # shellcheck disable=SC2329 # run_meta 内の cargo として呼ばれる
  cargo() {
    echo "    Blocking waiting for file lock on package cache" >&2
    command cargo "$@"
  }
  for i in q1 q2 q3; do
    run_meta "${f}/${i}" offline "${f}/${i}.json" "${f}/${i}.err" || exit 2
    grep -q 'Blocking waiting' "${f}/${i}.err" || {
      log "FAIL selftest S38: the file lock noise was not produced"
      exit 1
    }
  done
  unset -f cargo
  rc=0
  out="$(judge_meta "${f}/q1.json")" || rc=$?
  expect S39 0 "L2 r-efi 7.2.0" "${rc}" "${out}"
  rc=0
  out="$(judge_meta "${f}/q2.json")" || rc=$?
  expect S40 0 $'L2 r-efi 7.2.0\nL3 r-efi 7.2.0' "${rc}" "${out}"
  rc=0
  out="$(judge_meta "${f}/q3.json")" || rc=$?
  expect S41 0 "" "${rc}" "${out}"
  rc=0
  out="$(judge_lock "${f}/q2/Cargo.lock")" || rc=$?
  expect S42 0 $'K2 r-efi 7.2.0\nK3 r-efi 7.2.0' "${rc}" "${out}"
  # judge_deny（D6）: コメント以外の行のバックスラッシュ（"\u004cGPL…" の形の逃げ）。コメント行のものは読まない。
  dexpect S43 0 "D6" "${base/'    "MIT",'/'    "\u004cGPL-2.1-or-later",'}"
  dexpect S44 0 "" "${base/'# note'/'# note \u004c'}"
  # パイプの途中（sort）の失敗は検査不能（2）。関数 sort が PATH の sort より先に使われる。
  printf '%s\n' "$(pkj r-efi 7.2.0 "${T}" "${TRI}")" | jq -cs '{packages: .}' >"${WORK}/m.json"
  printf '%s\n' "$(lockpkg r-efi 7.2.0 "${T}" "${CK}")" >"${WORK}/l.lock"
  printf '%s\n' "${base}" >"${WORK}/d.toml"
  rc=0
  (
    sort() {
      cat >/dev/null
      return 1
    }
    judge_meta "${WORK}/m.json" >/dev/null
  ) || rc=$?
  expect S45 2 "" "${rc}" ""
  rc=0
  (
    sort() {
      cat >/dev/null
      return 1
    }
    judge_lock "${WORK}/l.lock" >/dev/null
  ) || rc=$?
  expect S46 2 "" "${rc}" ""
  rc=0
  (
    sort() {
      cat >/dev/null
      return 1
    }
    judge_deny "${WORK}/d.toml" >/dev/null
  ) || rc=$?
  expect S47 2 "" "${rc}" ""
  # judge_licenses（D7・D8）: 今の deny.toml と同じ形の見本。削除・並べ替えは見ない
  local lb la
  lb=$'[graph]\nall-features = true\n\n[advisories]\nignore = []\n\n[licenses]\n# c\nallow = [\n    "MIT",\n    "Apache-2.0 WITH LLVM-exception",\n    "BSL-1.0",\n]\nconfidence-threshold = 0.8\n\n[[licenses.exceptions]]\ncrate = "r-efi@=7.2.0"\nallow = ["LGPL-2.1-or-later"]\n\n[bans]\ndeny = [{ crate = "rsa", reason = "x" }]\n\n[sources]\nallow-registry = ["https://example.invalid"]\nallow-git = []'
  lexp() {
    local id="$1" rc="$2" want="$3" got grc=0 f="${WORK}/j.toml"
    printf '%s\n' "$4" >"${f}"
    got="$(judge_licenses "${f}")" || grc=$?
    expect "${id}" "${rc}" "${want}" "${grc}" "${got}"
  }
  lexp S50 0 "" "${lb}"
  lexp S51 0 "D8" "${lb/'    "MIT",'/'    "MIT",
    "GPL-3.0-only",'}"
  lexp S52 0 "D8" "${lb/'    "MIT",'/'    "MIT",
    "NCSA",'}"
  lexp S53 0 "" "${lb/'    "BSL-1.0",'/}"
  lexp S54 0 "" "${lb/'    "MIT",
    "Apache-2.0 WITH LLVM-exception",'/'    "Apache-2.0 WITH LLVM-exception",
    "MIT",'}"
  lexp S55 0 "D7" "${lb/$'allow = [\n    "MIT",\n    "Apache-2.0 WITH LLVM-exception",\n    "BSL-1.0",\n]'/'allow = ["MIT", "GPL-3.0-only"]'}"
  lexp S56 0 "D7" "${lb/'    "MIT",'/"    'MIT',"}"
  lexp S57 0 "D7" "${lb/'    "MIT",'/'    "MIT", "ISC",'}"
  lexp S58 0 "D7" "${lb/'    "MIT",'/'    "MIT", # x'}"
  lexp S59 0 "D7" "${lb/'confidence-threshold = 0.8'/'confidence-threshold = 0.8
private = { ignore = true }'}"
  lexp S60 0 "D7" "${lb/'[[licenses.exceptions]]'/'[licenses.private]
ignore = true

[[licenses.exceptions]]'}"
  lexp S61 0 "D7" "${lb/'[licenses]'/'[ licenses ]'}"
  lexp S62 0 "D7" "${lb/'allow = [
'/'"allow" = [
'}"
  lexp S63 0 "D7" $'licenses.allow = ["GPL-3.0-only"]\n'"${lb}"
  lexp S64 0 "D7" "${lb/'[bans]'/'[bans]
licenses = 1'}"
  lexp S65 0 "D7" "${lb/'confidence-threshold = 0.8'/'unknown-key = true'}"
  lexp S66 0 "D7" "${lb}"$'\n[licenses]\nconfidence-threshold = 0.8'
  la="${lb/'    "BSL-1.0",
]'/'    "BSL-1.0",'}"
  lexp S67 2 "" "${la}"
  lexp S70 0 "D7" "${lb/$'allow = [\n    "MIT",\n    "Apache-2.0 WITH LLVM-exception",\n    "BSL-1.0",\n]\n'/}"
  expect S68 2 "" "$(judge_licenses "${WORK}/nonexistent" >/dev/null 2>&1 && echo 0 || echo $?)" ""
  printf '%s\n' "${lb}" >"${WORK}/d.toml"
  rc=0
  (
    sort() {
      cat >/dev/null
      return 1
    }
    judge_licenses "${WORK}/d.toml" >/dev/null
  ) || rc=$?
  expect S69 2 "" "${rc}" ""
  # E1: 別の例外のファイル（3 つの名前 × ルート・中間・workspace のディレクトリ。通常のファイル・ディレクトリ・壊れたシンボリックリンク）。何も無ければ出力なし。
  local er="${WORK}/er" name loc kind ws
  mkdir -p "${er}/crates/trial-deps/fuzz" || {
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  }
  out="$(extra_config_files "${er}" .)" || exit 2
  expect S48 0 "" 0 "${out}"
  out="$(extra_config_files "${er}" crates/trial-deps/fuzz)" || exit 2
  expect S49 0 "" 0 "${out}"
  for name in deny.exceptions.toml .deny.exceptions.toml .cargo/deny.exceptions.toml; do
    for loc in . crates crates/trial-deps crates/trial-deps/fuzz; do
      for kind in file dir link; do
        mkdir -p "${er}/${loc}/$(dirname "${name}")"
        case "${kind}" in
          file) : >"${er}/${loc}/${name}" ;;
          dir) mkdir -p "${er}/${loc}/${name}" ;;
          link) ln -s "${er}/no-such-target" "${er}/${loc}/${name}" ;;
        esac
        for ws in . crates/trial-deps/fuzz; do
          want="${loc}/${name}"
          [ "${loc}" = "." ] && want="${name}"
          out="$(extra_config_files "${er}" "${ws}")" || exit 2
          # ルートは両方の workspace から見え、fuzz 側のディレクトリは fuzz の workspace からだけ見える（crates・crates/trial-deps も fuzz からだけ）。
          if [ "${ws}" = "." ] && [ "${loc}" != "." ]; then
            expect "E1-${name}-${loc}-${kind}-${ws}" 0 "" 0 "${out}"
          else
            expect "E1-${name}-${loc}-${kind}-${ws}" 0 "${want}" 0 "${out}"
          fi
        done
        if [ "${kind}" = dir ]; then
          rmdir -- "${er}/${loc}/${name}"
        else
          rm -f -- "${er}/${loc}/${name}"
        fi
      done
    done
  done
  selftest_manifests
  selftest_reach
  log "selftest ok (S1-S130, E1 x 72)"
}

# rmeta <起点の名前> <起点の辺の種別> <中継の辺の種別|-> <版> [末端の名前]: resolve つきの metadata。起点 ->（中継 ->）末端（省けば r-efi）。種別は null・dev・build。
rmeta() {
  jq -cn --arg root "$1" --arg k1 "$2" --arg k2 "$3" --arg v "$4" --arg leaf "${5:-r-efi}" '
    def kind($k): [{kind: (if $k == "null" then null else $k end)}];
    def edge($p; $k): {pkg: $p, dep_kinds: kind($k)};
    {workspace_members: ["m"],
      packages: [{id: "m", name: $root, version: "0.0.1"}, {id: "x", name: "x", version: "1.0.0"}, {id: "r", name: $leaf, version: $v}],
      resolve: {nodes: (if $k2 == "-" then [{id: "m", deps: [edge("r"; $k1)]}, {id: "r", deps: []}]
        else [{id: "m", deps: [edge("x"; $k1)]}, {id: "x", deps: [edge("r"; $k2)]}, {id: "r", deps: []}] end)}}'
}

# rexpect <id> <rc> <出力> <metadata の本文>: judge_reach の試験。
rexpect() {
  local id="$1" rc="$2" want="$3" got grc=0 f="${WORK}/r.json"
  printf '%s\n' "$4" >"${f}"
  got="$(judge_reach "${f}")" || grc=$?
  expect "${id}" "${rc}" "${want}" "${grc}" "${got}"
}

# N1 の自己試験（利用者の決定（2026-12-31。番号 309。#8328 のコメントに記録）。N1 の形は Claude の具体化）。
selftest_reach() {
  local ok=fandhe-auth-minimal-host ng=fandhe-auth-core
  rexpect S116 0 "" "$(rmeta "${ok}" dev - 5.3.0)"
  rexpect S117 0 "N1 r-efi 5.3.0 ${ng}" "$(rmeta "${ng}" dev - 5.3.0)"
  rexpect S118 0 "N1 r-efi 5.3.0 ${ng}" "$(rmeta "${ng}" null null 5.3.0)"
  rexpect S119 0 "N1 r-efi 5.3.0 ${ng}" "$(rmeta "${ng}" build build 5.3.0)"
  # 起点より先の dev の辺は辿らない
  rexpect S120 0 "" "$(rmeta "${ng}" null dev 5.3.0)"
  # 一覧に無い試験専用のメンバーも違反
  rexpect S121 0 "N1 r-efi 5.3.0 fandhe-auth-it-harness" "$(rmeta fandhe-auth-it-harness null null 5.3.0)"
  rexpect S122 0 "" "$(rmeta "${ng}" null - 7.2.0)"
  rexpect S123 2 "" '{"workspace_members":["m"],"packages":[{"id":"r","name":"r-efi","version":"5.3.0"}]}'
  rexpect S124 2 "" 'not json'
  # 辺が dev と通常の両方・2 件目のメンバー・一覧に無い本体の crate
  rexpect S125 0 "N1 r-efi 5.3.0 fandhe-auth-client" '{"workspace_members":["a","m"],"packages":[{"id":"a","name":"fandhe-auth-minimal-host","version":"0.0.1"},{"id":"m","name":"fandhe-auth-client","version":"0.0.1"},{"id":"x","name":"x","version":"1.0.0"},{"id":"r","name":"r-efi","version":"5.3.0"}],"resolve":{"nodes":[{"id":"a","deps":[{"pkg":"x","dep_kinds":[{"kind":"dev"}]}]},{"id":"m","deps":[{"pkg":"x","dep_kinds":[{"kind":"dev"}]}]},{"id":"x","deps":[{"pkg":"r","dep_kinds":[{"kind":"dev"},{"kind":null}]}]},{"id":"r","deps":[]}]}}'
  # 名前は完全一致（部分一致で通さない）
  rexpect S126 0 "N1 r-efi 5.3.0 fandhe-auth-minimal" "$(rmeta fandhe-auth-minimal dev - 5.3.0)"
  # 辺の先の node が無い形は 2
  rexpect S127 2 "" '{"workspace_members":["m"],"packages":[{"id":"m","name":"fandhe-auth-core","version":"0.0.1"},{"id":"r","name":"r-efi","version":"5.3.0"}],"resolve":{"nodes":[{"id":"m","deps":[{"pkg":"gone","dep_kinds":[{"kind":null}]}]},{"id":"r","deps":[]}]}}'
  # r-efi を経ずに webauthn-・openssl の package だけに届く形も違反（Claude の案）
  rexpect S129 0 "N1 r-efi 5.3.0 ${ng}" "$(rmeta "${ng}" null - 0.5.5 webauthn-rs-proto)"
  rexpect S130 0 "N1 r-efi 5.3.0 ${ng}" "$(rmeta "${ng}" null - 0.10.83 openssl)"
}

# G1 の自己試験。使い捨ての git repo と path だけの workspace で、本物の git・cargo metadata を使う。
selftest_manifests() {
  local g="${WORK}/g" ws p got grc allowed="${WORK}/g.allowed"
  mkdir -p "${g}" || {
    log "error: cannot create selftest dir; cannot inspect"
    exit 2
  }
  mkfix "${g}/crates/a" a 0.1.0 MIT - && mkfix "${g}/crates/ghost" ghost 0.1.0 MIT - && mkfix "${g}/crates/日本" nonascii 0.1.0 MIT - &&
    mkfix "${g}/${EXC2_WS}" fz 0.1.0 MIT - && mkfix "${g}/.agents/sample" sample 0.1.0 MIT - || exit 2
  # メンバーは自分の [workspace] を持てない
  printf '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2024"\n' >"${g}/crates/a/Cargo.toml"
  printf '[workspace]\nresolver = "3"\nmembers = ["crates/a"]\nexclude = ["crates/ghost", "crates/日本", "%s", ".agents"]\n' "${EXC2_WS}" >"${g}/Cargo.toml"
  if ! git -c core.hooksPath=/dev/null init -q "${g}" >/dev/null 2>&1 ||
    ! GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "${g}" add -f -- Cargo.toml crates .agents >/dev/null 2>&1; then
    log "error: cannot create selftest repo; cannot inspect"
    exit 2
  fi
  : >"${allowed}"
  for ws in . "${EXC2_WS}"; do
    (cd "${g}/${ws}" && cargo generate-lockfile --offline >/dev/null 2>&1) || {
      log "error: cannot create selftest lockfile (G1); cannot inspect"
      exit 2
    }
    run_meta "${g}/${ws}" offline "${WORK}/g.json" "${WORK}/g.err" || exit 2
    grc=0
    member_manifests "${WORK}/g.json" "${ws}" >>"${allowed}" || grc=$?
    expect "S97-${ws}" 0 "" "${grc}" ""
  done
  # exclude した crate と非 ASCII のディレクトリだけが残る（メンバー・ルート・fuzz・.agents/ の見本は合格）
  grc=0
  got="$(judge_manifests "${g}" "${allowed}")" || grc=$?
  expect S98 0 $'G1 crates/??????/Cargo.toml\nG1 crates/ghost/Cargo.toml' "${grc}" "${got}"
  # まだ git add していない manifest は見ない
  mkfix "${g}/crates/untracked" untracked 0.1.0 MIT - || exit 2
  grc=0
  got="$(judge_manifests "${g}" "${allowed}")" || grc=$?
  expect S99 0 $'G1 crates/??????/Cargo.toml\nG1 crates/ghost/Cargo.toml' "${grc}" "${got}"
  # 除いた crate を index から外せば合格
  git -C "${g}" rm -q -r --cached -- crates/ghost "crates/日本" >/dev/null 2>&1 || exit 2
  grc=0
  got="$(judge_manifests "${g}" "${allowed}")" || grc=$?
  expect S100 0 "" "${grc}" "${got}"
  grc=0
  judge_manifests "${WORK}/no-such-repo" "${allowed}" >/dev/null 2>&1 || grc=$?
  expect S101 2 "" "${grc}" ""
  grc=0
  judge_manifests "${g}" "${WORK}/no-such-file" >/dev/null 2>&1 || grc=$?
  expect S102 2 "" "${grc}" ""
  # workspace の root の外の manifest は読めない形
  p='{"workspace_root":"/w","workspace_members":["x"],"packages":[{"id":"x","manifest_path":"/other/Cargo.toml"}]}'
  printf '%s\n' "${p}" >"${WORK}/g.json"
  grc=0
  member_manifests "${WORK}/g.json" . >/dev/null || grc=$?
  expect S103 2 "" "${grc}" ""
}

cleanup() { rm -rf "${WORK}" 2>/dev/null || true; }

# tracked_names <root> <ファイル名>: 追跡されたその名前のファイルを NUL 区切りで出す（.agents/ の見本を除く）。git が失敗すれば 2。
tracked_names() {
  local f list="${WORK}/tracked"
  git -C "$1" ls-files -z >"${list}" 2>/dev/null || return 2
  while IFS= read -r -d '' f; do
    case "${f}" in
      .agents/*) ;;
      "$2" | */"$2") printf '%s\0' "${f}" ;;
    esac
  done <"${list}"
}

# tracked_locks: 追跡された Cargo.lock の一覧（sort 済み）。git か sort が失敗すれば 2。
tracked_locks() {
  tracked_names "${ROOT_DIR}" Cargo.lock | tr '\0' '\n' | sort
  local -a ps=("${PIPESTATUS[@]}")
  pipe_ok "${ps[@]}" || return 2
}

# member_manifests <metadata.json> <workspace>: メンバーの manifest をリポジトリのルートからの相対で NUL 区切りに出す。読めなければ 2。
member_manifests() {
  local prefix=""
  [ "$2" = "." ] || prefix="$2/"
  jq -j --arg prefix "${prefix}" '
    (.workspace_root + "/") as $r | .workspace_members as $m
    | if ($m | length) == 0 then error("no members") else . end
    | .packages[] | select(.id as $i | $m | index($i))
    | if (.manifest_path | startswith($r)) then $prefix + .manifest_path[($r | length):] + "\u0000" else error("outside") end' "$1" 2>/dev/null || return 2
}

# judge_manifests <root> <member_manifests の出力のファイル>: ルートでもメンバーでもない追跡された Cargo.toml を G1 で出す。読めなければ 2。
judge_manifests() {
  local f a ok names="${WORK}/names" out="${WORK}/g1"
  local -a allowed=("Cargo.toml")
  [ -r "$2" ] || return 2
  while IFS= read -r -d '' a; do allowed+=("${a}"); done <"$2"
  tracked_names "$1" Cargo.toml >"${names}" || return 2
  : >"${out}"
  while IFS= read -r -d '' f; do
    ok=0
    for a in "${allowed[@]}"; do
      [ "${f}" != "${a}" ] || ok=1
    done
    [ "${ok}" -eq 1 ] && continue
    # パスは PR 由来の値なので、出す文字を絞る
    f="$(printf '%s' "${f}" | LC_ALL=C tr -c 'A-Za-z0-9._/-' '?')" || return 2
    printf 'G1 %s\n' "${f}" >>"${out}"
  done <"${names}"
  LC_ALL=C sort "${out}" || return 2
}

# extra_config_files <root> <workspace>: cargo-deny が自動で読む別の例外のファイルのうち、workspace のディレクトリから root までの各ディレクトリに
# 存在するものの相対パスを 1 行ずつ出す（存在だけで見る。シンボリックリンク・ディレクトリも含む）。
extra_config_files() {
  local root="$1" ws="$2" part acc="" d name p
  local -a dirs=(".") parts=()
  if [ "${ws}" != "." ]; then
    IFS=/ read -ra parts <<<"${ws}"
    for part in "${parts[@]}"; do
      acc="${acc:+${acc}/}${part}"
      dirs+=("${acc}")
    done
  fi
  for d in "${dirs[@]}"; do
    for name in deny.exceptions.toml .deny.exceptions.toml .cargo/deny.exceptions.toml; do
      p="${d}/${name}"
      [ "${d}" = "." ] && p="${name}"
      if [ -e "${root}/${p}" ] || [ -L "${root}/${p}" ]; then
        printf '%s\n' "${p}"
      fi
    done
  done
}

main() {
  reject_args "$(basename "$0")" "$@"
  local c
  for c in cargo jq awk sort mktemp mkdir rm grep git tr; do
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
  if ! WORK="$(mktemp -d "${ROOT_DIR}/target/license-exceptions.XXXXXX" 2>/dev/null)"; then
    log "error: cannot create work dir; cannot inspect"
    exit 2
  fi
  trap cleanup EXIT

  selftest

  local viol="" out ws locks want have n found=0 found2=0
  # deny.toml の例外の形
  out="$(judge_deny "${ROOT_DIR}/deny.toml")" || {
    log "error: cannot read deny.toml; cannot inspect"
    exit 2
  }
  [ -z "${out}" ] || viol="${viol}${out//$'\n'/ }"$'\n'
  out="$(judge_licenses "${ROOT_DIR}/deny.toml")" || {
    log "error: cannot read the [licenses] section of deny.toml; cannot inspect"
    exit 2
  }
  [ -z "${out}" ] || viol="${viol}${out//$'\n'/ }"$'\n'

  # Cargo.lock の一覧が検査する workspace と一致すること
  locks="$(tracked_locks)" || {
    log "error: cannot list tracked Cargo.lock files; cannot inspect"
    exit 2
  }
  want="$(printf '%s\n' "${EXPECTED_LOCKS[@]}" | sort)" || {
    log "error: cannot sort the expected Cargo.lock list; cannot inspect"
    exit 2
  }
  if [ "${locks}" != "${want}" ]; then
    log "error: tracked Cargo.lock files differ from the inspected workspaces; cannot inspect (update WORKSPACES)"
    exit 2
  fi

  : >"${WORK}/allowed"
  for ws in "${WORKSPACES[@]}"; do
    have="${ROOT_DIR}/${ws}"
    out="$(extra_config_files "${ROOT_DIR}" "${ws}")" || {
      log "error: cannot look for extra config files (${ws}); cannot inspect"
      exit 2
    }
    [ -z "${out}" ] || viol="${viol}[${ws}] E1 ${out//$'\n'/ }"$'\n'
    run_meta "${have}" locked "${WORK}/meta.json" "${WORK}/meta.err" || {
      log "error: cargo metadata did not run (${ws}); cannot inspect"
      exit 2
    }
    member_manifests "${WORK}/meta.json" "${ws}" >>"${WORK}/allowed" || {
      log "error: cannot list workspace members (${ws}); cannot inspect"
      exit 2
    }
    out="$(judge_meta "${WORK}/meta.json")" || {
      log "error: cannot read cargo metadata output (${ws}); cannot inspect"
      exit 2
    }
    [ -z "${out}" ] || viol="${viol}[${ws}] ${out//$'\n'/ }"$'\n'
    out="$(judge_reach "${WORK}/meta.json")" || {
      log "error: cannot check which members reach ${EXC_NAME} ${REFI_UNEXCEPTED_VER} (${ws}); cannot inspect"
      exit 2
    }
    [ -z "${out}" ] || viol="${viol}[${ws}] ${out//$'\n'/ }"$'\n'
    n="$(jq -r --arg name "${EXC_NAME}" '[.packages[] | select(.name == $name)] | length' "${WORK}/meta.json")" || {
      log "error: cannot count ${EXC_NAME} packages (${ws}); cannot inspect"
      exit 2
    }
    found=$((found + n))
    log "scan ${ws}: ${EXC_NAME} packages: ${n}"
    n="$(jq -r --arg name "${EXC2_NAME}" '[.packages[] | select(.name == $name)] | length' "${WORK}/meta.json")" || {
      log "error: cannot count ${EXC2_NAME} packages (${ws}); cannot inspect"
      exit 2
    }
    found2=$((found2 + n))
    log "scan ${ws}: ${EXC2_NAME} packages: ${n}"
    out="$(judge_scope "${ws}" "${WORK}/meta.json" "${have}/Cargo.lock")" || {
      log "error: cannot check where ${EXC2_NAME} appears (${ws}); cannot inspect"
      exit 2
    }
    [ -z "${out}" ] || viol="${viol}[${ws}] ${out//$'\n'/ }"$'\n'
    out="$(judge_lock "${have}/Cargo.lock")" || {
      log "error: cannot read Cargo.lock (${ws}); cannot inspect"
      exit 2
    }
    [ -z "${out}" ] || viol="${viol}[${ws}] ${out//$'\n'/ }"$'\n'
  done

  out="$(judge_manifests "${ROOT_DIR}" "${WORK}/allowed")" || {
    log "error: cannot compare tracked Cargo.toml files; cannot inspect"
    exit 2
  }
  [ -z "${out}" ] || viol="${viol}${out}"$'\n'

  if [ -n "${viol}" ]; then
    printf '%s' "${viol}" | while read -r line; do
      log "violation: ${line}"
    done
    log "FAIL: a license exception (${EXC_NAME}@=${EXC_VER} or ${EXC2_NAME}@=${EXC2_VER}) has no safe basis, or a tracked Cargo.toml is outside the inspected workspaces (DPOL-22, DPOL-24)"
    exit 1
  fi
  if [ "${found}" -eq 0 ]; then
    log "ok: ${EXC_NAME} is not in the dependency graph; the exception is unused (DPOL-22)"
  else
    log "ok: ${EXC_NAME} is ${EXC_VER} or ${REFI_UNEXCEPTED_VER} (no exception; test-only members) from crates.io with the three-way license expression (DPOL-22, DPOL-24)"
  fi
  if [ "${found2}" -eq 0 ]; then
    log "ok: ${EXC2_NAME} is not in the dependency graph; the exception is unused (DPOL-22)"
  else
    log "ok: ${EXC2_NAME} is ${EXC2_VER} from crates.io, only in ${EXC2_WS} (DPOL-22)"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
