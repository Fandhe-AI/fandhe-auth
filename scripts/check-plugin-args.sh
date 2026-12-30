#!/usr/bin/env bash
# 外部ログイン Plugin の引数が、当該の接続と流れに限られることを走査する（TASK-737 (2/6)・PLG-20・HOST-3）。
# 走査の対象の trait `ExternalLoginPlugin` の各メソッドの引数に、5 種（ストレージ・秘密の保管全体と鍵の材料・`HostDeps` 全体・
# 他の接続の設定・DB のハンドル）が無いことを、名前の禁止リストで数える。許可リスト（6 種だけを許す照合）は作らない
# （`CallbackInput` の扱いは記録の 3(c) の人の判断待ちで、この走査は判定しない）。
# 発見的で、人のレビュー（TASK-83）の代わりにならず、PLG-20 を「確定」にする根拠にもならない（CG-2・ACPT-7）。
# 悪意のある Plugin からの隔離は保証しない（PLG-22）。`make check`・CI へは結線しない。呼び出し元: `make plugin-args`（名前は暫定）。
# 検査を外す引数・環境変数・例外の許可リストは作らない（DPOL-30〜32）。誤検出は安全側で、名前を変えて直す。
#
# 禁止の語（F1〜F5。識別子の単位で照合する）:
#   F1 末尾が Store・Storage・Repository・Repo / F2 SecretProvider・KeyProvider・KeyMaterial / F3 HostDeps
#   F4 ConnectionLookup・ConnectionRegistry・PluginRegistry、ConnectionConfig・ConnectionSecrets・ValidConnection を要素に持つ集まり
#      （同じ行の中。当該の接続 1 件は禁じない）
#   F5 末尾が Pool・Database・Db、DbHandle、db_contract、sqlx・tokio_postgres・postgres・diesel・rusqlite
# 規則（合否 = 1 件でも違反。違反が 0 件で検査不能があれば 2）:
#   P0 対象の特定: `trait ExternalLoginPlugin` がちょうど 1 件で、`{}` の対応が取れること。0 件・2 件以上・不対応は検査不能
#   P1 trait の範囲（見出しの supertrait・generics・where を含む）に F1〜F5 が出ること
#   P2 trait の範囲に現れる型の定義（struct・enum・type・trait・union）の本体を深さ 6 までたどり、F1〜F5 が出ること。上限は検査不能
#   P3 crates/plugin-*/ の *.rs に F2・F3・ConnectionLookup・ConnectionRegistry・PluginRegistry・db_contract が
#      出ること（trait の有無によらない）
# 限界: 行ごとの発見的な走査。`//` で始まる行は除くが、ブロックコメント・文字列・マクロが作る型・外部 crate の型の中身は見ない。
#   同名の型が複数あれば全てを見る。別名（`X as Y`）は元の名前の定義も深さ 6 までたどる。実行時の出力は規則 ID・件数・パスと行番号・型名だけ。
#   F4 の集まりの規則が見ない形（規則は変えていない。#8216 で trait を公開するときに見直す）: 引く関数を渡す形
#   （`impl Fn(&ConnectionId) -> Option<&ValidConnection>`）、途中に `>` を含む総称型（`HashMap<Vec<u8>, ValidConnection>`）、
#   一覧に無い型（`BinaryHeap` など）、組（`(ValidConnection, ValidConnection)`）。
# 終了コード: 自己試験の失敗は 1（本走査をしない）。本走査は違反あり 1・検査不能 2・どちらも無ければ 0。
set -euo pipefail
unset CDPATH GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
export LC_ALL=C

for c in git awk mktemp tr wc grep; do
  require_cmd "${c}" || exit 2
done

TMP="$(mktemp -d)" || {
  log "mktemp failed"
  exit 2
}
trap 'rm -rf -- "${TMP:-}"' EXIT

# shellcheck disable=SC2016 # awk の本体は単一引用符の中で展開しない
# awk の本体。入力は「パス<TAB>行番号<TAB>本文」（コメント行を除いた行）。
AWK_PROG='
function idforb(id) {
  if (id in ALIAS) return 1
  if (id ~ /(Store|Storage|Repository|Repo|Pool|Database|Db)$/) return 1
  return (id in EXACT)
}
function idp3(id) { return (id in P3SET) || (id in ALIAS) }
function forb(s, mode,   rest, id, n) {
  n = 0; rest = s
  while (match(rest, /[A-Za-z_][A-Za-z0-9_]*/)) {
    id = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
    if (mode == 0) { if (idforb(id)) n++ } else if (idp3(id)) n++
  }
  if (mode == 0 && (s ~ /(Vec|VecDeque|HashMap|BTreeMap|HashSet|BTreeSet|Iterator)[ \t]*<[^>]*(Connection(Config|Secrets)|ValidConnection)/ || s ~ /\[[ \t]*(&[ \t]*(\047[A-Za-z_]+[ \t]+)?(mut[ \t]+)?)*([A-Za-z_][A-Za-z0-9_]*::)*(Connection(Config|Secrets)|ValidConnection)/)) n++
  return n
}
function viol(rule, where, extra,   key) {
  key = rule SUBSEP where
  if (key in SEEN) return
  SEEN[key] = 1; V++
  print rule " " where extra
}
function inc(msg) { I++; print "I " msg }
# 行 i から本体の終わりの行を返す。見つからなければ 0
function endof(i,   j, k, s, c, depth, brk, started) {
  depth = 0; brk = 0; started = 0
  for (j = i; j <= n && F[j] == F[i]; j++) {
    s = T[j]
    for (k = 1; k <= length(s); k++) {
      c = substr(s, k, 1)
      if (c == "{") { depth++; started = 1 }
      else if (c == "}") { depth--; if (started && depth <= 0) return j }
      else if (c == "[") brk++
      else if (c == "]") brk--
      else if (c == ";" && depth == 0 && brk <= 0) { if (!started) return j }
    }
  }
  return 0
}
function addnames(s, d, chain,   rest, id) {
  rest = s
  while (match(rest, /[A-Za-z_][A-Za-z0-9_]*/)) {
    id = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
    if (id ~ /^[A-Z]/ && !(id in VIS) && !(id in QSEEN)) {
      QSEEN[id] = 1; qt++; QN[qt] = id; QD[qt] = d; QC[qt] = chain
    }
  }
}
{
  p = index($0, "\t"); f = substr($0, 1, p - 1); r = substr($0, p + 1)
  q = index(r, "\t"); n++; F[n] = f; N[n] = substr(r, 1, q - 1); T[n] = substr(r, q + 1)
}
END {
  split("SecretProvider KeyProvider KeyMaterial HostDeps ConnectionLookup ConnectionRegistry PluginRegistry DbHandle db_contract sqlx tokio_postgres postgres diesel rusqlite", ex, " ")
  for (i in ex) EXACT[ex[i]] = 1
  split("SecretProvider KeyProvider KeyMaterial HostDeps ConnectionLookup ConnectionRegistry PluginRegistry db_contract", p3, " ")
  for (i in p3) P3SET[p3[i]] = 1
  # `X as Y` の X が禁止の語なら Y も禁止の語として扱う（別名で取り込んだ型の見落とし防止。PLG-20・HOST-3）
  # 宣言順によらないよう、禁止の語の伝播は変化が無くなるまで繰り返す
  do {
    chg = 0
    for (i = 1; i <= n; i++) {
      rest = T[i]
      while (match(rest, /[A-Za-z_][A-Za-z0-9_]*[ \t]+as[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        al = substr(rest, RSTART, RLENGTH); rest = substr(rest, RSTART + RLENGTH)
        na = split(al, ap, /[ \t]+/)
        if ((idforb(ap[1]) || (ap[1] in P3SET)) && !(ap[na] in ALIAS)) { ALIAS[ap[na]] = 1; chg = 1 }
        # 同名の別名が別モジュールにあっても上書きせず、元の名前を全部覚える
        if (ap[na] != "_" && ap[1] != ap[na] && index(" " ORIG[ap[na]] " ", " " ap[1] " ") == 0) ORIG[ap[na]] = (ap[na] in ORIG ? ORIG[ap[na]] " " ap[1] : ap[1])
      }
    }
  } while (chg)
  V = 0; I = 0
  tre = "(^|[^A-Za-z0-9_])trait[ \t]+ExternalLoginPlugin($|[^A-Za-z0-9_])"
  cnt = 0; defi = 0
  for (i = 1; i <= n; i++) if (T[i] ~ tre) { cnt++; defi = i }
  if (cnt == 0) inc("P0: no ExternalLoginPlugin trait found; cannot inspect")
  else if (cnt > 1) inc("P0: " cnt " ExternalLoginPlugin trait definitions found; cannot inspect")
  else {
    e = endof(defi)
    if (e == 0) inc("P0: trait braces are not balanced; cannot inspect")
    else {
      VIS["ExternalLoginPlugin"] = 1
      for (j = defi; j <= e; j++) {
        if (forb(T[j], 0) > 0) viol("P1", F[j] ":" N[j], "")
        addnames(T[j], 1, "")
      }
      qh = 1
      while (qh <= qt) {
        nm = QN[qh]; dp = QD[qh]; ch = QC[qh]; qh++
        VIS[nm] = 1
        # 別名（`X as Y`）は元の名前の定義も同じ深さでたどる。同名の別名の候補は全部たどる（連鎖は 6 段まで）
        tn[1] = nm; td[1] = 0; nt = 1
        for (wi = 1; wi <= nt; wi++) {
          if (!(tn[wi] in ORIG)) continue
          nc = split(ORIG[tn[wi]], oc, " ")
          for (ci = 1; ci <= nc; ci++) {
            dup = 0
            for (di = 1; di <= nt; di++) if (tn[di] == oc[ci]) dup = 1
            if (dup) continue
            if (td[wi] >= 6) { inc("P2: alias chain of " nm " is too long; cannot inspect"); break }
            tn[++nt] = oc[ci]; td[nt] = td[wi] + 1
          }
        }
        for (ti = 1; ti <= nt; ti++) {
        dre = "(^|[^A-Za-z0-9_])(struct|enum|type|trait|union)[ \t]+" tn[ti] "($|[^A-Za-z0-9_])"
        for (i = 1; i <= n; i++) {
          if (T[i] !~ dre) continue
          if (dp > 6) { inc("P2: depth limit exceeded at " nm "; cannot inspect"); continue }
          be = endof(i)
          if (be == 0) { inc("P2: definition of " nm " is not terminated; cannot inspect"); continue }
          nch = (ch == "" ? nm : ch " > " nm)
          for (j = i; j <= be; j++) {
            if (forb(T[j], 0) > 0) viol("P2", F[j] ":" N[j], " (via " nch ")")
            addnames(T[j], dp + 1, nch)
          }
        }
        }
      }
    }
  }
  for (i = 1; i <= n; i++)
    if (F[i] ~ /^crates\/plugin-[^\/]+\/.*\.rs$/ && forb(T[i], 3) > 0) viol("P3", F[i] ":" N[i], "")
  print "summary: violations=" V " inconclusive=" I
  if (V > 0) exit 1
  if (I > 0) exit 2
  exit 0
}
'

# scan <root>: root の crates/ の *.rs を走査し、結果を標準出力へ、終了コードを返す。
scan() {
  local root="$1" list="${TMP}/list.$$" all="${TMP}/all.$$" f
  : >"${all}"
  git -C "${root}" ls-files -z --cached --others --exclude-standard -- crates/ >"${list}" || return 2
  while IFS= read -r -d '' f; do
    case "${f}" in
      *.rs) ;;
      *) continue ;;
    esac
    case "${f}" in
      *$'\t'* | *$'\n'*)
        echo "I path with a control character; cannot inspect"
        return 2
        ;;
    esac
    if [ "$(tr -d '\0' <"${root}/${f}" | wc -c)" != "$(wc -c <"${root}/${f}")" ]; then
      echo "I a .rs file contains a NUL byte; cannot inspect"
      return 2
    fi
    awk -v f="${f}" '$0 !~ /^[ \t]*\/\// { print f "\t" FNR "\t" $0 }' "${root}/${f}" >>"${all}" || return 2
  done <"${list}"
  local rc=0
  awk "${AWK_PROG}" "${all}" || rc=$?
  rm -f -- "${list}" "${all}"
  return "${rc}"
}

# --- 自己試験 ---
FAILS=0
newfx() {
  local d
  d="$(mktemp -d "${TMP}/fx.XXXXXX")"
  git -C "${d}" init -q
  printf '%s' "${d}"
}
fx() { # fx <dir> <relpath>（本文は標準入力）
  mkdir -p "$(dirname "$1/$2")"
  cat >"$1/$2"
}
expect() { # expect <case> <rc> <rule|-> <dir>
  local id="$1" want="$2" rule="$3" d="$4" out rc=0 nl=$'\n' found=0
  out="$(scan "${d}")" || rc=$?
  if [ "${rc}" -ne "${want}" ]; then
    log "self-test ${id}: expected exit ${want}, got ${rc}"
    FAILS=$((FAILS + 1))
    return 0
  fi
  # パイプで grep -q に流さない（先に終わると書き手が Broken pipe になり、pipefail で判定が化ける。#7537）。
  case "${nl}${out}" in *"${nl}${rule} "*) found=1 ;; esac
  if [ "${rule}" != "-" ] && [ "${found}" -eq 0 ]; then
    log "self-test ${id}: expected a ${rule} finding"
    FAILS=$((FAILS + 1))
  fi
}
# 禁止の語を 1 つ足した trait を作る: tcase <id> <rule> <本文の 1 行>
tcase() {
  local d
  d="$(newfx)"
  printf 'pub trait ExternalLoginPlugin {\n    fn begin(&self, a: &ConnectionConfig, b: &FlowBinding, %s) -> u8;\n}\n' "$3" |
    fx "${d}" crates/x/src/lib.rs
  expect "$1" 1 "$2" "${d}"
}

self_test() {
  local d
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &ConnectionConfig, f: &FlowBinding, s: &ConnectionSecrets, h: &dyn OutboundHttp, k: &dyn Clock, r: &mut dyn Rng) -> u8;
}
EOF
  expect S1 0 - "${d}"
  tcase S2 P1 'x: &dyn FlowStateStore'
  tcase S3 P1 'x: &impl SecretProvider'
  tcase S4 P1 'x: &HostDeps'
  tcase S5a P1 'x: &dyn ConnectionLookup'
  tcase S5e P1 'x: &ConnectionRegistry'
  tcase S5f P1 'x: &[ValidConnection]'
  tcase S5g P1 'x: &[&ValidConnection]'
  tcase S5h P1 'x: Vec<ValidConnection>'
  tcase S5i P1 'x: &HashMap<ConnectionId, ValidConnection>'
  tcase S5j P1 "x: &[&'a ValidConnection]"
  tcase S5k P1 'x: [core::external_login::ValidConnection; 2]'
  tcase S5l P1 'x: impl Iterator<Item = &ValidConnection>'
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &ValidConnection, o: Option<&ValidConnection>) -> u8;
}
EOF
  fx "${d}" crates/plugin-x/src/lib.rs <<'EOF'
use core::external_login::ValidConnection;
EOF
  expect S5m 0 - "${d}"
  tcase S5b P1 'x: &[ConnectionConfig]'
  tcase S6a P1 'x: &PgPool'
  tcase S6b P1 'x: &db_contract::Handle'
  tcase S5c P1 'x: &[&ConnectionConfig]'
  tcase S5d P1 'x: &[&mut ConnectionSecrets]'
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF2'
use core::secret_provider::SecretProvider as Provider;
pub trait ExternalLoginPlugin {
    fn begin(&self, x: &dyn Provider) -> u8;
}
EOF2
  expect S19 1 P1 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF3'
use crate::Ctx as Context;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
pub struct Ctx {
    secrets: Arc<dyn SecretProvider>,
}
EOF3
  expect S20 1 P2 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF4'
use crate::Ctx as Mid;
use crate::Mid as Context;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
pub struct Ctx {
    store: Box<dyn FlowStateStore>,
}
EOF4
  expect S21 1 P2 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF5'
use crate::Ctx as M1;
use crate::M1 as M2;
use crate::M2 as M3;
use crate::M3 as M4;
use crate::M4 as M5;
use crate::M5 as M6;
use crate::M6 as Context;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
pub struct Ctx {
    secrets: Arc<dyn SecretProvider>,
}
EOF5
  expect S22 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF6'
use crate::HostDeps as Mid;
use crate::Mid as Context;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
EOF6
  expect S23 1 P1 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF7'
use crate::Mid as Context;
use crate::HostDeps as Mid;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
EOF7
  expect S24 1 P1 "${d}"
  # S25: 別モジュールの同名の別名が追跡先を上書きしない（後のファイルが無害な型でも Ctx をたどる）
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF8'
use crate::Ctx as Context;
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Context) -> u8;
}
pub struct Ctx {
    secrets: Arc<dyn SecretProvider>,
}
EOF8
  fx "${d}" crates/x/src/z.rs <<'EOF9'
use crate::Harmless as Context;
pub struct Harmless {
    n: u8,
}
EOF9
  expect S25 1 P2 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &PluginCtx) -> u8;
}
pub struct PluginCtx {
    secrets: Arc<dyn SecretProvider>,
}
EOF
  expect S7 1 P2 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &Ctx) -> u8;
}
struct Ctx { inner: Inner }
struct Inner {
    store: Box<dyn FlowStateStore>,
}
EOF
  expect S8 1 P2 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin: HostDeps {
    fn begin(&self) -> u8;
}
EOF
  expect S9a 1 P1 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    type Store: FlowStateStore;
    fn begin<S: SecretProvider>(&self, s: &S) -> u8
    where
        S: Send;
}
EOF
  expect S9b 1 P1 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self) -> u8
    where
        Self: KeyMaterial;
}
EOF
  expect S9c 1 P1 "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
/// SecretProvider は渡さない。
pub trait ExternalLoginPlugin {
    // HostDeps は渡さない。
    fn begin(&self, c: &ConnectionConfig) -> u8;
}
EOF
  expect S10 0 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn complete(&self, i: &CallbackInput) -> u8;
}
pub struct CallbackInput { code: String }
EOF
  expect S11 0 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub struct Other;
EOF
  expect S12 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/a.rs <<'EOF'
pub trait ExternalLoginPlugin { fn a(&self); }
EOF
  fx "${d}" crates/x/src/b.rs <<'EOF'
pub trait ExternalLoginPlugin { fn b(&self); }
EOF
  expect S13 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self) -> u8;
EOF
  expect S14 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/plugin-x/src/lib.rs <<'EOF'
use core::secret_provider::SecretProvider;
EOF
  expect S15 1 P3 "${d}"
  d="$(newfx)"
  fx "${d}" crates/plugin-x/src/lib.rs <<'EOF'
use core::external_login::ConnectionRegistry;
EOF
  expect S15-registry 1 P3 "${d}"
  d="$(newfx)"
  fx "${d}" crates/plugin-x/src/lib.rs <<'EOF'
pub struct Harmless;
EOF
  expect S16 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &A0) -> u8;
}
struct A0 { n: A1 }
struct A1 { n: A2 }
struct A2 { n: A3 }
struct A3 { n: A4 }
struct A4 { n: A5 }
struct A5 { n: A6 }
struct A6 { n: A7 }
struct A7 { n: A8 }
struct A8 { n: u8 }
EOF
  expect S17 2 - "${d}"
  d="$(newfx)"
  fx "${d}" crates/x/src/lib.rs <<'EOF'
pub trait ExternalLoginPlugin {
    fn begin(&self, c: &A) -> u8;
}
struct A(B);
struct B(Box<dyn FlowStateStore>);
EOF
  expect S18 1 P2 "${d}"
}

self_test
if [ "${FAILS}" -ne 0 ]; then
  log "self-test failed (${FAILS} case(s)); not scanning"
  exit 1
fi
log "self-test passed"

rc=0
out="$(scan "${ROOT_DIR}")" || rc=$?
printf '%s\n' "${out}"
case "${rc}" in
  0) log "PLG-20 scan: no violations" ;;
  1) log "PLG-20 scan: violations found" ;;
  *) log "PLG-20 scan: cannot inspect (exit ${rc}); the result is unverified" ;;
esac
exit "${rc}"
