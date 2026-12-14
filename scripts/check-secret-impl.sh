#!/usr/bin/env bash
# 秘密値の型の実装が workspace に 1 つだけ（crates/secret）であることを数える（TASK-511 (7/8)・SECR-15・SECR-31）。
# 発見的な走査で、人のレビュー（TASK-83）の代わりにならない。SECR-31 は検討中で、この走査の合格を確定の根拠にしない（CG-2・ACPT-7）。
# 検査を外す引数・環境変数・例外の許可リストは作らない（DPOL-30〜32）。make check・CI への結線は未実施（#590 = TASK-511 8/8 で扱うかを決める）。
#
# 対象: `git ls-files --cached --others --exclude-standard -- crates/` の *.rs と Cargo.toml の全部、およびルートの Cargo.toml（S2 のみ）（試験専用 crate と trial-deps/fuzz も合否に入れる）。
#   前処理で、コメント・文字列・raw string・文字リテラルを行番号を保って除く。
# 用語: 生の値の欄 = 本体に String・str・OsString・CString・Bytes・BytesMut・Vec<u8>・[u8 のどれかが出る（型引数つきの struct/enum を含む）。
#       入れ物 = 本体に SecretString が出る型（SecretString 自身を除く）。入れ物は実装に数えない。
# 規則（合否）:
#   S1: 生の値の欄を持つ入れ物でない型で、名前が秘密値らしい（Secret で始まる・Password/Token などで終わる）か、
#       固有の impl に self を取る expose*／reveal* がある。
#   S2: Cargo.toml が外部の秘密値の crate（secrecy・secstr・secret-vault・redact・veil）へ依存する。
# 参考（合否に入れない。実装とみなすかは人が決める）:
#   R1: S1 に当たらず生の欄を持ち、手書きの Debug／Display に redacted・REDACTED・***・len= が出る型（文字列を除く前の原文で見る）。
#   R2: 名前か expose が S1 の条件に当たり、生の欄と SecretString の両方を持つ型。
# 終了コード: 0 = S1 がちょうど 1 件で crates/secret/src/ の下・S2 が 0 件。
#   1 = S1 が 2 件以上・S1 が 1 件でも場所が違う・S2 が 1 件以上・自己試験の失敗。
#   2 = 検査不能（S1 が 0 件＝走査が効いていない・括弧の不対応・対象 0 件・crates/secret/src/lib.rs が無い・git や awk の失敗・制御文字や通常でないパス）。
#   違反（1）と検査不能（2）が両方あるときは 1 を優先する（S1 が 2 件以上・S1 が 1 件で場所が違う・S2 が 1 件以上のどれかがあれば 1、無ければ 2）。
# 限界: 名前が中立で expose も持たない型は S1 に出ない（R1 で一部を補う）。生の欄と SecretString を混ぜた型は S1 に出ない（R2）。
#   マクロが作る型・`use String as S` の別名・`struct` と名前の間で改行した形は見えない。BSD awk（macOS）は未検証。
# 出力は規則 ID・件数・相対パス:行・型名だけ（ソースの行の中身・絶対パスは出さない）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
export LC_ALL=C

for c in git awk mktemp grep sort find; do
  require_cmd "${c}" || exit 2
done

SECRET_SRC_PREFIX='crates/secret/src/'
TMP_DIR="$(mktemp -d)" || exit 2
trap 'rm -rf -- "${TMP_DIR}"' EXIT

AWK_PROG="$(
  cat <<'AWK'
function isid(c) { return c ~ /[A-Za-z0-9_]/ }

# strip(line): コメント・文字列・raw string・文字リテラルを空白に置き換える。状態は行をまたいで持つ。
function strip(line,   out, i, n, c, c2, n1, j, h, pc, pp, ok) {
  if (blk == 0 && !instr && !inraw && line !~ /["'\/]/) return line
  n = length(line); out = ""; i = 1
  while (i <= n) {
    c = substr(line, i, 1)
    if (blk > 0) {
      c2 = substr(line, i, 2)
      if (c2 == "*/") { blk--; i += 2 } else if (c2 == "/*") { blk++; i += 2 } else i++
      continue
    }
    if (inraw) {
      if (c == "\"") {
        h = 0
        while (h < rawn && substr(line, i + 1 + h, 1) == "#") h++
        if (h == rawn) { inraw = 0; i += 1 + h } else i++
      } else i++
      continue
    }
    if (instr) {
      if (c == "\\") i += 2
      else if (c == "\"") { instr = 0; i++ }
      else i++
      continue
    }
    c2 = substr(line, i, 2)
    if (c2 == "//") break
    if (c2 == "/*") { blk = 1; i += 2; out = out " "; continue }
    if (c == "\"") { instr = 1; out = out " "; i++; continue }
    if (c == "r") {
      pc = (i > 1) ? substr(line, i - 1, 1) : ""
      pp = (i > 2) ? substr(line, i - 2, 1) : ""
      ok = (pc == "" || !isid(pc) || (pc == "b" && (pp == "" || !isid(pp))))
      if (ok) {
        j = i + 1; h = 0
        while (substr(line, j, 1) == "#") { h++; j++ }
        if (substr(line, j, 1) == "\"") { inraw = 1; rawn = h; i = j + 1; out = out " "; continue }
      }
    }
    if (c == "'") {
      n1 = substr(line, i + 1, 1)
      if (n1 == "\\") {
        j = i + 3
        while (j <= n && substr(line, j, 1) != "'") j++
        i = j + 1; out = out " "; continue
      }
      if (n1 != "" && substr(line, i + 2, 1) == "'") { i += 3; out = out " "; continue }
      if (n1 != "" && index(PR, n1) == 0) {
        for (j = i + 2; j <= i + 5 && j <= n; j++) if (substr(line, j, 1) == "'") break
        if (j <= i + 5 && j <= n) { i = j + 1; out = out " "; continue }
      }
    }
    out = out c; i++
  }
  return out
}

# grab(i, p, mode): 行 i の列 p から、括弧の対応が閉じるか深さ 0 の ; までを GTXT に集める。
# mode "def" は ; か } で閉じるまで、"impl" は最初の { が閉じるまで。GOPEN は最初の { の位置、GEND は最後の行。
function grab(i, p, mode,   ln, s, k, n, c, depth, opened, done) {
  GTXT = ""; GOPEN = 0; GEND = i; depth = 0; opened = 0; done = 0; ln = i
  s = substr(CL[i], p)
  while (1) {
    n = length(s)
    for (k = 1; k <= n; k++) {
      c = substr(s, k, 1)
      if (c == "{" || c == "(" || c == "[") {
        depth++
        if (c == "{" && mode == "impl" && !opened) { opened = 1; GOPEN = length(GTXT) + k }
      } else if (c == "}" || c == ")" || c == "]") {
        depth--
        if (depth < 0) { done = 1; k--; break }
        if (depth == 0 && c == "}") { done = 1; break }
      } else if (c == ";" && depth == 0) { done = 1; k--; break }
    }
    if (done) { GTXT = GTXT substr(s, 1, k); GEND = ln; return }
    GTXT = GTXT s " "
    ln++
    if (ln > NL) { GEND = NL; return }
    s = CL[ln]
  }
}

function lastseg(tok,   a, m) {
  m = split(tok, a, ":")
  return a[m]
}

function cargo(line,   q, nm) {
  sub(/#.*/, "", line)
  q = "[\"']?"
  nm = "(secrecy|secstr|secret-vault|redact|veil)"
  if (line ~ ("^[ \t]*" q nm q "[ \t]*[=.]") ||
      line ~ ("^[ \t]*[[][^]]*dependencies" q "[ \t]*[.][ \t]*" q nm q "[ \t]*[]]") ||
      line ~ ("package[ \t]*=[ \t]*[\"']" nm "[\"']"))
    print "S2\t" FILENAME ":" FNR
}

function finish(f,   i, j, t, o1, c1, o2, c2, o3, c3, np, parts, cr, line, p, mm, endp, w, kw, name, tmp, rawf, gen, cont, hdr, body, tail, k, d, ch, rtxt, nm, pos, from, ikw, pre) {
  o1 = c1 = o2 = c2 = o3 = c3 = 0
  for (i = 1; i <= NL; i++) {
    t = CL[i]
    o1 += gsub(/[{]/, "", t); c1 += gsub(/[}]/, "", t)
    o2 += gsub(/[(]/, "", t); c2 += gsub(/[)]/, "", t)
    o3 += gsub(/[[]/, "", t); c3 += gsub(/[]]/, "", t)
  }
  if (o1 != c1 || o2 != c2 || o3 != c3) { print "ERR\t" f "\tunbalanced"; return }
  np = split(f, parts, "/"); cr = parts[2]
  for (i = 1; i <= NL; i++) {
    line = CL[i]; p = 1
    while (p <= length(line) && match(substr(line, p), DEFRE)) {
      mm = substr(line, p + RSTART - 1, RLENGTH)
      endp = p + RSTART - 1 + RLENGTH
      sub(/^[^A-Za-z]+/, "", mm)
      split(mm, w, /[ \t]+/); kw = w[1]; name = w[2]
      grab(i, endp, "def")
      tmp = GTXT; gsub(/[^A-Za-z0-9_]/, " ", tmp); tmp = " " tmp " "
      rawf = (tmp ~ / (String|str|OsString|CString|Bytes|BytesMut) /) ||
              (GTXT ~ /Vec[ \t]*<[ \t]*u8[ \t]*>/) || (GTXT ~ /[[][ \t]*u8/)
      gen = ((kw == "struct" || kw == "enum") && GTXT ~ /^[ \t]*</)
      cont = (name != "SecretString" && tmp ~ / SecretString /)
      nd++
      D_p[nd] = f ":" i; D_n[nd] = name; D_cr[nd] = cr; D_raw[nd] = (rawf || gen); D_rawonly[nd] = rawf; D_cont[nd] = cont
      p = endp
    }
  }
  for (i = 1; i <= NL; i++) {
    from = 1
    while (from <= length(CL[i]) && match(substr(CL[i], from), IMPLRE)) {
      ikw = from + RSTART - 1 + index(substr(CL[i], from + RSTART - 1, RLENGTH), "impl") - 1
      from = ikw + 4
      pre = substr(CL[i], 1, ikw - 1)
      sub(/unsafe[ \t]*$/, "", pre); sub(/[ \t]+$/, "", pre)
      if (pre != "" && substr(pre, length(pre), 1) !~ /[;{}\]]/) continue
      grab(i, ikw + 4, "impl")
      if (GOPEN == 0) continue
      hdr = substr(GTXT, 1, GOPEN - 1); body = substr(GTXT, GOPEN)
      if (match(hdr, FORRE)) {
        tail = substr(hdr, RSTART + RLENGTH)
        if (hdr ~ /(Debug|Display)[ \t]+for[ \t]/ && match(tail, /^[ \t]*[A-Za-z0-9_:]+/)) {
          nm = substr(tail, RSTART, RLENGTH); gsub(/[ \t]/, "", nm); nm = lastseg(nm)
          rtxt = ""
          for (j = i; j <= GEND; j++) rtxt = rtxt RAW[j] " "
          if (rtxt ~ /redacted|REDACTED|[*][*][*]|len=/) R1F[cr SUBSEP nm] = 1
        }
      } else {
        tail = hdr; sub(/^[ \t]+/, "", tail)
        if (substr(tail, 1, 1) == "<") {
          d = 0
          for (k = 1; k <= length(tail); k++) {
            ch = substr(tail, k, 1)
            if (ch == "<") d++
            else if (ch == ">" && substr(tail, k - 1, 1) != "-") { d--; if (d == 0) break }
          }
          tail = substr(tail, k + 1)
        }
        if (match(tail, /^[ \t]*[A-Za-z0-9_:]+/) && body ~ EXPRE) {
          nm = substr(tail, RSTART, RLENGTH); gsub(/[ \t]/, "", nm); nm = lastseg(nm)
          EXPO[cr SUBSEP nm] = 1
        }
      }
    }
  }
}

function report(   d, key, nameok, ex) {
  for (d = 1; d <= nd; d++) {
    key = D_cr[d] SUBSEP D_n[d]
    nameok = (D_n[d] ~ NAMERE)
    ex = (key in EXPO)
    if (D_raw[d] && !D_cont[d] && (nameok || ex)) print "S1\t" D_p[d] "\t" D_n[d]
    else if (D_rawonly[d] && D_cont[d] && (nameok || ex)) print "R2\t" D_p[d] "\t" D_n[d]
    else if (D_rawonly[d] && !D_cont[d] && (key in R1F)) print "R1\t" D_p[d] "\t" D_n[d]
  }
  print "FILES\t" NF_FILES
}

BEGIN {
  for (c = 32; c < 127; c++) PR = PR sprintf("%c", c)
  DEFRE = "(^|[^A-Za-z0-9_#])(struct|enum|union|type)[ \t]+[A-Za-z_][A-Za-z0-9_]*"
  IMPLRE = "(^|[^A-Za-z0-9_])impl([^A-Za-z0-9_]|$)"
  FORRE = "(^|[^A-Za-z0-9_])for([^A-Za-z0-9_]|$)"
  EXPRE = "fn[ \t]+(expose|reveal)[A-Za-z0-9_]*[^;{]*[^A-Za-z0-9_]self"
  NAMERE = "^Secret|(Secret|Secrets|Password|Passphrase|Pepper|Token|PrivateKey|RecoveryCode|AuthCode|DeviceCode|UserCode|Kek|Sensitive|Redacted|Zeroizing|Opaque)$"
}
FNR == 1 {
  if (PF != "") finish(PF)
  PF = FILENAME; NF_FILES++; NL = 0; blk = 0; instr = 0; inraw = 0; rawn = 0
  delete RAW; delete CL
}
{
  if (FILENAME ~ /(^|\/)Cargo\.toml$/) { cargo($0); next }
  NL = FNR; RAW[FNR] = $0; CL[FNR] = strip($0)
}
END { if (PF != "") finish(PF); report() }
AWK
)"

# scan <出力先> <file>...: 引数のファイル（cwd からの相対パス）を 1 回の awk に渡す。
scan() {
  local out="$1"
  shift
  [ "$#" -gt 0 ] || return 2
  awk "${AWK_PROG}" "$@" >"${out}" || return 2
}

# verdict <走査の出力>: V_S1・V_S2・V_ERR・V_PLACED と V_CODE（0/1/2）を決める。
V_S1=0 V_S2=0 V_ERR=0 V_PLACED=0 V_CODE=2
verdict() {
  local counts
  counts="$(awk -F'\t' -v pre="${SECRET_SRC_PREFIX}" '
    $1 == "S1" { s1++; if (index($2, pre) == 1) pl++ }
    $1 == "S2" { s2++ }
    $1 == "ERR" { er++ }
    END { print s1 + 0, s2 + 0, er + 0, pl + 0 }' "$1")" || return 2
  read -r V_S1 V_S2 V_ERR V_PLACED <<<"${counts}"
  if [ "${V_S1}" -ge 2 ] || [ "${V_S2}" -ge 1 ] || { [ "${V_S1}" -eq 1 ] && [ "${V_PLACED}" -ne 1 ]; }; then
    V_CODE=1
  elif [ "${V_ERR}" -ge 1 ] || [ "${V_S1}" -eq 0 ]; then
    V_CODE=2
  else
    V_CODE=0
  fi
}

# --- 自己試験: 合成の見本（本物らしい秘密値は置かない）で検出器が働くことを毎回確かめる。ケースは子シェルで流し、失敗はログで親へ伝える ---
st_run() { # <ラベル> <期待の終了コード> <期待の S1> <期待の S2> : cwd のケースの crates/ を走査する
  local label="$1" want="$2" w1="$3" w2="$4" out files=() f
  out="$(mktemp "${TMP_DIR}/out.XXXXXX")"
  while IFS= read -r f; do files[${#files[@]}]="${f}"; done < <(find crates -type f | sort)
  [ -f Cargo.toml ] && files[${#files[@]}]="Cargo.toml"
  if ! scan "${out}" "${files[@]}"; then
    log "selftest ${label}: scan failed"
    return 0
  fi
  verdict "${out}" || V_CODE=2
  if [ "${V_CODE}" -ne "${want}" ] || [ "${V_S1}" -ne "${w1}" ] || [ "${V_S2}" -ne "${w2}" ]; then
    log "selftest ${label}: code=${V_CODE} S1=${V_S1} S2=${V_S2} (want ${want}/${w1}/${w2})"
  fi
}
st_case() { # <名前> : ケースのディレクトリを作って cd する（呼び出し元は子シェル）
  mkdir -p -- "${TMP_DIR}/case-$1/crates"
  cd -- "${TMP_DIR}/case-$1"
}

selftest() {
  # 陽性: SECR-15 の 3 つの形（*** を出す・len= を出す・Display が無い）をまねた 3 件
  (
    st_case three
    mkdir -p crates/secret/src
    cat >crates/secret/src/lib.rs <<'EOF'
pub struct SecretA(String);
impl fmt::Debug for SecretA {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "***") }
}
pub struct SecretB { inner: String }
impl fmt::Debug for SecretB {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "len={}", self.inner.len()) }
}
pub struct Token(String);
EOF
    st_run three 1 3 0
  )
  # 陽性: そのほかの形（Vec<u8>・型引数つき・別ファイルの expose・型の別名・列挙子・where 句つきの複数行・外部の crate への依存）
  (
    st_case positives
    mkdir -p crates/core/src crates/other
    cat >crates/core/src/a.rs <<'EOF'
pub struct SessionSecret(Vec<u8>);
pub struct Secret<T>(T);
pub struct Holder(String);
type DbPassword = String;
pub enum RefreshToken { A(String), B }
pub struct ApiToken<T>
where
    T: Clone,
{
    inner: Vec<u8>,
    t: T,
}
EOF
    cat >crates/core/src/b.rs <<'EOF'
impl Holder {
    pub fn expose_value(&self) -> &str { "" }
}
EOF
    cat >crates/other/Cargo.toml <<'EOF'
[dependencies]
secrecy = "1"
EOF
    st_run positives 1 6 1
  )
  # 陰性: コメント・文字列・raw string・入れ物・数値・ライフタイムと '"' の後ろの定義の数え方
  (
    st_case negatives
    mkdir -p crates/secret/src
    cat >crates/secret/src/lib.rs <<'EOF'
// struct FakeSecretA(String);
/* struct FakeSecretB(String); /* nested struct FakeSecretC(String); */ struct FakeSecretD(String); */
const S: &str = "struct FakeSecretE(String);";
const R: &str = r#"struct FakeSecretF(String); "quoted" "#;
const M: &str = "multi
struct FakeSecretG(String);
line";
pub struct WrapToken(SecretString);
pub struct SecretCount(u32);
fn f<'a>(x: &'a str) -> char { let _c = '"'; let _d = '\''; let _e = '{'; 'x' }
pub struct SecretX(String);
EOF
    st_run negatives 0 1 0
  )
  (
    st_case wrongplace
    mkdir -p crates/core/src
    printf 'pub struct SecretA(String);\n' >crates/core/src/lib.rs
    st_run wrongplace 1 1 0
  )
  (
    st_case two
    mkdir -p crates/secret/src crates/core/src
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf 'pub struct SecretB(String);\n' >crates/core/src/lib.rs
    st_run two 1 2 0
  )
  (
    st_case zero
    mkdir -p crates/secret/src
    printf 'pub struct Plain(u32);\n' >crates/secret/src/lib.rs
    st_run zero 2 0 0
  )
  (
    st_case unbalanced
    mkdir -p crates/secret/src
    printf 'pub struct SecretA(String);\nfn f() {\n' >crates/secret/src/lib.rs
    st_run unbalanced 2 0 0
  )
  (
    st_case s2only
    mkdir -p crates/secret/src crates/core
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '[dependencies]\nsecstr = { version = "0.5" }\n' >crates/core/Cargo.toml
    st_run s2only 1 1 1
  )
  # 陽性: 同じ行の型定義と impl・引用符つきの依存キー・テーブル名・ルートの別名定義
  (
    st_case sameline
    mkdir -p crates/secret/src
    printf 'pub struct Holder(String); impl Holder { pub fn expose(&self) -> &str { "" } }\n' >crates/secret/src/lib.rs
    st_run sameline 0 1 0
  )
  (
    st_case quotedkey
    mkdir -p crates/secret/src crates/core
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '[dependencies]\n"secrecy" = "1"\n' >crates/core/Cargo.toml
    st_run quotedkey 1 1 1
  )
  (
    st_case quotedtable
    mkdir -p crates/secret/src crates/core
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '[dependencies."secstr"]\nversion = "0.5"\n' >crates/core/Cargo.toml
    st_run quotedtable 1 1 1
  )
  (
    st_case quotedsection
    mkdir -p crates/secret/src crates/core
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '["dependencies"."secrecy"]\nversion = "1"\n' >crates/core/Cargo.toml
    st_run quotedsection 1 1 1
  )
  (
    st_case spacedsection
    mkdir -p crates/secret/src crates/core
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '[ dependencies . "secrecy" ]\nversion = "1"\n' >crates/core/Cargo.toml
    st_run spacedsection 1 1 1
  )
  (
    st_case rootalias
    mkdir -p crates/secret/src
    printf 'pub struct SecretA(String);\n' >crates/secret/src/lib.rs
    printf '[workspace.dependencies]\nsafe = { package = "secrecy", version = "1" }\n' >Cargo.toml
    st_run rootalias 1 1 1
  )
}

st_log="${TMP_DIR}/selftest.log"
st_rc=0
selftest 2>"${st_log}" || st_rc=$?
if [ "${st_rc}" -ne 0 ] || [ -s "${st_log}" ]; then
  cat "${st_log}" >&2
  log "error: self-test failed; the detector is not trusted"
  exit 1
fi

# --- 本走査 ---
cd "${ROOT_DIR}"
list="${TMP_DIR}/list"
git ls-files -z --cached --others --exclude-standard -- crates/ >"${list}" || {
  log "error: failed to list files; cannot inspect"
  exit 2
}
rs_files=()
toml_files=()
while IFS= read -r -d '' f; do
  case "${f}" in
    *[[:cntrl:]]*)
      log "error: a path contains a control character; cannot inspect"
      exit 2
      ;;
  esac
  if [ -L "${f}" ] || [ ! -f "${f}" ]; then
    log "error: a path is not a regular file; cannot inspect"
    exit 2
  fi
  case "${f}" in
    *.rs) rs_files[${#rs_files[@]}]="${f}" ;;
    */Cargo.toml) toml_files[${#toml_files[@]}]="${f}" ;;
  esac
done <"${list}"
# ルートの Cargo.toml の [workspace.dependencies]（別名定義の package = "..." を含む）も S2 の対象にする
if [ -L Cargo.toml ] || { [ -e Cargo.toml ] && [ ! -f Cargo.toml ]; }; then
  log "error: the root Cargo.toml is not a regular file; cannot inspect"
  exit 2
fi
[ -f Cargo.toml ] && toml_files[${#toml_files[@]}]="Cargo.toml"

if [ "${#rs_files[@]}" -eq 0 ] || [ ! -f "${SECRET_SRC_PREFIX}lib.rs" ]; then
  log "error: no target files or ${SECRET_SRC_PREFIX}lib.rs is missing; cannot inspect"
  exit 2
fi

out="${TMP_DIR}/scan.out"
if ! scan "${out}" "${rs_files[@]}" "${toml_files[@]}"; then
  log "error: scan failed; cannot inspect"
  exit 2
fi
verdict "${out}" || {
  log "error: cannot read the scan result"
  exit 2
}

log "S1 (implementations): ${V_S1} (under ${SECRET_SRC_PREFIX}: ${V_PLACED}); S2 (external secret crates): ${V_S2}; scan errors: ${V_ERR}"
awk -F'\t' '$1 == "S1" || $1 == "S2" || $1 == "ERR" { print "  " $1 ": " $2 ($3 != "" ? " " $3 : "") }' "${out}" >&2
r1="$(awk -F'\t' '$1 == "R1" { n++ } END { print n + 0 }' "${out}")"
r2="$(awk -F'\t' '$1 == "R2" { n++ } END { print n + 0 }' "${out}")"
log "reference only (not counted): R1=${r1} R2=${r2}; whether any of them is a second implementation is a human decision"
awk -F'\t' '$1 == "R1" || $1 == "R2" { print "  " $1 ": " $2 " " $3 }' "${out}" >&2
case "${V_CODE}" in
  0) log "ok: exactly one secret-type implementation, under ${SECRET_SRC_PREFIX}" ;;
  1) log "violation: expected exactly one implementation under ${SECRET_SRC_PREFIX} and no external secret crate" ;;
  *) log "cannot inspect: no known implementation found or the scan was incomplete" ;;
esac
exit "${V_CODE}"
