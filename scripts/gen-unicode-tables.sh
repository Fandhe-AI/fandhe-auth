#!/usr/bin/env bash
# Unicode 18.0.0 の表（crates/core/src/unicode_text/tables.rs）を標準出力へ生成する（TASK-296。OCL-63・D-2026-12-18-6 の (3)(b)）。
# 使い方: scripts/gen-unicode-tables.sh <UCD のファイルを置いたディレクトリ> > tables.rs
# 入力は取得済みのファイルで、ネットワークには出ない。UCD のファイル自体はコミットしない。取得元（版は 18.0.0 に固定）:
#   https://www.unicode.org/Public/18.0.0/ucd/DerivedCoreProperties.txt
#   https://www.unicode.org/Public/18.0.0/ucd/extracted/DerivedGeneralCategory.txt
#   https://www.unicode.org/Public/18.0.0/ucd/PropList.txt
#   https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt
#   https://www.unicode.org/Public/18.0.0/ucd/DerivedNormalizationProps.txt
# 入力の SHA-256 が違う、または件数の検算が合わないときは終了コード 2（fail-closed）。
# Python の unicodedata は版が Python に連動するので使わない。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

require_cmd python3
if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
  echo "usage: scripts/gen-unicode-tables.sh <ucd-dir>" >&2
  exit 2
fi

# shellcheck disable=SC2016  # Python のソースを単一引用符で渡す（シェル展開しない）
exec python3 -I -c '
import hashlib, os, sys

d = sys.argv[1]
HASHES = {
    "DerivedCoreProperties.txt": "09c928886a178fcafd93c29e4bd59073a058e5a100b716d425cb563ab50f68c9",
    "DerivedGeneralCategory.txt": "d6b151d2d40ee9b1876d26f417980f45ffae47b6055ccf7203cb31f07a030f94",
    "PropList.txt": "f438f532e8737bb8a2702126cdf9c4af5e357c58c7acf9d9eb2fc7c1a1d955d6",
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "DerivedNormalizationProps.txt": "98ac7f67d985fe781e317f6182e885e94cabb0c314769e6dd73e48b226931ccd",
}

def fail(msg):
    sys.stderr.write("gen-unicode-tables: " + msg + "\n")
    sys.exit(2)

for name, want in HASHES.items():
    p = os.path.join(d, name)
    try:
        got = hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        fail("cannot read " + name)
    if got != want:
        fail("sha256 mismatch: " + name)

def lines(name):
    for raw in open(os.path.join(d, name), encoding="utf-8"):
        s = raw.split("#", 1)[0].strip()
        if s:
            yield [f.strip() for f in s.split(";")]

def rng(field):
    if ".." in field:
        a, b = field.split("..")
        return int(a, 16), int(b, 16)
    v = int(field, 16)
    return v, v

def prop_set(name, props):
    s = set()
    for f in lines(name):
        if f[1] in props:
            a, b = rng(f[0])
            s.update(range(a, b + 1))
    return s

def to_ranges(cps):
    out = []
    for c in sorted(cps):
        if out and out[-1][1] + 1 == c:
            out[-1][1] = c
        else:
            out.append([c, c])
    return [tuple(r) for r in out]

rejected = prop_set("DerivedGeneralCategory.txt", {"Cc", "Cf", "Zl", "Zp"}) | prop_set(
    "DerivedCoreProperties.txt", {"Default_Ignorable_Code_Point"})
white = prop_set("PropList.txt", {"White_Space"})
fce = prop_set("DerivedNormalizationProps.txt", {"Full_Composition_Exclusion"})

ccc = {}
decomp = {}
for f in lines("UnicodeData.txt"):
    cp = int(f[0], 16)
    c = int(f[3])
    if c:
        ccc[cp] = c
    dec = f[5]
    if dec and not dec.startswith("<"):
        parts = [int(x, 16) for x in dec.split()]
        if len(parts) not in (1, 2):
            fail("unexpected decomposition length")
        decomp[cp] = parts

ccc_ranges = []
for cp in sorted(ccc):
    if ccc_ranges and ccc_ranges[-1][1] + 1 == cp and ccc_ranges[-1][2] == ccc[cp]:
        ccc_ranges[-1][1] = cp
    else:
        ccc_ranges.append([cp, cp, ccc[cp]])
compose = sorted((p[0], p[1], cp) for cp, p in decomp.items() if len(p) == 2 and cp not in fce)
decomp_rows = [(cp, p[0], p[1] if len(p) == 2 else 0) for cp, p in sorted(decomp.items())]
rej_r = to_ranges(rejected)
white_r = to_ranges(white)

expect = [
    ("rejected code points", len(rejected), 4273), ("rejected ranges", len(rej_r), 27),
    ("white space code points", len(white), 25), ("white space ranges", len(white_r), 10),
    ("canonical decompositions", len(decomp), 2081), ("full composition exclusions", len(fce), 1120),
    ("composition pairs", len(compose), 961), ("ccc code points", len(ccc), 1002),
    ("ccc ranges", len(ccc_ranges), 422),
]
for label, got, want in expect:
    if got != want:
        fail("count mismatch: %s got %d want %d" % (label, got, want))

def table(name, ty, rows, doc):
    o = ["/// " + doc, "#[rustfmt::skip]", "pub(super) const %s: &[%s] = &[" % (name, ty)]
    cur = "   "
    for r in rows:
        item = " (" + ", ".join("0x%04X" % x if i < 3 and ty != "(u32, u32, u8)" or (ty == "(u32, u32, u8)" and i < 2) else str(x) for i, x in enumerate(r)) + "),"
        if len(cur) + len(item) > 100:
            o.append(cur)
            cur = "   "
        cur += item
    o.append(cur)
    o.append("];")
    return "\n".join(o)

print("""// 生成物。手で直さない。`scripts/gen-unicode-tables.sh <UCD 18.0.0 のディレクトリ>` の標準出力である。
// 入力（Unicode 18.0.0 の公開データ）の SHA-256:
//   DerivedCoreProperties.txt  %s
//   DerivedGeneralCategory.txt %s
//   PropList.txt               %s
//   UnicodeData.txt            %s
//   DerivedNormalizationProps.txt %s
// Unicode のデータファイルの著作権表示: Copyright (c) 1991-2026 Unicode, Inc. 許諾の条件は `LICENSE-UNICODE`（Unicode License v3）。
// 版を上げるときは、生成器の入力の版とハッシュ・件数の検算・`UNICODE_VERSION` を同じ変更で直す。
// 拒否する符号位置が減る差があれば、マージの前に利用者に伺う（D-2026-12-18-6 の (3)(b)(i)）。
""" % tuple(HASHES[n] for n in ["DerivedCoreProperties.txt", "DerivedGeneralCategory.txt", "PropList.txt", "UnicodeData.txt", "DerivedNormalizationProps.txt"]))
print("/// 表の Unicode の版（D-2026-12-18-6 の (3)(b)(i)）。")
print("pub(super) const UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);\n")
print(table("REJECTED", "(u32, u32)", rej_r, "拒否する符号位置の範囲（Cc・Cf・Zl・Zp と Default_Ignorable_Code_Point の和集合。整列済み）。"))
print()
print(table("WHITE_SPACE", "(u32, u32)", white_r, "White_Space の範囲（整列済み）。"))
print()
print(table("CCC", "(u32, u32, u8)", [tuple(r) for r in ccc_ranges], "結合クラスが 0 でない範囲（始点・終点・クラス。整列済み）。"))
print()
print(table("DECOMP", "(u32, u32, u32)", decomp_rows, "正準の分解（符号位置・1 つ目・2 つ目。単独は 2 つ目が 0。Hangul を除く。整列済み）。"))
print()
print(table("COMPOSE", "(u32, u32, u32)", compose, "正準の合成の対（1 つ目・2 つ目・合成後。Full_Composition_Exclusion を除く。整列済み）。"))
' "$1"
