#!/usr/bin/env bash
# deny.toml の licenses の例外以外の設定が、認めた値のままかを検査する（DPOL-20・#7500）。呼び出し元: `make deny-settings`・scripts/lint.sh・scripts/run-dependency-audit.sh。
# 解析した表を丸ごと期待値と照合し、未知のキー・表は違反にする（拒否が既定）。[licenses] の allow・exceptions の中身は check-license-exceptions.sh が見る。
# 値を変えるとき（厳しくする変更も含む）は、人の承認・記録と同じ PR で下の期待値も直す。引数・環境変数で外す口は作らない（DPOL-30〜32）。
# 規則（〔提案〕・暫定。決めるのは人）: V1 既知のキーの値が違う・無い / V2 想定外のキー・表（件数だけ） / V3 advisories.ignore が空でない（件数だけ） /
#   V4 bans.skip・bans.skip-tree がある（空でも違反）。
# 毎回、先に自己試験を流す。出力は規則名・固定の一覧のキー名・件数だけ（deny.toml の中身は写さない。SECR-23）。DPOL-20 を確定にしない（ACPT-7）。
# 終了コード: 0 合格 / 1 違反か自己試験の失敗 / 2 検査不能（fail-closed）。
set -euo pipefail
unset CDPATH
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

reject_args "$(basename "$0")" "$@"
require_cmd python3 || exit 2

rc=0
python3 -I - "${ROOT_DIR}" <<'PY' || rc=$?
import os, sys

# tomllib が無い環境は自己試験の失敗（1）ではなく検査不能（2）にする
try:
    import tomllib
except Exception:
    print("error: tomllib is not available", file=sys.stderr)
    sys.exit(2)

REGISTRY = "https://github.com/rust-lang/crates.io-index"
# 表ごとの認める値。None は存在だけを許すキー（中身は別の検査が見る）。
EXPECTED = {
    "graph": {"all-features": True},
    "advisories": {"unmaintained": "all", "unsound": "all", "yanked": "deny", "ignore": []},
    "bans": {"multiple-versions": "warn", "wildcards": "deny", "deny": [{"crate": "rsa", "reason": str}]},
    "sources": {"unknown-registry": "deny", "unknown-git": "deny", "allow-registry": [REGISTRY], "allow-git": []},
    "licenses": {"confidence-threshold": 0.8, "allow": None, "exceptions": None},
}
SKIPS = ("skip", "skip-tree")


def same(got, want):
    """型まで一致するか（True と 1 を同じにしない）。want の str は「文字列なら何でもよい」。"""
    if want is str:
        return type(got) is str
    if type(got) is not type(want):
        return False
    if isinstance(want, dict):
        return set(got) == set(want) and all(same(got[k], want[k]) for k in want)
    if isinstance(want, list):
        return len(got) == len(want) and all(same(g, w) for g, w in zip(got, want))
    return got == want


def judge(text):
    d = tomllib.loads(text)
    viols = []
    unknown = sum(1 for k in d if k not in EXPECTED)
    for sec, keys in EXPECTED.items():
        table = d.get(sec)
        if type(table) is not dict:
            viols.append("V1 " + sec)
            continue
        for key in table:
            if key in keys:
                continue
            if sec == "bans" and key in SKIPS:
                viols.append("V4 bans." + key)
            else:
                unknown += 1
        for key, want in keys.items():
            if want is None:
                continue
            name = "%s.%s" % (sec, key)
            if key not in table:
                viols.append("V1 " + name)
            elif name == "advisories.ignore" and type(table[key]) is list and table[key]:
                viols.append("V3 advisories.ignore count=%d" % len(table[key]))
            elif not same(table[key], want):
                viols.append("V1 " + name)
    if unknown:
        viols.append("V2 count=%d" % unknown)
    return sorted(viols)


BASE = """[graph]
all-features = true
[advisories]
unmaintained = "all"
unsound = "all"
yanked = "deny"
ignore = []
[licenses]
allow = ["MIT"]
confidence-threshold = 0.8
[[licenses.exceptions]]
crate = "a@=1.0.0"
allow = ["MIT"]
[bans]
multiple-versions = "warn"
wildcards = "deny"
deny = [{ crate = "rsa", reason = "x" }]
[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["%s"]
allow-git = []
""" % REGISTRY


def selftest():
    def sub(old, new):
        assert old in BASE
        return BASE.replace(old, new, 1)

    dotted = ["V1 advisories.unmaintained", "V1 advisories.unsound", "V1 advisories.yanked", "V3 advisories.ignore count=1"]
    cases = [
        ("pass", BASE, []),
        ("ignore-str", sub("ignore = []", 'ignore = ["RUSTSEC-2099-0001"]'), ["V3 advisories.ignore count=1"]),
        ("ignore-table", sub("ignore = []", 'ignore = [{ id = "A" }, { crate = "b" }]'), ["V3 advisories.ignore count=2"]),
        ("ignore-dotted", 'advisories.ignore = ["A"]\n' + sub("[advisories]\nunmaintained = \"all\"\nunsound = \"all\"\nyanked = \"deny\"\nignore = []\n", ""), dotted),
        ("ignore-type", sub("ignore = []", "ignore = false"), ["V1 advisories.ignore"]),
        ("skip", sub("[sources]", "[[bans.skip]]\ncrate = \"a\"\n[sources]"), ["V4 bans.skip"]),
        ("skip-empty", sub('wildcards = "deny"', 'wildcards = "deny"\nskip = []'), ["V4 bans.skip"]),
        ("skip-tree", sub('wildcards = "deny"', 'wildcards = "deny"\nskip-tree = ["a"]'), ["V4 bans.skip-tree"]),
        ("yanked", sub('yanked = "deny"', 'yanked = "warn"'), ["V1 advisories.yanked"]),
        ("unmaintained", sub('unmaintained = "all"', 'unmaintained = "workspace"'), ["V1 advisories.unmaintained"]),
        ("unsound", sub('unsound = "all"', 'unsound = "none"'), ["V1 advisories.unsound"]),
        ("unknown-git", sub('unknown-git = "deny"', 'unknown-git = "allow"'), ["V1 sources.unknown-git"]),
        ("unknown-registry", sub('unknown-registry = "deny"', 'unknown-registry = "warn"'), ["V1 sources.unknown-registry"]),
        ("wildcards", sub('wildcards = "deny"', 'wildcards = "allow"'), ["V1 bans.wildcards"]),
        ("multiple", sub('multiple-versions = "warn"', 'multiple-versions = "allow"'), ["V1 bans.multiple-versions"]),
        ("confidence", sub("confidence-threshold = 0.8", "confidence-threshold = 0.1"), ["V1 licenses.confidence-threshold"]),
        ("confidence-type", sub("confidence-threshold = 0.8", 'confidence-threshold = "0.8"'), ["V1 licenses.confidence-threshold"]),
        ("all-features", sub("all-features = true", "all-features = 1"), ["V1 graph.all-features"]),
        ("allow-git", sub("allow-git = []", 'allow-git = ["https://example.invalid/x"]'), ["V1 sources.allow-git"]),
        ("allow-registry", sub(REGISTRY + '"]', REGISTRY + '", "https://example.invalid/i"]'), ["V1 sources.allow-registry"]),
        ("allow-org", sub("allow-git = []", 'allow-git = []\n[sources.allow-org]\ngithub = ["x"]'), ["V2 count=1"]),
        ("allow-wildcard-paths", sub('wildcards = "deny"', 'wildcards = "deny"\nallow-wildcard-paths = true'), ["V2 count=1"]),
        ("graph-exclude", sub("all-features = true", 'all-features = true\nexclude = ["a"]'), ["V2 count=1"]),
        ("rsa-wrappers", sub('reason = "x" }', 'reason = "x", wrappers = ["a"] }'), ["V1 bans.deny"]),
        ("rsa-removed", sub('deny = [{ crate = "rsa", reason = "x" }]', "deny = []"), ["V1 bans.deny"]),
        ("unknown-table", BASE + "[output]\nfeature-depth = 1\n", ["V2 count=1"]),
        ("missing-key", sub('yanked = "deny"\n', ""), ["V1 advisories.yanked"]),
        ("missing-table", sub("[graph]\nall-features = true\n", ""), ["V1 graph"]),
    ]
    for name, text, want in cases:
        if judge(text) != want:
            print("error: selftest failed (%s)" % name, file=sys.stderr)
            return False
    try:
        judge("[advisories\n")
    except Exception:
        return True
    print("error: selftest failed (broken)", file=sys.stderr)
    return False


if not selftest():
    sys.exit(1)
path = os.path.join(sys.argv[1], "deny.toml")
if os.path.islink(path) or not os.path.isfile(path):
    print("error: deny.toml is missing or not a regular file", file=sys.stderr)
    sys.exit(2)
try:
    with open(path, "rb") as f:
        viols = judge(f.read().decode("utf-8"))
except Exception:
    print("error: deny.toml cannot be read", file=sys.stderr)
    sys.exit(2)
for v in viols:
    print("deny-settings: violation: " + v)
if viols:
    print("deny-settings: deny.toml differs from the approved values; change scripts/check-deny-settings.sh in the same PR only with human approval", file=sys.stderr)
    sys.exit(1)
print("deny-settings: ok", file=sys.stderr)
PY
exit "${rc}"
