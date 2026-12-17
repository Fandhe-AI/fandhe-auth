#!/usr/bin/env bash
# lint の水準の書き換えの検出の共有部（TASK-717。D-2026-12-17-4・LIB-9）。check-api-diff.sh と deprecation-lib.sh が source する。同じ検査を別実装にしない。bash 3.2 互換。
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
