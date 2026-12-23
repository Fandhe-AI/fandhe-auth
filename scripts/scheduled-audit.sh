#!/usr/bin/env bash
# 定期の依存の監査の入口（TASK-681・DPOL-35・DPOL-33・DPOL-34）。呼び出し元: .github/workflows/scheduled.yml（Make のターゲットは無い）。
# 監査は PR の deps-audit と同じ fetch-advisory-db.sh（make audit-fetch）と run-dependency-audit.sh（make audit-run）をそのまま流す。
#   make を通さないのは、GNU Make が終了コード 1（検出あり）を 2（検査不能）に変えるため。ここは結果の行を読んで記録と出力に写す。
#   足す合否の規則は 1 つだけ: deny.toml の advisories.ignore が空でなければ合格にしない。定期の監査を例外つきの deny.toml で流してよいのは
#   licenses の 2 件だけで、脆弱性の例外は認められていないため（利用者の決定。D-2026-12-22-10 の (3)(m)）。cargo-deny の終了コードには現れない。
# 記録: 実行ごとに advisory DB の commit と取得日時を、ログと job summary（docs/dependency-audit/record-form.md の欄）に残す。
#   取得日時は取得の段の行からだけ写し、無ければ「未記録」とする（時刻を作らない）。
# 出力（GITHUB_OUTPUT。通知の notify-scheduled-audit.sh が受け取り、形を検査し直す）: status・stage・target_commit・db_commit・fetched_at・checks。
# --drill（訓練）: 該当する依存がある状態での確かめ（TASK-681 4/4）。mktemp の中に、公開済みの advisory に当たる古い版だけを持つ
#   使い捨ての lockfile を作り、同じスクリプト・同じ deny.toml・同じ DB で監査する。repo の lockfile と crates/ は変えない。
#   訓練は repo の監査の代わりにならない（repo の lockfile を見ない）。期待した advisory が出なければ error（2）で、合格（0）にはならない。
# 終了コード: 0 合格 / 1 検出あり / 2 検査不能・取得の失敗・結果の行が読めない（fail-closed）。
set -euo pipefail
# 終了コードは final_rc だけで決める。初期値は 2 で、結果を読み終えたときだけ 0 か 1 に変える。途中で予期せず止まったときの 1（set -e・
# Python の例外など）を「検出あり」として外に出さないため。
final_rc=2
tmp_dir=""
# 再帰で消すのは、訓練の木が .git を持ち、名前を並べて消せないため。対象はこの実行の mktemp -d の中だけ。
# shellcheck disable=SC2329 # trap から呼ばれる
on_exit() {
  [ -z "${tmp_dir}" ] || rm -rf -- "${tmp_dir}" || true
  exit "${final_rc}"
}
trap on_exit EXIT
unset CDPATH
for required_cmd in git python3 mktemp tee cp mkdir rm dirname basename; do
  if ! command -v "${required_cmd}" > /dev/null 2>&1; then
    echo "error: required command not found on PATH: ${required_cmd}" >&2
    exit 2
  fi
done
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=./lib.sh
source "${DIR}/lib.sh"

mode="normal"
if [ "$#" -eq 1 ] && [ "$1" = "--drill" ]; then
  mode="drill"
elif [ "$#" -ne 0 ]; then
  echo "usage: $(basename "$0") [--drill]" >&2
  exit 2
fi

# 訓練の依存。依存を持たず、1 件の advisory だけに当たる版（2026-12-22 に cargo-deny 0.19.8・cargo-audit 0.22.2 で実測）。
DRILL_ADVISORY="RUSTSEC-2021-0003"
DRILL_CRATE="smallvec"
DRILL_VERSION="1.6.0"
DRILL_CHECKSUM="1a55ca5f3b68e41c979bf8c46a6f1da892ca4db8f94023ce0bd32407573b1ac0"

tmp_dir="$(mktemp -d)" || exit 2
: > "${tmp_dir}/fetch.log"
: > "${tmp_dir}/run.log"

# drill_tree <dir>: 訓練の木を作る。監査のスクリプトは repo のものの写しで、ROOT_DIR が訓練の木を指すようにする。
drill_tree() {
  local root="$1" f dep_line=" \"${DRILL_CRATE}\","
  mkdir -p "${root}/scripts" "${root}/src" "${root}/crates/trial-deps/fuzz/src" || return 1
  for f in lib.sh run-dependency-audit.sh check-audit-config.sh check-deny-expiry.sh check-deny-settings.sh check-license-exceptions.sh; do
    cp "${DIR}/${f}" "${root}/scripts/${f}" || return 1
  done
  cp "${ROOT_DIR}/deny.toml" "${root}/deny.toml" || return 1
  : > "${root}/src/lib.rs"
  : > "${root}/crates/trial-deps/fuzz/src/lib.rs"
  cat > "${root}/Cargo.toml" << TOML || return 1
[package]
name = "scheduled-audit-drill"
version = "0.0.0"
edition = "2021"
publish = false
license = "MIT"

[workspace]

[dependencies]
${DRILL_CRATE} = "=${DRILL_VERSION}"
TOML
  cat > "${root}/Cargo.lock" << LOCK || return 1
version = 4

[[package]]
name = "scheduled-audit-drill"
version = "0.0.0"
dependencies = [
${dep_line}
]

[[package]]
name = "${DRILL_CRATE}"
version = "${DRILL_VERSION}"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "${DRILL_CHECKSUM}"
LOCK
  cat > "${root}/crates/trial-deps/fuzz/Cargo.toml" << TOML || return 1
[package]
name = "scheduled-audit-drill-fuzz"
version = "0.0.0"
edition = "2021"
publish = false
license = "MIT"

[workspace]
TOML
  cat > "${root}/crates/trial-deps/fuzz/Cargo.lock" << LOCK || return 1
version = 4

[[package]]
name = "scheduled-audit-drill-fuzz"
version = "0.0.0"
LOCK
  # check-audit-config.sh と check-license-exceptions.sh が repo の一覧を git で取るため、repo にして manifest と lockfile を追跡させる（commit はしない）
  git -c core.hooksPath=/dev/null init -q "${root}" > /dev/null 2>&1 || return 1
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -c core.hooksPath=/dev/null -C "${root}" add -f -- \
    Cargo.toml Cargo.lock crates/trial-deps/fuzz/Cargo.toml crates/trial-deps/fuzz/Cargo.lock > /dev/null 2>&1
}

echo "scheduled-audit: mode: ${mode}"
fetch_rc=0
run_rc="-"
set +e
"${DIR}/fetch-advisory-db.sh" 2>&1 | tee "${tmp_dir}/fetch.log"
fetch_rc="${PIPESTATUS[0]}"
set -e
if [ "${fetch_rc}" -eq 0 ]; then
  run_script="${DIR}/run-dependency-audit.sh"
  if [ "${mode}" = "drill" ]; then
    drill_tree "${tmp_dir}/drill" || {
      echo "error: cannot create the drill fixture" >&2
      exit 2
    }
    run_script="${tmp_dir}/drill/scripts/run-dependency-audit.sh"
  fi
  set +e
  "${run_script}" 2>&1 | tee "${tmp_dir}/run.log"
  run_rc="${PIPESTATUS[0]}"
  set -e
fi

target="$(git -C "${ROOT_DIR}" rev-parse HEAD 2> /dev/null)" || target=""
deny_version="$(cargo-deny --version 2> /dev/null)" || deny_version=""
audit_version="$(cargo-audit audit --version 2> /dev/null)" || audit_version=""
# 手動の起動は main 以外の ref も選べるので、main の監査と取り違えないよう記録に残す。ref の名前は信頼できない値なので出さず、固定の語だけにする。
case "${GITHUB_REF:-}" in
  refs/heads/main) ref_kind="main" ;;
  *) ref_kind="other" ;;
esac

# 終了コードは 0 合格・3 検出あり・それ以外は検査不能。Python は例外で落ちると 1 で終わるので、1 は検出ありに使わない。
rc=0
python3 -I - "${mode}" "${fetch_rc}" "${run_rc}" "${tmp_dir}/fetch.log" "${tmp_dir}/run.log" "${target}" \
  "${deny_version}" "${audit_version}" "${DRILL_ADVISORY}" "${ROOT_DIR}/deny.toml" "${GITHUB_OUTPUT:-}" "${GITHUB_STEP_SUMMARY:-}" "${ref_kind}" << 'PY' || rc=$?
import datetime, re, sys, tomllib

(mode, fetch_rc, run_rc, fetch_log, run_log, target, deny_v, audit_v, drill_id, deny_toml, out_path, sum_path, ref_kind) = sys.argv[1:]
HEX40 = r"[0-9a-f]{40}"
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
ID = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4}")
DIRS = {"<root>": "root", "<root>/crates/trial-deps/fuzz": "fuzz"}
CHECKS = ["advisories", "bans", "licenses", "sources", "cargo-audit"]


def lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().split("\n")


def one(rows, prefix, pattern):
    """prefix の行がちょうど 1 行で、値が形に合うときだけ値を返す。"""
    vals = [r[len(prefix):] for r in rows if r.startswith(prefix)]
    return vals[0] if len(vals) == 1 and re.fullmatch(pattern, vals[0]) else ""


def ids_of(text):
    ids = set()
    if text != "none":
        for raw in text.split(","):
            ids.add(raw if ID.fullmatch(raw) else "OTHER")
    return sorted(ids)


fl, rl = lines(fetch_log), lines(run_log)
fetch_commit = one(fl, "fetch-advisory-db: commit: ", HEX40)
fetched_at = one(fl, "fetch-advisory-db: fetched at (UTC): ", STAMP)
run_commit = one(rl, "audit-run: db commit: ", HEX40)
result = one(rl, "audit-run: result: ", r"ok|findings|error")
expiry = one(rl, "audit-run: exception expiry: ", r"ok|findings \(exit 1\)|error \(exit [0-9]+\)")
CHECK_RESULT = r"ok|findings \(exit 1\)|error \(exit [0-9]+\)"
settings = one(rl, "audit-run: deny settings: ", CHECK_RESULT)
basis = one(rl, "audit-run: exception basis: ", CHECK_RESULT)
no_fetch = "audit-run: stage: no-fetch" in rl
inv = sorted({r[len("audit-run: invariant: "):] for r in rl if r.startswith("audit-run: invariant: ")})
if not re.fullmatch(HEX40, target):
    target = ""

# 合格しなかった検査を「場所/検査:種別:件数:ID」の並びにする。知らない形の行は error に倒す。
bad, passed, seen = [], 0, set()
CHECK_LINE = re.compile(r"audit-run: (<root>(?:/crates/trial-deps/fuzz)?) (?:cargo-deny (advisories|bans|licenses|sources)|(cargo-audit)): (.*)")
DETAIL = re.compile(r"exit ([0-9]+), (?:errors|vulnerabilities) ([0-9]{1,6}), warnings [0-9]+, advisories: (none|[A-Za-z0-9,-]+)")
for r in rl:
    m = CHECK_LINE.fullmatch(r)
    if not m:
        continue
    name = "%s/%s" % (DIRS[m.group(1)], m.group(2) or m.group(3))
    seen.add(name)
    d = DETAIL.fullmatch(m.group(4))
    if d and int(d.group(1)) == 0 and int(d.group(2)) == 0:
        passed += 1
    elif d and int(d.group(1)) != 0 and int(d.group(2)) > 0:
        bad.append((name, "findings", int(d.group(2)), ids_of(d.group(3))))
    elif m.group(4) == "skipped, config check exit 1":
        bad.append((name, "findings", 0, []))
    else:
        bad.append((name, "error", 0, []))
if any("config check failed (exit " in r for r in fl + rl):
    kind = "findings" if any("config check failed (exit 1)" in r for r in fl + rl) else "error"
    bad.append(("config", kind, 0, []))
if expiry and expiry != "ok":
    bad.append(("expiry", expiry.split(" ")[0], 0, []))
for name, value in (("settings", settings), ("basis", basis)):
    if value and value != "ok":
        bad.append((name, value.split(" ")[0], 0, []))
if inv and inv != ["unchanged"]:
    bad.append(("invariant", "error", 0, []))

# 状態は元の終了コードで決める。0 は、結果の行・10 個の検査・2 つの commit・取得日時が揃うときだけ合格（fail-closed）。
stage = "fetch" if fetch_rc != "0" else "audit"
rc = fetch_rc if fetch_rc != "0" else run_rc
complete = (
    passed == len(DIRS) * len(CHECKS) and len(seen) == passed and not bad and result == "ok" and expiry == "ok"
    and settings == "ok" and basis == "ok"
    and inv == ["unchanged"] and no_fetch and fetched_at and fetch_commit and fetch_commit == run_commit and target
)
if rc == "0" and complete:
    status = "ok"
elif rc == "1" and any(k == "findings" for _, k, _, _ in bad):
    status = "findings"
else:
    status = "error"

# 脆弱性の例外は、定期の監査では 1 件も認めない（件数だけを出し、ID は写さない）
try:
    with open(deny_toml, "rb") as f:
        ignore = tomllib.load(f).get("advisories", {}).get("ignore", [])
    if not isinstance(ignore, list):
        raise ValueError
    ignored = len(ignore)
except Exception:
    ignored = -1
if ignored:
    bad.append(("advisories-ignore", "findings" if ignored > 0 else "error", max(ignored, 0), []))
    if ignored < 0:
        status = "error"
    elif status == "ok":
        status = "findings"

if mode == "drill" and stage == "audit":
    # 訓練は、2 つの道具がそろって期待の advisory を出したときだけ findings のままにする
    hit = {n for n, k, _, i in bad if k == "findings" and drill_id in i}
    if status != "findings" or not {"root/advisories", "root/cargo-audit"} <= hit:
        status = "error"
        bad.append(("drill", "error", 0, []))

same = fetch_commit and fetch_commit == run_commit
recorded = bool(fetched_at and (same or (stage == "audit" and not run_commit and fetch_commit)))
db_commit = fetch_commit if recorded else ""
if not recorded:
    fetched_at = ""
checks = " ".join("%s:%s:%d:%s" % (n, k, c, ",".join(i) or "-") for n, k, c, i in sorted(bad))

none = "未記録"
versions = "%s・%s" % (
    deny_v if re.fullmatch(r"cargo-deny [0-9.]+", deny_v) else none,
    audit_v if re.fullmatch(r"cargo-audit-audit [0-9.]+", audit_v) else none,
)
table = [
    ("実行の種類", "訓練（repo の lockfile の監査ではない）" if mode == "drill" else "定期の監査"),
    ("起動した ref", "main" if ref_kind == "main" else "main 以外（main の監査ではない）"),
    ("記入日（UTC）", datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")),
    ("対象の repo の commit", target or none),
    ("取得の段の DB の commit", db_commit or none),
    ("取得日時（UTC）", fetched_at or none),
    ("取得日", fetched_at[:10] or none),
    ("実行の段の DB の commit", run_commit or none),
    ("2 つの commit の一致", ("一致" if same else "不一致") if fetch_commit and run_commit else "未確認"),
    ("実行の段", "no-fetch" if no_fetch else "無し"),
    ("道具の版", versions),
    ("実行の結果", status),
    ("例外の期限の確認", expiry or "未確認"),
    ("deny.toml の設定の確認", settings or "未確認"),
    ("例外の前提の確認", basis or "未確認"),
    ("実行の前後で DB・Cargo.lock が不変か", "unchanged" if inv == ["unchanged"] else ("changed か unreadable（ログの行を見る）" if inv else "未確認")),
    ("合格しなかった検査", checks or ("無し" if status == "ok" else "行が無い（ログを見る）")),
]
try:
    if sum_path:
        with open(sum_path, "a", encoding="utf-8") as f:
            f.write("## 依存の監査の記録（TASK-681・DPOL-35）\n\n| 欄 | 値 |\n| --- | --- |\n")
            for k, v in table:
                f.write("| %s | %s |\n" % (k, v))
            f.write("\n合否の意味と advisory の扱いは人が決める（ACPT-7・DPOL-35）。\n")
    # status は最後に書く。途中までしか書けなかった出力を、通知の側が status の欠けとして検査不能にするため。
    if out_path:
        with open(out_path, "a", encoding="utf-8") as f:
            for k, v in [
                ("stage", stage), ("target_commit", target), ("db_commit", db_commit),
                ("fetched_at", fetched_at), ("checks", checks), ("status", status),
            ]:
                f.write("%s=%s\n" % (k, v))
except OSError:
    print("error: cannot write the record", file=sys.stderr)
    sys.exit(2)
print("scheduled-audit: ref: %s" % ("main" if ref_kind == "main" else "not main (not an audit of main)"))
print("scheduled-audit: target commit: %s" % (target or "unrecorded"))
print("scheduled-audit: advisory DB commit: %s" % (db_commit or "unrecorded"))
print("scheduled-audit: advisory DB fetched at (UTC): %s" % (fetched_at or "unrecorded"))
print("scheduled-audit: not passed: %s" % (checks or "none"))
print("scheduled-audit: result: %s" % status)
sys.exit({"ok": 0, "findings": 3}.get(status, 2))
PY
case "${rc}" in
  0) final_rc=0 ;;
  3) final_rc=1 ;;
  *) final_rc=2 ;;
esac
exit "${final_rc}"
