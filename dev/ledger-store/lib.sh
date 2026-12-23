# shellcheck shell=bash
# 確認の道具（TASK-27）の共通部分。scripts/lib.sh の後に、cd "${ROOT_DIR}" した状態で source する。
# 使う順は ledger_start → ledger_up → 確かめ → ledger_check_secrets → finished=1 → ledger_finish。
# 出力は項目名・件数・SQLSTATE・時間だけで、秘密値と接続先のアドレスは出さない。

# 露出の検査の対象にするパスワードの環境変数名。呼び出し側は追加分を足せる。
secret_vars=(FANDHE_AUTH_LEDGER_PG_ADMIN_PASSWORD FANDHE_AUTH_LEDGER_PG_LEDGER_PASSWORD
  FANDHE_AUTH_LEDGER_PG_AUDIT_PASSWORD FANDHE_AUTH_LEDGER_PG_REPLICATOR_PASSWORD)
unexpected=0
indeterminate=0
finished=""
# 中断時に片付けの前に止める子プロセスの PID。
child=""

dc() { docker compose --env-file /dev/null -p "${project}" -f dev/ledger-store/compose.yaml "$@"; }
# 管理の読み返しとカタログの点検用（コンテナ内の unix socket）。
admin() { dc exec -T primary timeout 60 psql -U postgres -d postgres -X -qAt -v ON_ERROR_STOP=1 "$@"; }
# 試験の接続: 実の LOGIN ロールで TCP・TLS。パスワードは名前だけを docker に渡す。
as_role() { # <role> <password-var> [psql args...]
  local role="$1" var="$2"
  shift 2
  PGPASSWORD="${!var}" dc exec -T -e PGPASSWORD primary timeout 60 \
    psql "host=127.0.0.1 port=5432 user=${role} dbname=postgres sslmode=require" -X -qAt "$@"
}

out() { printf '%s\n' "$*" | tee -a "${results}"; }
bad() { unexpected=$((unexpected + 1)); out "UNEXPECTED: $*"; }
unknown() { indeterminate=$((indeterminate + 1)); out "INDETERMINATE: $*"; }
die() { unknown "$*"; exit 2; }

ledger_cleanup() {
  local rc=$? left
  trap - EXIT
  # 信号は副シェルにも届くので、片付けは本体のプロセスだけで行う。
  [ "${BASH_SUBSHELL}" -eq 0 ] || exit "${rc}"
  # 中断時は実行中のコマンドのリダイレクトが残るので、元の出力先へ戻す。
  exec 1>&3 2>&4
  set +e
  if [ -n "${child}" ]; then
    kill "${child}" 2>/dev/null
    wait "${child}" 2>/dev/null
  fi
  if ! dc down --volumes --remove-orphans >/dev/null 2>&1; then
    echo "[$(basename "$0")] FAIL: cleanup (project ${project} may remain)" >&2
    rc=2
  fi
  left="$({
    docker ps -aq --filter "label=com.docker.compose.project=${project}"
    docker volume ls -q --filter "label=com.docker.compose.project=${project}"
    docker network ls -q --filter "label=com.docker.compose.project=${project}"
  } | wc -l)"
  echo "cleanup: remaining containers+volumes+networks=$((left))"
  [ "$((left))" -eq 0 ] || rc=2
  rm -f -- "${work:?}"/*
  rmdir -- "${work:?}"
  # 最後まで到達していない終了は、期待に反した結果ではなく判定不能にする。
  [ -n "${finished}" ] || rc=2
  exit "${rc}"
}

# project 名・ポート・パスワード・作業領域を用意し、終了時の片付けを仕掛ける。
ledger_start() { # <project 名の接頭辞>
  local v
  project="$1-$$"
  FANDHE_AUTH_LEDGER_PG_PORT="${FANDHE_AUTH_LEDGER_PG_PORT:-55442}"
  export FANDHE_AUTH_LEDGER_PG_PORT
  for v in "${secret_vars[@]}"; do
    printf -v "${v}" '%s' "$(openssl rand -hex 16)"
    [ -n "${!v}" ] || exit 2
    # compose に渡す分だけを子プロセスの環境へ出す。
    case "${v}" in FANDHE_*) export "${v?}" ;; esac
  done
  work="$(mktemp -d)" || exit 2
  results="${work}/results"
  : >"${results}" || exit 2
  exec 3>&1 4>&2
  trap ledger_cleanup EXIT
  trap 'exit 2' INT TERM
}

# 出力にパスワードが 1 つでも含まれるときは見せない。
ledger_up() { # [service...]
  local up leaked v
  if ! dc up -d --wait "$@" >"${work}/up" 2>&1; then
    up="$(<"${work}/up")"
    leaked=0
    for v in "${secret_vars[@]}"; do
      case "${up}" in *"${!v}"*) leaked=1 ;; esac
    done
    if [ "${leaked}" -eq 0 ]; then
      printf '%s\n' "${up}" >&2
    else
      echo "compose output withheld: it contains a password" >&2
    fi
    die "compose up failed"
  fi
}

# コンテナのログ・道具の出力・追加のファイルにパスワードが無いことを件数で確かめる（値は引数に載せない）。
ledger_check_secrets() { # [file...]
  local haystack hits v f
  dc logs --no-color >"${work}/logs" 2>&1 || die "collect logs"
  [ -s "${work}/logs" ] || die "empty logs"
  haystack="$(<"${work}/logs")$(<"${results}")"
  for f in "$@"; do haystack+="$(<"${f}")"; done
  hits=0
  for v in "${secret_vars[@]}"; do
    case "${haystack}" in *"${!v}"*) hits=$((hits + 1)) ;; esac
  done
  out "secrets: passwords found in container logs and output=${hits}/${#secret_vars[@]}"
  [ "${hits}" -eq 0 ] || bad "secret exposure"
}

# 集計を出して終了コードを決める。呼び出し前に finished=1 にする。
ledger_finish() {
  out "summary: unexpected=${unexpected} indeterminate=${indeterminate} (not a spec confirmation; ACPT-7)"
  if [ "${indeterminate}" -ne 0 ]; then exit 2; fi
  if [ "${unexpected}" -ne 0 ]; then exit 1; fi
}
