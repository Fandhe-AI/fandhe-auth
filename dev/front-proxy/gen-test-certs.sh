#!/usr/bin/env bash
# TASK-97: 検証用の CA とサーバー証明書を作る。本番の証明書の作り方ではない。
# 使い方: gen-test-certs.sh <output-dir>
# 出力先は git の作業ツリーの外の既存のディレクトリに限る（秘密鍵を repo に入れない）。
# 作るのは前段の ca.crt・server.{crt,key} と、失効の通知の受け口の模擬の notice-ca.crt・
# notice{,-untrusted,-wrong-name}.{crt,key}。CA の鍵は残さない。標準出力はファイル名だけ。
set -euo pipefail
umask 077
unset CDPATH

# 名前と日数は開発用の設定で、要件の値ではない
readonly HOST_NAME=auth.example.test
readonly NOTICE_HOST_NAME=rp.example.test
readonly WRONG_HOST_NAME=other.example.test
readonly DAYS=30

die() {
  echo "error: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || die "usage: gen-test-certs.sh <output-dir>"
command -v openssl >/dev/null 2>&1 || die "openssl is required"
version=$(openssl version) || die "cannot run openssl"
# -CA と -noenc は OpenSSL 3 系以降の req にだけある
[[ "${version}" =~ ^OpenSSL\ ([3-9]|[1-9][0-9])\. ]] || die "OpenSSL 3 or later is required"
[ -d "$1" ] || die "output directory does not exist"
out=$(cd -- "$1" && pwd -P) || die "cannot resolve output directory"

dir="${out}"
while :; do
  [ ! -e "${dir%/}/.git" ] || die "output directory must be outside any git work tree"
  [ "${dir}" != / ] || break
  dir=$(dirname -- "${dir}")
done

readonly OUTPUTS=(
  ca.crt server.crt server.key
  notice-ca.crt notice.crt notice.key
  notice-untrusted.crt notice-untrusted.key
  notice-wrong-name.crt notice-wrong-name.key
)

for name in "${OUTPUTS[@]}" ca.key notice-ca.key; do
  if [ -e "${out}/${name}" ] || [ -L "${out}/${name}" ]; then
    die "${name} already exists; not overwriting"
  fi
done

done_ok=0
cleanup() {
  rm -f -- "${out}/ca.key" "${out}/notice-ca.key"
  # 途中で失敗した半端な組は残さない
  [ "${done_ok}" -eq 1 ] || for name in "${OUTPUTS[@]}"; do rm -f -- "${out}/${name}"; done
}
trap cleanup EXIT

# 引数: <CA のファイル名（拡張子なし）> <CN>
make_ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days "${DAYS}" \
    -subj "/CN=$2" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign" \
    -addext "nameConstraints=critical,permitted;DNS:example.test" \
    -keyout "${out}/$1.key" -out "${out}/$1.crt" 2>/dev/null || die "failed to create $1"
}

# 引数: <発行する CA のファイル名> <証明書のファイル名> <サーバーの名前>
make_server_cert() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days "${DAYS}" \
    -subj "/CN=$3" \
    -CA "${out}/$1.crt" -CAkey "${out}/$1.key" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:$3" \
    -keyout "${out}/$2.key" -out "${out}/$2.crt" 2>/dev/null || die "failed to create $2"
}

# 引数: <CA のファイル名> <証明書のファイル名> <サーバーの名前>。OS の置き場は見ない
verify_cert() {
  openssl verify -x509_strict -no-CApath -no-CAstore -CAfile "${out}/$1.crt" -verify_hostname "$3" \
    -purpose sslserver "${out}/$2.crt" >/dev/null 2>&1 || die "$2 failed verification"
}

make_ca ca "fandhe-auth dev front proxy CA"
make_server_cert ca server "${HOST_NAME}"
# 通知の送り手が信頼しない CA の組。前段の CA を使い、受信用の CA が送り手の信頼に入らないことも示す
make_server_cert ca notice-untrusted "${NOTICE_HOST_NAME}"
rm -f -- "${out}/ca.key"

make_ca notice-ca "fandhe-auth dev notice receiver CA"
make_server_cert notice-ca notice "${NOTICE_HOST_NAME}"
make_server_cert notice-ca notice-wrong-name "${WRONG_HOST_NAME}"
rm -f -- "${out}/notice-ca.key"

verify_cert ca server "${HOST_NAME}"
verify_cert ca notice-untrusted "${NOTICE_HOST_NAME}"
verify_cert notice-ca notice "${NOTICE_HOST_NAME}"
verify_cert notice-ca notice-wrong-name "${WRONG_HOST_NAME}"

done_ok=1
printf '%s\n' "${OUTPUTS[@]}"
