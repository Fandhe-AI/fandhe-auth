#!/usr/bin/env bash
# TASK-97: 検証用の CA とサーバー証明書を作る。本番の証明書の作り方ではない。
# 使い方: gen-test-certs.sh <output-dir>
# 出力先は git の作業ツリーの外の既存のディレクトリに限る（秘密鍵を repo に入れない）。
# 作るのは ca.crt・server.crt・server.key で、CA の鍵は残さない。標準出力はファイル名だけ。
set -euo pipefail
umask 077
unset CDPATH

# 名前と日数は開発用の設定で、要件の値ではない
readonly HOST_NAME=auth.example.test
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

for name in ca.crt ca.key server.crt server.key; do
  if [ -e "${out}/${name}" ] || [ -L "${out}/${name}" ]; then
    die "${name} already exists; not overwriting"
  fi
done

done_ok=0
cleanup() {
  rm -f -- "${out}/ca.key"
  # 途中で失敗した半端な組は残さない
  [ "${done_ok}" -eq 1 ] || rm -f -- "${out}/ca.crt" "${out}/server.crt" "${out}/server.key"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days "${DAYS}" \
  -subj "/CN=fandhe-auth dev front proxy CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign" \
  -addext "nameConstraints=critical,permitted;DNS:example.test" \
  -keyout "${out}/ca.key" -out "${out}/ca.crt" 2>/dev/null || die "failed to create the test CA"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -days "${DAYS}" \
  -subj "/CN=${HOST_NAME}" \
  -CA "${out}/ca.crt" -CAkey "${out}/ca.key" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:${HOST_NAME}" \
  -keyout "${out}/server.key" -out "${out}/server.crt" 2>/dev/null || die "failed to create the server certificate"

rm -f -- "${out}/ca.key"
openssl verify -x509_strict -CAfile "${out}/ca.crt" -verify_hostname "${HOST_NAME}" \
  -purpose sslserver "${out}/server.crt" >/dev/null 2>&1 || die "the server certificate failed verification"

done_ok=1
printf '%s\n' ca.crt server.crt server.key
