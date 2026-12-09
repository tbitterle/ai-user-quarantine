#!/bin/sh
# Generates the THROWAWAY test keys used by the unit tests and the local test harness.
# Keys are never committed (see .gitignore). Re-run safely: existing keys are kept.
set -e
cd "$(dirname "$0")"
for k in a b; do
  [ -f idp-$k-private.pem ] || openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out idp-$k-private.pem 2>/dev/null
  openssl pkey -in idp-$k-private.pem -pubout -out idp-$k-public.pem
done
[ -f idp-c-private.pem ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out idp-c-private.pem 2>/dev/null
openssl pkey -in idp-c-private.pem -pubout -out idp-c-public.pem
echo "test keys ready in $(pwd)"
