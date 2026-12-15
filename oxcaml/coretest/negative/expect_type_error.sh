#!/bin/sh
# Usage: expect_type_error.sh PATTERN OCAMLC FILE [OCAMLC ARGS...]
# The case must be rejected by the type checker (ocamlc exit status 2) with
# an error whose text contains PATTERN, so a case cannot pass by failing for
# an unrelated reason (a typo, a missing module).
pattern=$1; ocamlc=$2; file=$3; shift 3
out=$("$ocamlc" -i "$@" "$file" 2>&1)
status=$?
if [ "$status" -ne 2 ]; then
  echo "$file: expected a type error (exit 2), got exit $status"; echo "$out"; exit 1
fi
case "$out" in
  *"$pattern"*) exit 0 ;;
  *) echo "$file: rejected, but not with '$pattern':"; echo "$out"; exit 1 ;;
esac
