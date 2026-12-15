#!/bin/sh
# usage: run_fail.sh PP_EXE DIR
# Every DIR/*.ml except control*.ml must be rejected by the ppx with exactly
# the diagnostics in DIR/<name>.expected; control*.ml must expand cleanly.
pp=$1; dir=$2; failed=0
for f in "$dir"/*.ml; do
  base=${f%.ml}
  out=$("$pp" -impl "$f" -o /dev/null 2>&1); rc=$?
  case $(basename "$f") in
    control*)
      if [ $rc -ne 0 ]; then echo "FAIL $f should expand:"; echo "$out"; failed=1; fi ;;
    *)
      if [ $rc -eq 0 ]; then echo "FAIL $f was accepted"; failed=1
      elif [ "$out" != "$(cat "$base.expected")" ]; then
        echo "FAIL $f: diagnostics differ"; echo "--- expected"; cat "$base.expected"; echo "--- got"; echo "$out"; failed=1
      fi ;;
  esac
done
exit $failed
