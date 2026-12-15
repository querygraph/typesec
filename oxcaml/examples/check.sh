#!/bin/sh
# Run every example and compare its output with expected/<name>.out, which
# is the Rust example's stdout (tracing lines removed), masked by
# normalize.sh. Regenerate an expected file from the Rust example with:
#   target/debug/examples/<name> 2>/dev/null \
#     | perl -ne 'print unless /^\e\[2m\d{4}-\d\d-\d\dT/' | sh normalize.sh
status=0
for exp in expected/*.out; do
  name=$(basename "$exp" .out)
  if ! "./$name/$name.exe" | sh normalize.sh | diff -u "$exp" - ; then
    echo "example $name: output differs from $exp"; status=1
  fi
done
[ $status -eq 0 ] && echo "examples: $(ls expected | wc -l | tr -d ' ') outputs match"
exit $status
