#!/bin/sh
# Mask the values that are random on every run (memory ids, DID ciphertext
# and the reply DID); everything else must match expected/<name>.out.
sed -E 's/mem-[0-9a-f]+/mem-X/g; s/^(ciphertext: )[0-9a-f]{24}/\1X/; s/^(reply did: +did:key:z)[0-9a-f]+/\1X/' "$@"
