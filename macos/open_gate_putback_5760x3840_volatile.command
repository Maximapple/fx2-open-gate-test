#!/bin/bash
# FX2 (firmware 1.01): put back the volatile 5.7K state (og57-vol) without a cold boot (KV44).
cd "$(dirname "$0")" || exit 1
VERSION="1.1"
printf '\033]0;%s\007' "FX2 open gate put back 5.7K volatile - kit $VERSION"
echo "==== FX2 open gate put back 5.7K volatile (putback-57-vol), kit $VERSION ===="
exec "$PWD/run.sh" apply putback-57-vol "$@"
