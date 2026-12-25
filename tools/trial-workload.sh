#!/bin/bash
# This script runs only on a disposable trial. No host ports or network.
set -euo pipefail
test "$(cat /data/.miso-owner)" = benchmark/validation-only
case "${1:-}" in
    start)
        docker run --rm --network=none --name pilot-redis -d redis:7-alpine redis-server --save "" --appendonly no
        docker run --rm --network=none --name pilot-pg -d -e POSTGRES_HOST_AUTH_METHOD=trust postgres:15-alpine
        docker run --rm --network=none --name pilot-mongo -d mongo:6.0
        runuser -u dev -- tmux new-session -d -s pilot 'sleep 10800'
        sleep 8
        docker exec pilot-redis redis-cli SET pilot restored
        docker exec pilot-pg psql -U postgres -c 'create table pilot as select 42 as result;'
        docker exec pilot-mongo mongosh --quiet --eval 'db.pilot.insertOne({num:42})'
        date +%s >/data/work/backup-marker
        sync
        ;;
    verify)
        docker exec pilot-redis redis-cli GET pilot | grep -x restored
        docker exec pilot-pg psql -U postgres -Atc 'select result from pilot' | grep -x 42
        docker exec pilot-mongo mongosh --quiet --eval 'db.pilot.countDocuments({num:42})'|grep -x 1
        runuser -u dev -- tmux has-session -t pilot
        test -f /data/work/backup-marker
        echo "trial state restored"
        ;;
    finish)
        docker stop pilot-mongo pilot-pg pilot-redis
        runuser -u dev -- tmux kill-session -t pilot
        sync
        ;;
    *) exit 2;;
esac
