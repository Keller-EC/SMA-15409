#!/bin/sh
# Starts the Erlang distribution node on 127.0.0.1:1050 and the mock wsproxy
# tunnel on :8080. COOKIE is the synthetic lab cookie the PoC uses by default.
set -e

COOKIE="${LAB_COOKIE:-sma_lab_cookie_9f3c7a1e5b2d4c60}"

erl -noshell -name lab@127.0.0.1 -setcookie "$COOKIE" \
    -kernel inet_dist_listen_min 1050 inet_dist_listen_max 1050 \
    -eval 'io:format("erlang node ready~n"), timer:sleep(infinity).' &

exec /mockws
