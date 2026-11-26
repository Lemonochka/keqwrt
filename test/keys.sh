#!/usr/bin/env bash
# One-off: generate test keys for the bench (run inside WSL from test/).
cd "$(dirname "$0")"
B=../bin/full-amd64
chmod +x ../bin/*
echo "== server wg"; $B wg
echo "== client wg"; $B wg
[ -f hy.crt ] || $B tls cert --domain=hy.test --json=false --file=hy
echo "== hy cert hash"; $B tls hash --cert hy.crt
echo "== ip"; hostname -I
