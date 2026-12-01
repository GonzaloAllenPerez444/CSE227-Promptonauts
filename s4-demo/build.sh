#!/bin/sh
# Shim for running Go 1.24 inside WSL without PATH pollution.
set -e
export PATH=/home/gonza/.local/go1.24/bin:/usr/bin:/bin
unset GOPATH GOROOT
cd /home/gonza/CSE227/CSE227-Promptonauts/s4-demo
exec /home/gonza/.local/go1.24/bin/go "$@"
