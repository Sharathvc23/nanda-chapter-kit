#!/bin/sh
# Hosted volumes (Railway, Fly, most others) mount as root. Take ownership of
# the state directory, then run the chapter as an unprivileged user.
set -eu
: "${CHAPTER_HOME:=/data}"
mkdir -p "$CHAPTER_HOME"
if [ "$(id -u)" = "0" ]; then
    chown -R chapter:chapter "$CHAPTER_HOME"
    chmod 0700 "$CHAPTER_HOME"
    exec setpriv --reuid=chapter --regid=chapter --init-groups -- nanda-chapter run --host 0.0.0.0 --port "${PORT:-8080}"
fi
exec nanda-chapter run --host 0.0.0.0 --port "${PORT:-8080}"
