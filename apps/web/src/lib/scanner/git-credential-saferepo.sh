#!/bin/sh
# Git credential protocol. Answer only this clone's HTTPS GitHub request.
[ "${1:-}" = get ] || exit 0

protocol=
host=
path=
while IFS= read -r field && [ -n "$field" ]; do
  case "$field" in
    protocol=*) protocol=${field#protocol=} ;;
    host=*) host=${field#host=} ;;
    path=*) path=${field#path=} ;;
  esac
done

[ "$protocol" = https ] && [ "$host" = github.com ] &&
  [ "$path" = "$SAFEREPO_GIT_REPOSITORY_PATH" ] &&
  [ -n "$SAFEREPO_GIT_ACCESS_TOKEN" ] || exit 0

printf 'username=x-access-token\npassword=%s\n\n' "$SAFEREPO_GIT_ACCESS_TOKEN"
