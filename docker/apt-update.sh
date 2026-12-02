#!/bin/sh

# Start a fresh update on each attempt so APT can refetch the signed Release
# metadata as well as its indexes. Keep APT's own integrity checks in force.
for delay in 5 15 30; do
    if apt-get update --error-on=any; then
        exit 0
    fi
    printf 'APT update failed. Retrying in %s seconds.\n' "$delay" >&2
    sleep "$delay"
done
exec apt-get update --error-on=any
