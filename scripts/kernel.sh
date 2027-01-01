#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Fetch a separate test dependency. Never execute an unverified download.
set -eu
mkdir -p target
kernel=$(mktemp target/vmlinuz-virt.XXXXXXXX)
url=https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/aarch64/netboot/vmlinuz-virt
curl --proto '=https' --fail --silent --show-error --max-time 120 --output "$kernel" "$url"
printf '%s  %s\n' 4ac63d06e6cf5820905ffa7741292cfbe90fb0cf1edba4c42e871f6daf699437 "$kernel" \
    | shasum -a 256 -c - >&2
printf '%s\n' "$kernel"
