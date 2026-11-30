#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Copyright (c) 2026 Red Hat
#
# Author: Oliver Steffen <osteffen@redhat.com>
set -eux

# Expand globs to nothing instead of the literal pattern when there are no
# matches, so that the patch check below works with an empty patches dir.
shopt -s nullglob

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)
PATCHES_DIR=$SCRIPT_DIR/tpm-20-ref
REPO_DIR=$SCRIPT_DIR/../deps/tpm-20-ref

cd "$REPO_DIR"
git submodule update --init "$REPO_DIR"

# Clean up state from a previously failed 'git am' run.
git am --abort >/dev/null 2>&1 || true

PATCHES=("$PATCHES_DIR"/*.patch)

if [ ${#PATCHES[@]} -gt 0 ]; then
  # use an explicit committer identity in case git is not fully set up
  # (for example CI)
  git \
    -c user.name="libtcgtpm-build" \
    -c user.email="libtcgtpm@localhost" \
    am -3 \
    --committer-date-is-author-date \
    "${PATCHES[@]}"
fi
