#!/usr/bin/env bash

# Arch lane: full TUI, bleeding edge. Ships the newest of everything
# (textual 8.x, pytest 9.x), so it catches breakage from dependencies moving
# ahead of us. dkimpy is packaged as python-dkim; rich arrives as a
# dependency of python-textual.

set -eu

# The image ships without a local signing key, which the archlinux-keyring
# upgrade needs to sign the keys it adds. gpg is chatty, so its output is
# only shown when the init fails.
if ! keyinit=$(pacman-key --init 2>&1); then
    printf '%s\n' "$keyinit" >&2
    exit 1
fi

pacman -Syu --noconfirm --needed \
    git openssh python python-pip \
    python-textual python-pygit2 python-dkim python-requests python-shtab \
    python-pytest python-pytest-asyncio python-pytest-xdist \
    >/dev/null

# shellcheck disable=SC1091
. /src/misc/distro/_run.sh
