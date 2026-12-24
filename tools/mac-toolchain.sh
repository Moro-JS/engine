#!/bin/sh
# Prints the clang++ that GitHub's macOS runners build the engine with:
# Homebrew's llvm@20, which has the profile tools beside it and which the
# images bring, for Apple silicon and for Intel. One version, by its number:
# what ci.yml proves on an Intel Mac then holds for the Mac with Apple silicon
# that only a release uses, and a release does not get another compiler by
# itself. (Node 25/26's V8 headers need clang 18 or later, which Apple's own
# was not when this was set up.)
set -eu

LLVM=llvm@20

cxx=$(brew --prefix "$LLVM")/bin/clang++
if [ ! -x "$cxx" ]; then
  # Homebrew builds nothing for Intel Macs any more: installing it there would
  # compile it, for hours.
  if [ "$(uname -m)" != arm64 ]; then
    echo "$LLVM is not on this machine: see what its image brings (github.com/actions/runner-images) and set LLVM in $0" >&2
    exit 1
  fi
  brew install "$LLVM" >&2
fi
command -v cmake >/dev/null || brew install cmake >&2
"$cxx" --version | head -1 >&2
echo "$cxx"
