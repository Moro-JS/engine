#!/bin/sh
# Compile and run the standalone C++ unit tests (parser + WebSocket protocol).
# Uses the system clang++ (Apple clang is fine here - no libFuzzer needed).
set -e

CXX="${CXX:-clang++}"
DIR="$(cd "$(dirname "$0")" && pwd)"

echo "FlatMap unit tests ..."
$CXX -std=c++20 -O2 "$DIR/flat-map-unit.cpp" -o /tmp/moro_fmtest
/tmp/moro_fmtest

echo "text helper unit tests ..."
$CXX -std=c++20 -O2 "$DIR/text-unit.cpp" -o /tmp/moro_texttest
/tmp/moro_texttest

# Without exceptions, as the engine is built: libstdc++'s shrink_to_fit does
# nothing there, which is what src/shrink.h is for.
echo "shrink unit tests ..."
$CXX -std=c++20 -O2 -fno-exceptions "$DIR/shrink-unit.cpp" -o /tmp/moro_shrinktest
/tmp/moro_shrinktest

echo "turn-batch unit tests ..."
$CXX -std=c++20 -O2 "$DIR/turn-batch-unit.cpp" -o /tmp/moro_turnbatchtest
/tmp/moro_turnbatchtest

echo "response-template unit tests ..."
$CXX -std=c++20 -O2 "$DIR/response-template-unit.cpp" -o /tmp/moro_tpltest
/tmp/moro_tpltest

case "$(uname -s)" in
  Linux|Darwin)
    echo "socket-option unit tests ..."
    $CXX -std=c++20 -O2 "$DIR/sockopt-unit.cpp" -o /tmp/moro_sockopttest
    /tmp/moro_sockopttest
    ;;
esac

echo "io_uring fake-kernel unit tests ..."
$CXX -std=c++20 -O2 "$DIR/uring-fake-unit.cpp" -o /tmp/moro_uringfaketest
/tmp/moro_uringfaketest

# Real-kernel io_uring unit: Linux only; self-skips where io_uring is
# unavailable (prints the probe reason), fails under
# MORO_ENGINE_REQUIRE_TRANSPORT=uring.
if [ "$(uname -s)" = "Linux" ]; then
  echo "io_uring real-kernel unit tests ..."
  $CXX -std=c++20 -O2 "$DIR/uring-unit.cpp" -o /tmp/moro_uringtest
  /tmp/moro_uringtest
fi

echo "HTTP parser unit tests ..."
$CXX -std=c++20 -O2 "$DIR/http-parser-unit.cpp" -o /tmp/moro_hptest
/tmp/moro_hptest

echo "HTTP/2 unit tests ..."
$CXX -std=c++20 -O2 "$DIR/http2-unit.cpp" -o /tmp/moro_h2test
/tmp/moro_h2test "$DIR/fixtures/hpack-vectors.txt"

echo "HTTP/3 unit tests ..."
$CXX -std=c++20 -O2 "$DIR/http3-unit.cpp" -o /tmp/moro_h3test
/tmp/moro_h3test "$DIR/fixtures/qpack-vectors.txt"

echo "WebSocket unit tests ..."
$CXX -std=c++20 -O2 "$DIR/websocket-unit.cpp" -o /tmp/moro_wstest
/tmp/moro_wstest

# These two link zlib (system -lz; a widely available dev header on macOS SDK /
# Linux zlib1g-dev).
echo "permessage-deflate unit tests ..."
$CXX -std=c++20 -O2 "$DIR/ws-deflate-unit.cpp" -lz -o /tmp/moro_pmdtest
/tmp/moro_pmdtest

echo "response compressor unit tests ..."
# (On x64 it needs what the engine is built for, or there is nothing to test.)
case "$(uname -m)" in x86_64 | amd64) MARCH=-march=x86-64-v2 ;; *) MARCH= ;; esac
$CXX -std=c++20 -O2 $MARCH "$DIR/compress-unit.cpp" -lz -o /tmp/moro_cmptest
/tmp/moro_cmptest

echo "All C++ unit tests passed."
