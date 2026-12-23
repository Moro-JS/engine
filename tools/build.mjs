#!/usr/bin/env node
// Build driver for @morojs/engine native binaries.
//
// For each target Node ABI: download the matching Node headers, then compile
// src/ with the host toolchain into
// build/moro_engine_<platform>_<arch>[_<libc>]_<abi>.node (libc segment on
// linux only — gnu|musl — so glibc and musl artifacts can never collide).
//
// Usage:
//   node tools/build.mjs                 # build for the running Node's ABI only
//   node tools/build.mjs --all           # build every ABI in TARGETS
//   node tools/build.mjs --abi 137       # build one specific ABI (or several: --abi 137,147)
//   node tools/build.mjs --arch x64      # cross-target arch (darwin only)
//   node tools/build.mjs --sanitize      # ASan/UBSan debug build (CI sanitizer job)
//   node tools/build.mjs --tls=openssl   # only the binary that links Node's OpenSSL
//   node tools/build.mjs --tls=boringssl # only the binary that carries BoringSSL
//
// Several binaries are compiled at once, as many as there are processors and
// memory for (not on Windows, whose compiler writes its objects into one
// place and links with several threads by itself). MORO_BUILD_JOBS=N says how
// many. One that fails does not stop the others, and fails the run at the end.
//
// Two binaries per ABI (--tls=all, the default). `..._<abi>.node` links the
// OpenSSL the host node exports, as every binary did up to 1.1.19.
// `..._<abi>_boringssl.node` carries BoringSSL (tools/boringssl.mjs: pinned,
// fetched, built once per platform and cached) and is what the loader prefers.
//
// Raw-V8 bindings are ABI-specific by design (maximum perf), so a
// new Node release = one line added to TARGETS + a CI run (and one entry in
// TRAINING_NODES, tools/pgo.mjs, so that the new ABI is trained on its own).

import { pathToFileURL } from 'node:url';
import { execFileSync, spawn } from 'child_process';
import { mkdirSync, existsSync, createWriteStream, rmSync, readFileSync, renameSync } from 'fs';
import { createHash } from 'crypto';
import { get } from 'https';
import { basename, join, dirname } from 'path';
import { pipeline } from 'stream/promises';
import { fileURLToPath } from 'url';
import os from 'os';
import { ensureBoringSsl, prelinkBoringSsl, llvmTool } from './boringssl.mjs';
import { ensureNgtcp2, prelinkNgtcp2 } from './ngtcp2.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const buildDir = join(root, 'build');
const headersDir = join(buildDir, 'headers');

// Node version -> ABI (node_module_version). Add a line per new Node major.
export const TARGETS = [
  // fastApiSha256: the sha256 of deps/v8/include/v8-fast-api-calls.h at that
  // exact nodejs/node tag. Node's headers tarball omits this header (the
  // fast-call ABI is per-V8-version, and the tarball only ships the stable
  // embedder surface), but the node binary exports everything it needs, so
  // the build fetches the tag's own copy and pins it here the way the tarball
  // is pinned by SHASUMS256.txt. Bump the pin when bumping `node`.
  { node: 'v20.11.0', abi: 115, fastApiSha256: '9fb8eacf2e97ffe89c99e6d711632cd287fff55bd999fc5ac99a78f282e7504b' },
  { node: 'v22.0.0', abi: 127, fastApiSha256: 'f76b4fa7d7af6968f9a3bee4e947cb4d181a7d1b6a116c21b11e5cb54c66ec6c' },
  { node: 'v23.0.0', abi: 131, fastApiSha256: '223c9578c7596de7cd5a4cb5a08f398e08685b666b62e17e2d45d284d6e9ccd8' },
  { node: 'v24.0.0', abi: 137, fastApiSha256: 'c6c8b22ebf8014ef5b1cb04bec2af7549754cede52b745474aae1762e060b842' },
  { node: 'v25.0.0', abi: 141, fastApiSha256: 'a4377dddfabf15668b14234a7b8a894ee6f9cd98cae3f39fd7d049c52aef7c0a' },
  { node: 'v26.0.0', abi: 147, fastApiSha256: '507a4e27c3e20e02f21f9155dfa0c808c5af1dc08fcf83039735b05b4e34a1a5' },
];

// What nodejs.org serves for each TARGETS version, pinned here: the sha256 of
// the headers tarball and of the Windows import library (win-x64/node.lib).
// Both are compiled or linked into the binaries, and the SHASUMS256.txt beside
// them comes from the same server over the same connection - it catches a bad
// transfer, not a changed file. A release line is immutable once published, so
// these change only when a line is added to TARGETS: take them from that
// version's SHASUMS256.txt (its signature: github.com/nodejs/release-keys).
const NODE_DIST_SHA256 = {
  'v20.11.0': { headers: 'c456d00c993b3d60d29c50e3389edc4f181145934b4ed38ad2fd047938440f22', 'win-x64/node.lib': '53a982d490cb9fcc4b231a8b95147de423b36186bc6f4ba5697b20117fdcbd5d' },
  'v22.0.0': { headers: 'd33e48f25ba714a69c920c584710892f4a77dce90c9bba23a228c5c1136f7a53', 'win-x64/node.lib': '8ded03c4ad28e5a64be37cd4c4278094c96a512569a8fa68a20bccbcc960339f' },
  'v23.0.0': { headers: 'ac1328fb5d5d1a58b7591a230dc63f46f1d3ec0e10fa371edbef3a67b45f1a58', 'win-x64/node.lib': 'd86a8d40cb8a3c23b1e7f1d5756d719da4c40f9998c5eb106eb9ae92fe00296b' },
  'v24.0.0': { headers: '4605ee37eef345568f43de8c1843f3f7a243865654c1e942c50584de6bd59bb5', 'win-x64/node.lib': '34882ca2bb450431047f2dd3bae1c3b8c1cd2b4cffd5c1a0bf079948846d2b83' },
  'v25.0.0': { headers: '860bfee03c9cfc34fca14d5c1a670df8aac3940e1412aa1aa5a9d9efb7b74522', 'win-x64/node.lib': '829cfd9cfdc9dc1ed13273d746949b19a3fb9d1616fa1db4ff00c033df8fb305' },
  'v26.0.0': { headers: 'cefe207f1f02075ed0e72dac1799188841b5d1e50eea83074feaea3d26960b11', 'win-x64/node.lib': 'f870fc3af0b3d8c6e79b5d10f5872e472beefc6e4051b97eb825a801bc00eb52' },
};

const platform = os.platform(); // darwin | linux | win32
const hostArch = os.arch() === 'arm64' ? 'arm64' : 'x64';

// Binary filenames carry the libc flavor on linux (gnu|musl) so that glibc and
// musl builds of the same arch/ABI can coexist in one artifact store. Detected
// from the running Node, which matches the toolchain: CI builds musl inside an
// alpine container and glibc on ubuntu.
function libcTag() {
  if (platform !== 'linux') return '';
  try {
    const report = process.report && process.report.getReport();
    return report && report.header && report.header.glibcVersionRuntime ? '_gnu' : '_musl';
  } catch {
    return '_gnu';
  }
}

function parseArgs(argv) {
  // --no-fast-api (or MORO_FAST_API=0): compile without the V8 fast-call
  // targets - no header fetch, plain callbacks only (probe().fastApi.compiled
  // === false). For bisecting and for offline builds.
  const args = {
    all: false,
    abi: null,
    arch: hostArch,
    sanitize: false,
    fastApi: process.env.MORO_FAST_API !== '0',
    // Profile-guided optimisation (tools/pgo.mjs drives the whole cycle):
    //   --pgo=generate            instrumented build, raw profiles under --pgo-dir
    //   --pgo=use --pgo-profile=F optimised build from a merged profile;
    //                             --pgo-profile=137:F, once per ABI, when each
    //                             has its own
    // MORO_PGO / MORO_PGO_DIR / MORO_PGO_PROFILE are honoured as the env form.
    pgo: process.env.MORO_PGO || '',
    pgoDir: process.env.MORO_PGO_DIR || join(buildDir, 'pgo'),
    pgoProfile: process.env.MORO_PGO_PROFILE || '',
    pgoProfiles: new Map(), // ABI -> file
    // The bundled TLS library in the cycle (tools/pgo.mjs; see
    // boringSslBuild below):
    //   --pgo=generate --pgo-library   the library is instrumented as well
    //   --pgo-library-profile=F        libssl is built from that run's profile
    pgoLibrary: false,
    pgoLibraryProfile: '',
    // --out-dir: write binaries somewhere other than build/ (an instrumented
    // build must not replace the shippable one; the loader can be pointed at
    // it with MORO_ENGINE_BINARY).
    outDir: buildDir,
    // Which TLS library the binary is built against: openssl | boringssl | all.
    tls: process.env.MORO_BUILD_TLS || 'all',
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.indexOf('=');
    const key = eq === -1 ? a : a.slice(0, eq);
    const val = eq === -1 ? null : a.slice(eq + 1);
    if (key === '--all') args.all = true;
    else if (key === '--abi') args.abi = String(val ?? argv[++i]).split(',').map(n => parseInt(n, 10));
    else if (key === '--arch') args.arch = val ?? argv[++i];
    else if (key === '--sanitize') args.sanitize = true;
    else if (key === '--no-fast-api') args.fastApi = false;
    else if (key === '--pgo') args.pgo = val ?? argv[++i];
    else if (key === '--pgo-dir') args.pgoDir = val ?? argv[++i];
    else if (key === '--pgo-profile') {
      const file = val ?? argv[++i];
      const own = /^(\d+):(.+)$/.exec(file);
      if (own) args.pgoProfiles.set(parseInt(own[1], 10), own[2]);
      else args.pgoProfile = file;
    }
    else if (key === '--pgo-library') args.pgoLibrary = true;
    else if (key === '--pgo-library-profile') args.pgoLibraryProfile = val ?? argv[++i];
    else if (key === '--out-dir') args.outDir = val ?? argv[++i];
    else if (key === '--tls') args.tls = val ?? argv[++i];
    else throw new Error(`unknown argument: ${a}`);
  }
  if (args.pgo && !['generate', 'use'].includes(args.pgo)) {
    throw new Error(`--pgo must be "generate" or "use", got "${args.pgo}"`);
  }
  if (!['openssl', 'boringssl', 'all'].includes(args.tls)) {
    throw new Error(`--tls must be "openssl", "boringssl" or "all", got "${args.tls}"`);
  }
  if (args.pgo === 'use' && !args.pgoProfile && args.pgoProfiles.size === 0) {
    throw new Error('--pgo=use requires --pgo-profile=<file.profdata|.pgd>');
  }
  if (args.arch !== hostArch && platform !== 'darwin') {
    // Only the darwin branch passes -target; anywhere else a foreign --arch
    // would silently emit host-arch code under a mislabeled filename.
    throw new Error(`--arch ${args.arch} cross-compilation is only supported on darwin`);
  }
  return args;
}

// A download that is turned away or breaks off is tried again: everything
// fetched here is pinned, so it is only a matter of when it arrives. GitHub's
// file host answers 429 for a while when many requests come from one address,
// and a hosted runner shares its address with others: one such answer, to a
// header of 40 KB, ended the build of a release.
const DOWNLOAD_WAITS = [5, 15, 30, 60, 120]; // seconds, or longer if the server says so

export async function download(url, dest) {
  for (let i = 0; ; i++) {
    try {
      return await downloadOnce(url, dest);
    } catch (err) {
      if (err.final || i === DOWNLOAD_WAITS.length) throw err;
      const wait = Math.min(300, Math.max(DOWNLOAD_WAITS[i], err.retryAfter || 0));
      console.log(`  ${err.message}: trying again in ${wait} s`);
      await new Promise(resolve => setTimeout(resolve, wait * 1000));
    }
  }
}

function downloadOnce(url, dest, redirects = 5) {
  return new Promise((resolve, reject) => {
    const req = get(url, res => {
      const status = res.statusCode;
      if (status >= 300 && status < 400 && res.headers.location && redirects > 0) {
        res.resume();
        return downloadOnce(new URL(res.headers.location, url).href, dest, redirects - 1).then(resolve, reject);
      }
      if (status !== 200) {
        res.resume();
        const err = new Error(`GET ${url} -> ${status}`);
        err.final = status < 500 && ![408, 425, 429].includes(status);
        err.retryAfter = Number(res.headers['retry-after']);
        return reject(err);
      }
      pipeline(res, createWriteStream(dest)).then(resolve, err => reject(new Error(`GET ${url}: ${err.message}`)));
    });
    req.setTimeout(60_000, () => req.destroy(new Error('no answer for a minute')));
    req.on('error', err => reject(new Error(`GET ${url}: ${err.message}`)));
  });
}

// Verify a download against the SHASUMS256.txt published alongside it on
// nodejs.org (a corrupted transfer) and against the sha256 pinned in
// NODE_DIST_SHA256 (a file that was changed on the server), so
// neither can feed the compiler. `pinned` is undefined only for a file no
// published binary is built from (win-arm64).
function verifyChecksum(tarball, shasumsFile, entryName, pinned) {
  const shasums = readFileSync(shasumsFile, 'utf8');
  const line = shasums.split('\n').find(l => l.trim().endsWith(entryName));
  if (!line) {
    throw new Error(`${entryName} not listed in SHASUMS256.txt`);
  }
  const expected = line.trim().split(/\s+/)[0];
  const actual = createHash('sha256').update(readFileSync(tarball)).digest('hex');
  if (actual !== expected) {
    throw new Error(`checksum mismatch for ${entryName}: expected ${expected}, got ${actual}`);
  }
  if (pinned && actual !== pinned) {
    throw new Error(`checksum mismatch for ${entryName}: tools/build.mjs pins ${pinned}, nodejs.org served ${actual}`);
  }
}

// Windows: raw-V8 addons link against node.lib (the import library for every
// symbol node.exe exports - v8, libuv, OpenSSL, zlib). Downloaded per Node
// version from nodejs.org and checksum-verified exactly like the headers
// tarball (the same SHASUMS256.txt lists `win-x64/node.lib`).
async function fetchWinLib(nodeVersion, arch) {
  const winArch = arch === 'arm64' ? 'win-arm64' : 'win-x64';
  const dir = join(headersDir, nodeVersion);
  const libFile = join(dir, `node-${winArch}.lib`);
  if (existsSync(libFile)) return libFile;

  mkdirSync(dir, { recursive: true });
  const entryName = `${winArch}/node.lib`;
  const tmp = join(dir, 'node.lib.download');
  const shasumsFile = join(dir, 'SHASUMS256-winlib.txt');
  const base = `https://nodejs.org/dist/${nodeVersion}`;
  console.log(`  fetching ${base}/${entryName}`);
  await download(`${base}/${entryName}`, tmp);
  await download(`${base}/SHASUMS256.txt`, shasumsFile);
  verifyChecksum(tmp, shasumsFile, entryName, NODE_DIST_SHA256[nodeVersion]?.[entryName]);
  rmSync(shasumsFile);
  renameSync(tmp, libFile);
  return libFile;
}

// The one V8 header the tarball omits (see TARGETS.fastApiSha256): fetched
// from the exact tag and verified against the pinned sha256 before it can
// reach the compiler. Idempotent: a present file that matches the pin is
// reused; a present file that does NOT match is replaced (never trusted).
function sha256File(file) {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

async function fetchFastApiHeader(nodeVersion, includeDir, expectedSha) {
  const dest = join(includeDir, 'v8-fast-api-calls.h');
  if (existsSync(dest) && sha256File(dest) === expectedSha) return dest;
  const url = `https://raw.githubusercontent.com/nodejs/node/${nodeVersion}/deps/v8/include/v8-fast-api-calls.h`;
  const tmp = `${dest}.download`;
  console.log(`  fetching ${url}`);
  await download(url, tmp);
  const actual = sha256File(tmp);
  if (actual !== expectedSha) {
    rmSync(tmp);
    throw new Error(
      `checksum mismatch for v8-fast-api-calls.h (${nodeVersion}): expected ${expectedSha}, got ${actual}`
    );
  }
  renameSync(tmp, dest);
  return dest;
}

async function fetchHeaders(nodeVersion) {
  const dir = join(headersDir, nodeVersion);
  const includeDir = join(dir, `node-${nodeVersion}`, 'include', 'node');
  if (existsSync(includeDir)) return includeDir;

  mkdirSync(dir, { recursive: true });
  const entryName = `node-${nodeVersion}-headers.tar.gz`;
  const tarball = join(dir, 'headers.tar.gz');
  const shasumsFile = join(dir, 'SHASUMS256.txt');
  const base = `https://nodejs.org/dist/${nodeVersion}`;
  console.log(`  fetching ${base}/${entryName}`);
  await download(`${base}/${entryName}`, tarball);
  await download(`${base}/SHASUMS256.txt`, shasumsFile);
  const pinned = NODE_DIST_SHA256[nodeVersion]?.headers;
  if (!pinned) throw new Error(`no pinned sha256 for the ${nodeVersion} headers (NODE_DIST_SHA256 in tools/build.mjs)`);
  verifyChecksum(tarball, shasumsFile, entryName, pinned);
  execFileSync('tar', ['-xzf', tarball, '-C', dir]);
  rmSync(tarball);
  rmSync(shasumsFile);
  if (!existsSync(includeDir)) {
    throw new Error(`headers extracted but ${includeDir} not found`);
  }
  return includeDir;
}

// Toolchain probes (cached): which C++ compiler, and whether clang can link
// with lld (clang's -flto needs an LTO-aware linker; GNU ld without the gold
// plugin silently produces a non-LTO binary or fails).
let toolchainCache = null;
function toolchain() {
  if (toolchainCache) return toolchainCache;
  let cxx = process.env.CXX;
  if (!cxx) {
    if (platform === 'linux') {
      // Prefer clang (PGO profiles + the LLVM toolchain the darwin/musl lanes
      // already use); g++ remains fully supported when clang is absent or
      // when CXX says so (the sanitizer lane pins g++ for its LD_PRELOAD flow).
      cxx = which('clang++') ? 'clang++' : 'g++';
    } else {
      cxx = 'clang++';
    }
  }
  const isClang = /clang/.test(cxx) || (() => {
    try {
      return /clang/.test(execFileSync(cxx, ['--version'], { encoding: 'utf8' }));
    } catch {
      return false;
    }
  })();
  let lld = false;
  if (isClang && platform === 'linux') {
    lld = !!(which('ld.lld') || which('lld'));
  }
  // Linux arm64, clang before 19: -fno-plt marks every call to a function that
  // is defined elsewhere, but the AArch64 backend acts on the mark only when
  // asked to (from 19 on it does so by itself, and the switch is gone). Asked
  // of the compiler rather than read from its version number.
  let aarch64NonLazyBind = false;
  if (isClang && platform === 'linux' && hostArch === 'arm64') {
    try {
      execFileSync(cxx, ['-mllvm', '-aarch64-enable-nonlazybind', '-x', 'c++', '-fsyntax-only', '/dev/null'], { stdio: 'ignore' });
      aarch64NonLazyBind = true;
    } catch {
      // not this compiler
    }
  }
  toolchainCache = { cxx, isClang, lld, aarch64NonLazyBind };
  return toolchainCache;
}

function which(bin) {
  try {
    return execFileSync(platform === 'win32' ? 'where' : 'which', [bin], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
  } catch {
    return null;
  }
}

// `bssl` is what ensureBoringSsl() returned for the BoringSSL binary, null for
// the one that links the host node's OpenSSL; `quic` is what ensureNgtcp2()
// returned for the same binary (HTTP/3 is in that one only). Returns the
// command, for compileAll().
function compile({ includeDir, abi, arch, sanitize, libFile = null, fastApi = false, pgo = '', pgoDir = '', pgoProfile = '', outDir = buildDir, bssl = null, quic = null }) {
  mkdirSync(outDir, { recursive: true });
  const output = join(outDir, `moro_engine_${platform}_${arch}${libcTag()}_${abi}${bssl ? '_boringssl' : ''}.node`);
  const sources = [join(root, 'src', 'binding.cpp')];

  // Profile-guided optimisation (clang spelling; tools/pgo.mjs drives the
  // generate -> train -> merge -> use cycle, and never fails a build over it).
  // Branch-heavy parser/state-machine code typically gains 5-15% from PGO.
  // -Wno-profile-instr-*: a profile trained on one ABI's build is reused for
  // the others (the engine code is identical; only V8-header inlines differ),
  // so "out of date"/"unprofiled function" notes are expected, not errors.
  const tc = toolchain();
  const pgoFlags = [];
  if (!sanitize && platform !== 'win32' && pgo) {
    if (!tc.isClang) throw new Error(`--pgo needs clang (CXX=${tc.cxx})`);
    if (pgo === 'generate') {
      pgoFlags.push(`-fprofile-generate=${pgoDir}`);
    } else if (pgo === 'use') {
      pgoFlags.push(`-fprofile-use=${pgoProfile}`, '-Wno-profile-instr-out-of-date', '-Wno-profile-instr-unprofiled', '-Wno-backend-plugin');
    }
  }
  // clang's -flto needs lld (or a gold plugin); without it, build without LTO
  // rather than fail - the single-TU build loses little to LTO anyway.
  const wantLto = !sanitize;
  const ltoFlags = wantLto
    ? tc.isClang && platform === 'linux' && !tc.lld
      ? (console.warn('  warning: clang without lld - building without -flto'), [])
      : ['-flto']
    : [];

  const modeFlags = sanitize
    ? [
        // Sanitizer build (CI only, never shipped): debuggable, halt on the
        // first finding. FORTIFY/LTO are omitted — FORTIFY needs -O2+ and
        // interferes with ASan interceptors.
        '-O1',
        '-g',
        '-fno-omit-frame-pointer',
        '-fsanitize=address,undefined',
        // Not the vptr check: it reads the type info behind an object's
        // vtable, and node is built without RTTI. A std::shared_ptr control
        // block for a v8::BackingStore has the same mangled vtable name here
        // and inside node, the dynamic linker binds ours to node's copy, and
        // every copy of such a pointer is then reported as "invalid vptr".
        // The engine has no class hierarchy of its own for the check to guard.
        '-fno-sanitize=vptr',
        '-fno-sanitize-recover=all',
        // The fault points (src/tls.h): failures no peer can provoke, switched
        // on by a test through an environment variable. This build is the
        // only one that has them; probe().testFaults says so.
        '-DMORO_ENGINE_TEST_FAULTS=1',
      ]
    : [
        '-O3',
        ...ltoFlags,
        // Release + hardening: this addon parses untrusted network input, so a
        // hypothetical future memory bug should at least hit stack canaries and
        // fortified libc calls instead of being silently exploitable.
        '-DNDEBUG',
        '-fstack-protector-strong',
        '-D_FORTIFY_SOURCE=2',
        // src/ uses no exceptions or RTTI, and the V8 headers compile with
        // both off (node core itself builds this way) — drop the machinery.
        '-fno-exceptions',
        '-fno-rtti',
      ];

  const common = [
    '-std=c++20',
    ...modeFlags,
    ...pgoFlags,
    // x64 ISA floor: x86-64-v2 (SSE4.2/POPCNT, ~2009 Nehalem and later;
    // RHEL 9's baseline). arm64 ISA floor: armv8.2-a (Neoverse/Graviton2,
    // Apple Silicon and later). Release-only so the sanitizer lane's flags
    // stay exactly as-is.
    ...(!sanitize && arch === 'x64' ? ['-march=x86-64-v2'] : []),
    ...(!sanitize && arch === 'arm64' ? ['-march=armv8.2-a'] : []),
    // Linux arm64: no frame pointer. clang keeps one in every non-leaf
    // function on AArch64 Linux unless told otherwise; on x86-64 it already
    // omits it at this optimisation level. Unwind tables are still emitted,
    // so crash backtraces and DWARF-based profiling work as before; only
    // frame-pointer unwinding through engine frames is given up.
    ...(!sanitize && platform === 'linux' && arch === 'arm64' ? ['-fomit-frame-pointer'] : []),
    // Linux: call libc/libstdc++ through the GOT directly instead of PLT
    // stubs. The addon is linked -z now (no lazy binding), so the stubs buy
    // nothing, and memchr/memcpy/memcmp run on every request.
    ...(!sanitize && platform === 'linux' ? ['-fno-plt'] : []),
    // On arm64 clang 18 (the linux-gnu release compiler) needs the backend
    // switch as well, or the flag above changes nothing: a plain GET then
    // runs 55 PLT stubs, four instructions each. With -flto the code is
    // generated by the linker, so the switch goes to both.
    ...(!sanitize && platform === 'linux' && arch === 'arm64' && tc.aarch64NonLazyBind
      ? ['-mllvm', '-aarch64-enable-nonlazybind', ...(tc.lld ? ['-Wl,-mllvm,-aarch64-enable-nonlazybind'] : [])]
      : []),
    '-fvisibility=hidden',
    // BoringSSL's <openssl/...> must be found before the copies of OpenSSL's
    // headers that sit in the Node include directory.
    // The version is passed as a bare token (src/tls.h stringifies it): no
    // quoting to get right on three command lines.
    ...(bssl ? [`-I${bssl.includeDir}`, `-DMORO_BORINGSSL_VERSION=${bssl.tag}`] : []),
    ...(quic ? [...quic.includeDirs.map(d => `-I${d}`), '-DMORO_HTTP3=1', '-DNGTCP2_STATICLIB', `-DMORO_NGTCP2_VERSION=${quic.tag}`] : []),
    `-I${includeDir}`,
    '-DBUILDING_NODE_EXTENSION',
    // V8 fast-call targets (src/fast_api.h) compile in only when the per-tag
    // header was fetched + verified (see fetchFastApiHeader).
    ...(fastApi ? ['-DMORO_FAST_API=1'] : []),
    '-shared',
    '-o',
    output,
    ...sources,
  ];

  let cmd;
  let args;
  if (platform === 'darwin') {
    // Honor CXX (as the linux path does). Node 25/26's V8 headers use braced-
    // init template arguments (P2308) that need clang 18+, newer than the Apple
    // clang on GitHub's macOS runners — CI points CXX at Homebrew LLVM. Local
    // dev defaults to Apple clang.
    cmd = tc.cxx;
    // Point the compiler at the macOS SDK. Homebrew clang otherwise uses its own
    // libc++, which clashes with the system C library (unresolved ldiv_t etc.);
    // Apple clang already uses the SDK, so this is a harmless explicit there.
    const sdk = execFileSync('xcrun', ['--show-sdk-path'], { encoding: 'utf8' }).trim();
    args = [
      ...common,
      '-fPIC',
      '-undefined',
      'dynamic_lookup',
      '-target',
      `${arch === 'arm64' ? 'arm64' : 'x86_64'}-apple-macos12`,
      '-isysroot',
      sdk,
      // The libraries are compiled with hidden visibility, so their symbols
      // are bound inside the bundle at link time and none is exported.
      ...(bssl ? [...(quic ? quic.libs : []), ...bssl.libs, '-Wl,-dead_strip'] : []),
    ];
  } else if (platform === 'linux') {
    cmd = tc.cxx;
    args = [
      ...common,
      '-fPIC',
      ...(tc.isClang && tc.lld ? ['-fuse-ld=lld'] : []),
      '-static-libstdc++',
      '-static-libgcc',
      // Linker hardening: read-only relocations, immediate binding, NX stack.
      '-Wl,-z,relro,-z,now',
      '-Wl,-z,noexecstack',
      // Nothing that comes from a static archive is exported: without this
      // the binary on node's OpenSSL lists all of the static libstdc++
      // (operator new included) in its dynamic symbol table, where each
      // symbol is open to being bound to another module's definition.
      '-Wl,--exclude-libs,ALL',
      // BoringSSL inside the addon. --exclude-libs keeps every symbol of the
      // archives out of the dynamic symbol table: the host node exports
      // OpenSSL under the same names, and a reference that went through the
      // dynamic linker would bind to node's copy. Unused code is dropped, and
      // so is the debug info upstream's build always emits (12 MB of it).
      ...(bssl
        ? [...(quic ? quic.libs : []), ...bssl.libs, '-Wl,--exclude-libs,ALL', '-Wl,--gc-sections', ...(sanitize ? [] : ['-Wl,--strip-debug']), '-pthread']
        : []),
    ];
  } else if (platform === 'win32') {
    if (sanitize) {
      // MSVC has /fsanitize=address but no UBSan and no LD_PRELOAD-style
      // conformance-run story; the sanitizer lane stays on Linux.
      throw new Error('--sanitize is supported on linux/darwin only');
    }
    if (!libFile) throw new Error('win32 build requires node.lib (fetchWinLib)');
    cmd = 'cl.exe';
    // Flag parity with the POSIX release build (documented mapping):
    //   -O3 -flto              -> /O2 /GL + /LTCG (link)
    //   -fstack-protector-strong -> /GS (on by default; kept explicit)
    //   FORTIFY/relro/now      -> /guard:cf /DYNAMICBASE /HIGHENTROPYVA
    //                             /NXCOMPAT (PE-world equivalents)
    //   -fvisibility=hidden    -> PE exports are opt-in already
    // /DELAYLOAD:node.exe + delayimp.lib + the hook in
    // src/win_delay_load_hook.h bind the imports to whatever process hosts
    // the addon (renamed node, embedders) at first call.
    args = [
      '/nologo',
      '/std:c++20',
      // No throw/dynamic_cast in src; V8 headers compile with exceptions and
      // RTTI off (as node core does) — mirrors -fno-exceptions/-fno-rtti.
      '/EHs-c-',
      '/D_HAS_EXCEPTIONS=0',
      '/GR-',
      '/O2',
      '/GL',
      '/GS',
      '/guard:cf',
      '/Zc:__cplusplus',
      '/DNDEBUG',
      '/DBUILDING_NODE_EXTENSION',
      ...(fastApi ? ['/DMORO_FAST_API=1'] : []),
      '/DNOMINMAX',
      '/DWIN32_LEAN_AND_MEAN',
      ...(bssl ? [`/I${bssl.includeDir}`, `/DMORO_BORINGSSL_VERSION=${bssl.tag}`] : []),
      ...(quic ? [...quic.includeDirs.map(d => `/I${d}`), '/DMORO_HTTP3=1', '/DNGTCP2_STATICLIB', `/DMORO_NGTCP2_VERSION=${quic.tag}`] : []),
      `/I${includeDir}`,
      '/LD',
      ...sources,
      `/Fo${buildDir}\\`,
      '/link',
      // MSVC PGO (best effort, tools/pgo.mjs): instrument, train with
      // pgort140.dll on PATH, then optimise from the .pgd.
      ...(pgo === 'generate' ? ['/LTCG:PGINSTRUMENT', `/PGD:${pgoProfile || join(pgoDir, 'moro.pgd')}`]
        : pgo === 'use' ? ['/LTCG:PGOPTIMIZE', `/PGD:${pgoProfile}`]
        : ['/LTCG']),
      '/guard:cf',
      '/DYNAMICBASE',
      '/HIGHENTROPYVA',
      '/NXCOMPAT',
      '/DELAYLOAD:node.exe',
      // Listed before node.lib: the linker takes each SSL_*/EVP_* reference
      // from the first library that defines it, and node.lib (the import
      // library for node.exe's OpenSSL) defines the same names.
      ...(bssl ? [...(quic ? quic.libs : []), ...bssl.libs, 'ws2_32.lib', 'advapi32.lib'] : []),
      libFile,
      'delayimp.lib',
      `/OUT:${output}`,
    ];
  } else {
    throw new Error(`unsupported platform: ${platform}`);
  }

  return { cmd, args, output };
}

// The most memory one compile takes, with a margin (the link of the binary
// with the bundled libraries in it, optimised as one).
const COMPILE_MEMORY = 1.5 * 2 ** 30;

function compileJobs(count) {
  const asked = parseInt(process.env.MORO_BUILD_JOBS ?? '', 10);
  if (asked > 0) return Math.min(asked, count);
  if (platform === 'win32') return 1;
  const memory = Math.min(os.totalmem(), process.constrainedMemory?.() || Infinity);
  return Math.max(1, Math.min(count, os.availableParallelism?.() ?? os.cpus().length, Math.floor(memory / COMPILE_MEMORY)));
}

// Runs the compiles, `jobs` at a time. Every one is run, whatever became of
// the others - tools/pgo.mjs goes on with those that came out - and the error
// at the end names the ones that failed.
async function compileAll(list, jobs) {
  const failed = [];
  if (jobs === 1) {
    for (const { cmd, args, output } of list) {
      console.log(`  ${cmd} -> ${output}`);
      try {
        execFileSync(cmd, args, { stdio: 'inherit' });
      } catch (err) {
        failed.push(`${basename(output)} (${err.status != null ? `exit ${err.status}` : err.code ?? err.signal})`);
      }
    }
  } else {
    console.log(`  ${list.length} compiles, ${jobs} at a time`);
    const waiting = [...list];
    const worker = async () => {
      for (let next; (next = waiting.shift()); ) {
        const { cmd, args, output } = next;
        const began = Date.now();
        // What the compiler has to say is printed in one piece, under the
        // binary it is about.
        const said = [];
        const how = await new Promise(resolve => {
          const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
          for (const stream of [child.stdout, child.stderr]) stream.on('data', d => said.push(d));
          child.on('error', err => resolve(err.code ?? err.message));
          child.on('close', (code, signal) => resolve(code === 0 ? null : signal ?? `exit ${code}`));
        });
        if (how) failed.push(`${basename(output)} (${how})`);
        const text = Buffer.concat(said).toString().trimEnd();
        console.log(`  ${cmd} -> ${output} (${((Date.now() - began) / 1000).toFixed(0)} s${how ? `, FAILED: ${how}` : ''})${text ? `\n${text}` : ''}`);
      }
    };
    await Promise.all(Array.from({ length: jobs }, worker));
  }
  if (failed.length) throw new Error(`${failed.length} of ${list.length} compiles failed: ${failed.join(', ')}`);
}

// Whether the bundled TLS library can be compiled for link-time optimisation
// here: the release toolchain (clang, and a linker that takes LLVM bitcode)
// and the llvm-ar that goes with it. MORO_BORINGSSL_LTO=0 turns it off
// (bisecting; a faster local build).
export function boringSslLto(sanitize = false) {
  const tc = toolchain();
  const able = !sanitize && platform !== 'win32' && tc.isClang && (platform === 'darwin' || tc.lld);
  return able && process.env.MORO_BORINGSSL_LTO !== '0' && !!llvmTool(tc.cxx, 'llvm-ar') && !!llvmTool(tc.cxx, 'llvm-ranlib');
}

// The bundled TLS library for one build, beyond what tools/boringssl.mjs
// always does. Where it can be (boringSslLto), its C and C++ are compiled for
// link-time optimisation, like the engine's own code: the engine's link then
// inlines across the library's files and across the boundary to the engine,
// and a keep-alive HTTPS GET runs a seventh fewer instructions. The
// handwritten assembly (AES-GCM, SHA-2, the P-256 field) is as upstream ships
// it either way. In a PGO cycle the library is instrumented for one training
// run (--pgo-library) and libssl is then built from that run's profile
// (--pgo-library-profile, see prelinkBoringSsl): a fifth fewer.
function boringSslBuild(args) {
  const cxx = platform === 'win32' ? null : toolchain().cxx;
  const lto = boringSslLto(args.sanitize);
  if (lto && args.pgoLibraryProfile) return prelinkBoringSsl({ arch: args.arch, cxx, profile: args.pgoLibraryProfile });
  return ensureBoringSsl({ arch: args.arch, cxx, lto, ...(lto && args.pgo === 'generate' && args.pgoLibrary ? { pgo: 'generate', pgoDir: args.pgoDir } : {}) });
}

// ngtcp2 (HTTP/3's QUIC) for one build: compiled as the engine's own code is,
// for link-time optimisation where the TLS library is, and with the sanitizers
// in a sanitizer build. In a PGO cycle it goes with the TLS library:
// instrumented in the same training run, and built from the same profile.
function ngtcp2Build(args, bssl) {
  const cxx = platform === 'win32' ? null : toolchain().cxx;
  const lto = boringSslLto(args.sanitize);
  if (lto && args.pgoLibraryProfile) return prelinkNgtcp2({ arch: args.arch, cxx, bssl, profile: args.pgoLibraryProfile });
  const instrument = lto && args.pgo === 'generate' && args.pgoLibrary ? { pgo: 'generate', pgoDir: args.pgoDir } : {};
  return ensureNgtcp2({ arch: args.arch, cxx, bssl, lto, sanitize: args.sanitize, ...instrument });
}

async function main() {
  const args = parseArgs(process.argv);
  mkdirSync(buildDir, { recursive: true });

  let targets;
  if (args.all) targets = TARGETS;
  else if (args.abi) targets = TARGETS.filter(t => args.abi.includes(t.abi));
  else targets = TARGETS.filter(t => t.abi === parseInt(process.versions.modules, 10));

  if (targets.length === 0) {
    console.error(
      `No target for ABI ${args.abi ? args.abi.join(',') : process.versions.modules}. Known: ${TARGETS.map(t => t.abi).join(', ')}`
    );
    process.exit(1);
  }

  const profileOf = target => args.pgoProfiles.get(target.abi) ?? args.pgoProfile;
  const without = args.pgo === 'use' ? targets.filter(t => !profileOf(t)) : [];
  if (without.length) throw new Error(`--pgo=use: no --pgo-profile for ABI ${without.map(t => t.abi).join(', ')}`);

  const compiles = [];
  for (const target of targets) {
    console.log(
      `Building ABI ${target.abi} (Node ${target.node}) for ${platform}/${args.arch}` +
        (args.sanitize ? ' [ASan/UBSan]' : '') +
        (args.pgo ? ` [pgo:${args.pgo}]` : '') +
        (args.outDir !== buildDir ? ` -> ${args.outDir}` : '')
    );
    const includeDir = await fetchHeaders(target.node);
    const libFile = platform === 'win32' ? await fetchWinLib(target.node, args.arch) : null;
    let fastApi = false;
    if (args.fastApi) {
      await fetchFastApiHeader(target.node, includeDir, target.fastApiSha256);
      fastApi = true;
    } else {
      console.log('  fast API calls: disabled (--no-fast-api / MORO_FAST_API=0)');
    }
    for (const tls of args.tls === 'all' ? ['openssl', 'boringssl'] : [args.tls]) {
      const bssl = tls === 'boringssl' ? boringSslBuild(args) : null;
      compiles.push(compile({
        includeDir,
        abi: target.abi,
        arch: args.arch,
        sanitize: args.sanitize,
        libFile,
        fastApi,
        pgo: args.pgo,
        pgoDir: args.pgoDir,
        pgoProfile: profileOf(target),
        outDir: args.outDir,
        bssl,
        quic: bssl ? ngtcp2Build(args, bssl) : null,
      }));
    }
  }
  await compileAll(compiles, compileJobs(compiles.length));
  console.log('done');
}

// Run only as the entry point: `import { TARGETS } from './build.mjs'` (the
// release/PGO tooling, ad-hoc pin checks) must not start a build.
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(err => {
    console.error(err.message);
    process.exit(1);
  });
}
