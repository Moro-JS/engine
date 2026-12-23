#!/usr/bin/env node
// ngtcp2 for the engine's HTTP/3: the pin, the fetch, the build, and the
// freshness check.
//
// HTTP/3 runs over QUIC, and QUIC is the second thing this engine links
// instead of writing (the first is TLS, tools/boringssl.mjs): loss recovery,
// congestion control, packet protection and connection migration are a
// transport protocol of their own, and ngtcp2 is one that browsers, curl and
// every other QUIC stack are tested against. The engine supplies the sockets,
// the timers and everything above the transport: HTTP/3 and QPACK are its own
// (src/http3.h, src/qpack.h).
//
// It is compiled into the binary that carries BoringSSL and into no other:
// QUIC needs a TLS library with an interface for it, and the OpenSSL a node
// exports has none that every supported node shares.
//
//   tools/ngtcp2.json      the pin: a release tag and the commit it names. The
//                          commit is the integrity check - a fetch that does
//                          not resolve to it is refused.
//
//   node tools/ngtcp2.mjs pin                    # print the pin
//   node tools/ngtcp2.mjs latest                 # upstream's newest release
//   node tools/ngtcp2.mjs check [--max-age-days=N] [--json]
//   node tools/ngtcp2.mjs roll [--to=<tag>] [--dry-run]   # rewrite tools/ngtcp2.json
//   node tools/ngtcp2.mjs build [--arch=A]       # fetch + build the static libraries
//
// ngtcp2 is MIT licensed; its licence text ships beside the binaries
// (LICENSE-NGTCP2, tools/prepare-release.mjs). None of its source is committed
// to this repository.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import os from 'node:os';
import { cCompilerFor, daysBetween, describeCompiler, ensureBoringSsl, flag, has, libcTag, llvmTool, output, prelink } from './boringssl.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const pinPath = join(root, 'tools', 'ngtcp2.json');
const cacheDir = join(root, 'build', 'ngtcp2');
const platform = os.platform();

// ngtcp2 cuts a release about once a month and, unlike BoringSSL, publishes
// advisories for the ones that fix something a peer can provoke. The window is
// therefore wider than BoringSSL's: it is there so the pin cannot be
// forgotten, not because every release has to be taken.
export const DEFAULT_MAX_AGE_DAYS = 60;
const TAG_RE = /^v(\d+)\.(\d+)\.(\d+)$/;

function tagOrder(a, b) {
  const x = TAG_RE.exec(a);
  const y = TAG_RE.exec(b);
  for (let i = 1; i <= 3; i++) {
    if (x[i] !== y[i]) return Number(x[i]) - Number(y[i]);
  }
  return 0;
}

/** The pin in effect. MORO_NGTCP2_PIN=<tag>@<commit> overrides the file for one build. */
export function readPin() {
  const pin = JSON.parse(readFileSync(pinPath, 'utf8'));
  const override = process.env.MORO_NGTCP2_PIN;
  if (override) {
    const [tag, commit] = override.split('@');
    if (!TAG_RE.test(tag ?? '') || !/^[0-9a-f]{40}$/.test(commit ?? '')) {
      throw new Error(`MORO_NGTCP2_PIN must be <tag>@<40-hex commit>, got "${override}"`);
    }
    pin.tag = tag;
    pin.commit = commit;
  }
  if (!TAG_RE.test(pin.tag) || !/^[0-9a-f]{40}$/.test(pin.commit) || !/^\d{4}-\d\d-\d\d$/.test(pin.date)) {
    throw new Error('tools/ngtcp2.json: tag must be vX.Y.Z, commit a 40-hex sha and date YYYY-MM-DD');
  }
  return pin;
}

function git(args, opts = {}) {
  return execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }).trim();
}

/** Every upstream release tag with the commit it names, oldest first. */
export function upstreamTags(repository) {
  const out = git(['ls-remote', '--tags', repository], { timeout: 60_000 });
  const commits = new Map();
  for (const line of out.split('\n')) {
    const [sha, ref] = line.split('\t');
    if (!ref?.startsWith('refs/tags/')) continue;
    // An annotated tag lists twice: the tag object, then `^{}` with the commit.
    const peeled = ref.endsWith('^{}');
    const tag = ref.slice('refs/tags/'.length, peeled ? -3 : undefined);
    if (!TAG_RE.test(tag)) continue;
    if (peeled || !commits.has(tag)) commits.set(tag, sha);
  }
  return [...commits.keys()].sort(tagOrder).map(tag => ({ tag, commit: commits.get(tag) }));
}

/** Freshness of the pin against upstream; `stale` as in tools/boringssl.mjs. */
export function checkPin({ maxAgeDays = DEFAULT_MAX_AGE_DAYS, now = new Date() } = {}) {
  const pin = readPin();
  const tags = upstreamTags(pin.repository);
  if (tags.length === 0) throw new Error(`no release tags found at ${pin.repository}`);
  const latest = tags[tags.length - 1];
  const known = tags.find(t => t.tag === pin.tag);
  if (!known) throw new Error(`pinned tag ${pin.tag} does not exist upstream`);
  if (known.commit !== pin.commit) {
    throw new Error(`pinned commit ${pin.commit} is not what upstream's ${pin.tag} names (${known.commit})`);
  }
  const ageDays = daysBetween(pin.date, now);
  const behind = tags.length - 1 - tags.indexOf(known);
  return { pin, latest, ageDays, behind, maxAgeDays, stale: behind > 0 && ageDays > maxAgeDays };
}

// ---- fetch -----------------------------------------------------------------

/** The pinned tree, fetched once per commit. The commit is verified, not trusted. */
export function fetchSource(pin = readPin()) {
  const dir = join(cacheDir, 'src', pin.commit);
  const stamp = join(dir, '.moro-fetched');
  if (existsSync(stamp)) return dir;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  console.log(`  ngtcp2: fetching ${pin.tag} (${pin.commit.slice(0, 12)}) from ${pin.repository}`);
  const quiet = { cwd: dir, stdio: ['ignore', 'ignore', 'inherit'] };
  execFileSync('git', ['init', '-q'], quiet);
  execFileSync('git', ['fetch', '-q', '--depth', '1', pin.repository, `refs/tags/${pin.tag}`], quiet);
  const got = git(['rev-parse', 'FETCH_HEAD^{commit}'], { cwd: dir });
  if (got !== pin.commit) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`ngtcp2: ${pin.tag} resolved to ${got}, the pin says ${pin.commit} - refusing to build it`);
  }
  execFileSync('git', ['-c', 'advice.detachedHead=false', 'checkout', '-q', '--detach', 'FETCH_HEAD'], quiet);
  writeFileSync(stamp, `${pin.tag}\n${pin.commit}\n`);
  return dir;
}

// ---- build -----------------------------------------------------------------

/**
 * Static libngtcp2 and its BoringSSL glue for one platform/arch, built once
 * and cached under build/ngtcp2/. Returns what the engine's compile and link
 * lines need. `bssl` is what ensureBoringSsl() returned: the glue is compiled
 * against its headers.
 *
 * Built by upstream's own cmake files, the ones its CI builds on every
 * platform with. Upstream keeps assert() in release builds on purpose - a
 * broken invariant stops the process instead of running on - and so does this.
 */
export function ensureNgtcp2({ arch, cxx = null, bssl, lto = false, sanitize = false, pgo = '', pgoDir = '', pgoProfile = '' }) {
  const pin = readPin();
  if (!has('git')) throw new Error('ngtcp2: git is required to fetch the pinned source');
  if (!has('cmake')) throw new Error('ngtcp2: cmake (3.22 or later) is required to build it');
  const src = fetchSource(pin);

  const ninja = has('ninja');
  const config = [
    `-DCMAKE_BUILD_TYPE=${sanitize ? 'RelWithDebInfo' : 'Release'}`,
    '-DCMAKE_POSITION_INDEPENDENT_CODE=ON',
    '-DENABLE_LIB_ONLY=ON',
    '-DENABLE_STATIC_LIB=ON',
    '-DENABLE_SHARED_LIB=OFF',
    '-DENABLE_OPENSSL=OFF',
    '-DENABLE_BORINGSSL=ON',
    `-DBORINGSSL_INCLUDE_DIR=${bssl.includeDir}`,
    '-DBORINGSSL_LIBRARIES=',
    '-DBUILD_TESTING=OFF',
  ];
  if (ninja) config.unshift('-GNinja');
  else if (platform === 'win32') config.unshift('-GNMake Makefiles');

  // Flags of ours that the configure step's own test compiles must not see
  // (they read the size of a type out of an object file, and an LTO object is
  // bitcode): given to the targets, from a file cmake includes after project().
  const options = [];
  if (platform === 'win32') {
    config.push('-DCMAKE_C_COMPILER=cl', '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded');
    options.push('/O2', '/GS', '/guard:cf');
  } else {
    options.push('-fvisibility=hidden', '-ffunction-sections', '-fdata-sections');
    if (sanitize) {
      options.push('-O1', '-g', '-fno-omit-frame-pointer', '-fsanitize=address,undefined', '-fno-sanitize-recover=all');
    } else {
      // The optimisation level, the instruction set and the hardening of the
      // engine's own code (tools/build.mjs).
      options.push('-O3', '-fstack-protector-strong', '-U_FORTIFY_SOURCE', '-D_FORTIFY_SOURCE=2');
      options.push(arch === 'x64' ? '-march=x86-64-v2' : '-march=armv8.2-a');
      if (platform === 'linux') options.push('-fno-plt', ...(arch === 'arm64' ? ['-fomit-frame-pointer'] : []));
      if (lto) options.push('-flto');
      if (pgo === 'generate') options.push(`-fprofile-generate=${pgoDir}`);
      if (pgo === 'use') options.push(`-fprofile-use=${pgoProfile}`, '-Wno-profile-instr-out-of-date', '-Wno-profile-instr-unprofiled', '-Wno-backend-plugin');
    }
    if (cxx) {
      const cc = cCompilerFor(cxx);
      if (cc && has(cc)) config.push(`-DCMAKE_C_COMPILER=${cc}`);
      if (lto) {
        for (const [variable, tool] of [['CMAKE_AR', 'llvm-ar'], ['CMAKE_RANLIB', 'llvm-ranlib']]) {
          const found = llvmTool(cxx, tool);
          if (!found) throw new Error(`ngtcp2: ${tool} (the one that goes with ${cxx}) is needed for an LTO build`);
          config.push(`-D${variable}=${found}`);
        }
      }
    }
    if (platform === 'darwin') {
      const sdk = execFileSync('xcrun', ['--show-sdk-path'], { encoding: 'utf8' }).trim();
      config.push(
        `-DCMAKE_OSX_ARCHITECTURES=${arch === 'arm64' ? 'arm64' : 'x86_64'}`,
        '-DCMAKE_OSX_DEPLOYMENT_TARGET=12.0',
        `-DCMAKE_OSX_SYSROOT=${sdk}`
      );
    }
  }

  // One build directory per distinct configuration, as for BoringSSL.
  const profile = pgo === 'use' ? createHash('sha256').update(readFileSync(pgoProfile)).digest('hex') : '';
  const key = createHash('sha256')
    .update(JSON.stringify([pin.commit, bssl.commit, platform, arch, libcTag(), config, options, profile]))
    .digest('hex')
    .slice(0, 12);
  const out = join(cacheDir, `${pin.tag}-${platform}-${arch}${libcTag()}-${key}${pgo ? `-pgo-${pgo}` : ''}`);
  const stamp = join(out, '.moro-built');
  const result = {
    tag: pin.tag,
    date: pin.date,
    commit: pin.commit,
    includeDirs: [join(src, 'lib', 'includes'), join(out, 'lib', 'includes'), join(src, 'crypto', 'includes')],
    // In link order: the glue uses the library.
    libs: () => [find(join(out, 'crypto', 'boringssl')), find(join(out, 'lib'))],
  };
  if (existsSync(stamp)) return { ...result, libs: result.libs() };

  console.log(`  ngtcp2: building ${pin.tag} for ${platform}/${arch}${libcTag()} (${ninja ? 'ninja' : 'make'}) -> ${out}`);
  const compiler = platform === 'win32' ? null : describeCompiler(cxx);
  if (compiler) console.log(`  ngtcp2: compiler: ${compiler}`);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const include = join(out, 'moro-options.cmake');
  writeFileSync(include, `add_compile_options(${options.map(o => `"${o.replaceAll('\\', '/')}"`).join(' ')})\n`);
  const logPath = join(out, 'moro-build.log');
  const cmake = args => {
    try {
      appendFileSync(logPath, execFileSync('cmake', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 }));
    } catch (err) {
      const text = `${err.stdout ?? ''}${err.stderr ?? ''}`;
      appendFileSync(logPath, text);
      throw new Error(`ngtcp2: cmake ${args[0]} failed (full log: ${logPath})\n${text.split('\n').slice(-40).join('\n')}`);
    }
  };
  cmake(['-S', src, '-B', out, `-DCMAKE_PROJECT_INCLUDE=${include}`, ...config]);
  cmake([
    '--build', out, '--target', 'ngtcp2_static', 'ngtcp2_crypto_boringssl_static',
    '--parallel', String(os.availableParallelism?.() ?? os.cpus().length),
  ]);
  const libs = result.libs();
  writeFileSync(stamp, `${pin.tag}\n${pin.commit}\n`);
  return { ...result, libs };
}

/**
 * The library compiled from a profile (tools/pgo.mjs trains it), for the
 * engine's link: made into native code first and by itself, for the reasons
 * prelinkBoringSsl gives - one of them being that a link-time optimised link
 * takes one profile for everything in it, and the engine has its own.
 */
export function prelinkNgtcp2({ arch, cxx, bssl, profile }) {
  const tuned = ensureNgtcp2({ arch, cxx, bssl, lto: true, pgo: 'use', pgoProfile: profile });
  const archive = join(dirname(dirname(tuned.libs[1])), 'libmoro-ngtcp2.a');
  prelink({ arch, cxx, libs: tuned.libs, archive, what: 'ngtcp2: from the profile' });
  return { ...tuned, libs: [archive] };
}

// The one static library in a build directory, whatever upstream names it on
// this platform.
function find(dir) {
  const found = readdirSync(dir).filter(f => (platform === 'win32' ? f.endsWith('.lib') : f.endsWith('.a')));
  if (found.length !== 1) throw new Error(`ngtcp2: expected one static library in ${dir}, found: ${found.join(' ') || 'none'}`);
  return join(dir, found[0]);
}

// ---- CLI -------------------------------------------------------------------

function main(argv) {
  const cmd = argv[0];
  if (cmd === 'pin') {
    console.log(JSON.stringify(readPin(), null, 2));
  } else if (cmd === 'latest') {
    const tags = upstreamTags(readPin().repository);
    console.log(JSON.stringify(tags[tags.length - 1], null, 2));
  } else if (cmd === 'check') {
    const maxAgeDays = Number(flag(argv, 'max-age-days', DEFAULT_MAX_AGE_DAYS));
    const r = checkPin({ maxAgeDays });
    output({ stale: r.stale, behind: r.behind, pinned: r.pin.tag, latest: r.latest.tag });
    if (flag(argv, 'json')) console.log(JSON.stringify(r, null, 2));
    else if (r.behind === 0) console.log(`ngtcp2: ${r.pin.tag} is upstream's newest release (${r.ageDays} days old)`);
    else {
      console.log(
        `ngtcp2: pinned ${r.pin.tag} (${r.ageDays} days old), upstream is at ${r.latest.tag} - ` +
          (r.stale ? `STALE (older than ${maxAgeDays} days): run  node tools/ngtcp2.mjs roll` : `inside the ${maxAgeDays}-day window`)
      );
    }
    if (r.stale) process.exit(3); // as tools/boringssl.mjs: 1 is a failed check
  } else if (cmd === 'roll') {
    const pin = JSON.parse(readFileSync(pinPath, 'utf8'));
    const tags = upstreamTags(pin.repository);
    const to = flag(argv, 'to');
    const target = to ? tags.find(t => t.tag === to) : tags[tags.length - 1];
    if (!target) throw new Error(`no upstream release ${to}`);
    const changed = target.tag !== pin.tag || target.commit !== pin.commit;
    output({ changed, from: pin.tag, to: target.tag, commit: target.commit });
    if (!changed) {
      console.log(`ngtcp2: already at ${pin.tag}`);
      return;
    }
    if (!flag(argv, 'dry-run')) {
      // The day of the commit, which a tag's name does not carry.
      const tree = fetchSource({ ...pin, tag: target.tag, commit: target.commit });
      const date = git(['log', '-1', '--format=%cs'], { cwd: tree });
      writeFileSync(pinPath, JSON.stringify({ repository: pin.repository, tag: target.tag, commit: target.commit, date }, null, 2) + '\n');
    }
    console.log(`ngtcp2: ${pin.tag} -> ${target.tag} (${target.commit})${flag(argv, 'dry-run') ? '  (dry run)' : ''}`);
  } else if (cmd === 'build') {
    const arch = flag(argv, 'arch', os.arch() === 'arm64' ? 'arm64' : 'x64');
    const cxx = process.env.CXX || null;
    console.log(JSON.stringify(ensureNgtcp2({ arch, cxx, bssl: ensureBoringSsl({ arch, cxx }) }), null, 2));
  } else {
    console.error('usage: node tools/ngtcp2.mjs <pin|latest|check|roll|build> [options]');
    process.exit(2);
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    console.error(err.message);
    process.exit(1);
  }
}
