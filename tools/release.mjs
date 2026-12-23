#!/usr/bin/env node
// One-command release driver for @morojs/engine.
//
//   node tools/release.mjs patch          # 1.0.0 -> 1.0.1
//   node tools/release.mjs minor          # 1.0.0 -> 1.1.0
//   node tools/release.mjs major          # 1.0.0 -> 2.0.0
//   node tools/release.mjs 1.2.3          # explicit version
//   node tools/release.mjs 1.2.0-rc.1     # a release candidate (also -beta.N, -alpha.N)
//
// A release candidate is published to npm under the dist-tag `next`: a plain
// `npm install @morojs/engine` and every semver range keep resolving to
// `latest`, which does not move. It is always named in full; so is whatever
// follows one (the next candidate, or the release itself):
//   1.1.21 -> 1.2.0-rc.1 -> 1.2.0-rc.2 -> 1.2.0
// patch / minor / major are refused while the tree is at a candidate, and a
// version that is not above the current one is refused always. A candidate
// uses the note of the release it is a candidate for (changelog/v1.2.0.md).
//
// Flags:
//   --dry-run       show everything that WOULD happen, change nothing
//   --no-push       commit + tag locally, but don't push (push later yourself)
//   --skip-checks   skip the build + smoke gate (not recommended)
//   --allow-stale-tls   release although the pinned BoringSSL or ngtcp2 is stale
//                       or could not be checked (not recommended; say why in
//                       the note)
//
// What it does, in order:
//   1. Safety gates: clean working tree, on main, the release note
//      changelog/vX.Y.Z.md present and indexed in CHANGELOG.md, the pinned
//      BoringSSL and ngtcp2 not stale (tools/boringssl.mjs check,
//      tools/ngtcp2.mjs check), --skip-checks-able build+smoke.
//   2. Bumps the version EVERYWHERE it lives: the meta package + its exact
//      optionalDependencies pins, all 7 platform packages, the monorepo root,
//      and the kEngineVersion fallback in src/binding.cpp.
//   3. Commits "chore: release vX.Y.Z", tags vX.Y.Z, pushes main + the tag.
//   4. YOU then draft the GitHub Release for that tag (its body is
//      changelog/vX.Y.Z.md) and click Publish - THAT fires .github/workflows/release.yml,
//      which rebuilds every platform and publishes to npm with provenance.
//      Nothing publishes from this machine, and nothing publishes until the
//      Release is published on GitHub.
//
// (CI's prepare-release.mjs re-syncs versions from the tag at publish time, so
// even a missed file here can't drift what actually ships - this script keeps
// the repo itself consistent.)

import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkPin as checkBoringSsl } from './boringssl.mjs';
import { checkPin as checkNgtcp2 } from './ngtcp2.mjs';
import { parseVersion, compareVersions } from './version.mjs';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const noPush = args.includes('--no-push');
const skipChecks = args.includes('--skip-checks');
const allowStaleTls = args.includes('--allow-stale-tls');
const bumpArg = args.find(a => !a.startsWith('--'));

function die(msg) {
  console.error(`\nrelease aborted: ${msg}`);
  process.exit(1);
}
function sh(cmd, opts = {}) {
  return execSync(cmd, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }).trim();
}
function run(cmd) {
  console.log(`  $ ${cmd}`);
  if (!dryRun) execSync(cmd, { cwd: root, stdio: 'inherit' });
}

// ---- compute the next version ----
const metaPath = join(root, 'packages/engine/package.json');
const current = JSON.parse(readFileSync(metaPath, 'utf8')).version;
const usage = `usage: node tools/release.mjs <patch|minor|major|x.y.z|x.y.z-rc.n> [--dry-run] [--no-push] [--skip-checks]\n  current version: ${current}`;
let cur;
try {
  cur = parseVersion(current);
} catch (err) {
  die(`packages/engine/package.json: ${err.message}`);
}
let next;
if (['patch', 'minor', 'major'].includes(bumpArg ?? '')) {
  // "The next patch" of a candidate could mean the next candidate, the
  // release it leads to, or the patch after that: it is named instead.
  if (cur.prerelease) {
    die(
      `the tree is at ${current}, a release candidate: "${bumpArg}" does not say what comes next. Name it:\n` +
        `  node tools/release.mjs ${cur.core}-${cur.pre.stage}.${cur.pre.n + 1}    # another candidate (npm dist-tag next)\n` +
        `  node tools/release.mjs ${cur.core}    # the release itself (npm dist-tag latest)`
    );
  }
  const { major: ma, minor: mi, patch: pa } = cur;
  next =
    bumpArg === 'major' ? `${ma + 1}.0.0` :
    bumpArg === 'minor' ? `${ma}.${mi + 1}.0` :
    `${ma}.${mi}.${pa + 1}`;
} else if (/^\d/.test(bumpArg ?? '')) {
  try {
    next = parseVersion(bumpArg).version;
  } catch (err) {
    die(`${err.message}\n${usage}`);
  }
} else {
  die(usage);
}
const nextVersion = parseVersion(next);
// Releases are cut from main, in order. A version at or below the current one
// would put older code under a newer name, or move `latest` backwards.
if (compareVersions(nextVersion, cur) <= 0) {
  die(`${next} is not above the current version ${current}`);
}
const distTag = nextVersion.distTag;

console.log(
  `\n@morojs/engine release: ${current} -> ${next}${dryRun ? '  (DRY RUN)' : ''}\n` +
    (nextVersion.prerelease ? `release candidate: npm dist-tag "${distTag}", latest does not move\n` : '')
);

// ---- safety gates ----
const dirty = sh('git status --porcelain');
if (dirty) die(`working tree is not clean - commit or stash first:\n${dirty}`);

const branch = sh('git branch --show-current');
if (branch !== 'main') die(`on branch '${branch}' - releases cut from main`);

if (sh(`git tag -l v${next}`)) die(`tag v${next} already exists`);
// The release note is written before the release, not after: it is the
// GitHub Release body, and CHANGELOG.md is the index users land on.
// A candidate carries the note of the release it is a candidate for.
const noteName = `v${nextVersion.core}.md`;
const notesPath = join(root, 'changelog', noteName);
if (!existsSync(notesPath)) die(`changelog/${noteName} is missing - write the release note first`);
if (!readFileSync(join(root, 'CHANGELOG.md'), 'utf8').includes(`changelog/${noteName}`))
  die(`CHANGELOG.md has no entry for v${nextVersion.core} - add its line at the top of the list`);

// A release ships BoringSSL and ngtcp2 inside half its binaries, and those
// copies are the only ones its users get: no release goes out on a pin that
// upstream has moved past for longer than the roll cadence. This is the gate
// on a developer's machine; the scheduled workflows (boringssl-roll.yml,
// ngtcp2-roll.yml) have normally tested the newer one already and said that it
// is ready.
for (const [name, tool, check] of [
  ['BoringSSL', 'boringssl', checkBoringSsl],
  ['ngtcp2', 'ngtcp2', checkNgtcp2],
]) {
  try {
    const at = check();
    if (at.stale) {
      const msg =
        `the pinned ${name} ${at.pin.tag} is ${at.ageDays} days old and upstream is at ${at.latest.tag}.\n` +
        `  node tools/${tool}.mjs roll && node tools/build.mjs && npm test\n` +
        `then commit tools/${tool}.json and release.`;
      if (!allowStaleTls) die(msg);
      console.warn(`WARNING (--allow-stale-tls): ${msg}\n`);
    } else {
      console.log(`bundled: ${name} ${at.pin.tag}, ${at.ageDays} days old` + (at.behind ? `, upstream is at ${at.latest.tag} (inside the ${at.maxAgeDays}-day window)` : ', upstream\'s newest'));
    }
  } catch (err) {
    const msg = `could not check the ${name} pin against upstream: ${err.message}`;
    if (!allowStaleTls) die(`${msg}\n  (needs network access to the upstream repository; --allow-stale-tls releases without the check)`);
    console.warn(`WARNING (--allow-stale-tls): ${msg}\n`);
  }
}
console.log('');

if (!skipChecks) {
  console.log('build + smoke gate (skip with --skip-checks):');
  run('node tools/check-exports.mjs');
  run('node tools/build.mjs');
  run('node test/smoke.mjs');
} else {
  console.log('  (build/smoke gate skipped)');
}

// ---- bump every version ----
console.log('\nbumping versions:');
function bumpJson(path) {
  const pkg = JSON.parse(readFileSync(path, 'utf8'));
  pkg.version = next;
  if (pkg.optionalDependencies) {
    for (const dep of Object.keys(pkg.optionalDependencies)) {
      pkg.optionalDependencies[dep] = next;
    }
  }
  console.log(`  ${path.replace(root + '/', '')} -> ${next}`);
  if (!dryRun) writeFileSync(path, JSON.stringify(pkg, null, 2) + '\n');
}
bumpJson(metaPath);
bumpJson(join(root, 'package.json'));
for (const dir of readdirSync(join(root, 'packages'))) {
  const p = join(root, 'packages', dir, 'package.json');
  if (dir.startsWith('engine-') && existsSync(p)) bumpJson(p);
}

// kEngineVersion is a build-time fallback (the loader overrides it from
// package.json), but keep it in step so a raw binary never reports stale.
const bindingPath = join(root, 'src/binding.cpp');
const binding = readFileSync(bindingPath, 'utf8');
const stamped = binding.replace(
  /(static const char\* kEngineVersion = ")[^"]+(";)/,
  `$1${next}$2`
);
if (stamped === binding) die('could not find kEngineVersion in src/binding.cpp');
console.log(`  src/binding.cpp kEngineVersion -> ${next}`);
if (!dryRun) writeFileSync(bindingPath, stamped);

// ---- commit, tag, push ----
console.log('\ngit:');
run(`git add -A`);
run(`git commit -m "chore: release v${next}"`);
run(`git tag v${next}`);
if (noPush) {
  console.log(`\ndone (not pushed). When ready:  git push origin main v${next}`);
} else {
  run(`git push origin main v${next}`);
  console.log(`\ntag v${next} pushed. npm publish fires when you publish the GitHub Release:`);
  console.log(`  1. open  https://github.com/Moro-JS/engine/releases/new?tag=v${next}`);
  if (nextVersion.prerelease) {
    console.log(`  2. paste changelog/${noteName} as the body and tick "Set as a pre-release" (or: gh release create v${next} --prerelease --title v${next} --notes-file changelog/${noteName})`);
    console.log(`  3. when ci is green on this commit (or the release runs all of it again), click "Publish release" - that click starts the build + npm publish under the dist-tag "${distTag}"`);
    console.log(`     (install it with: npm install @morojs/engine@${distTag}; "latest" stays where it is)`);
  } else {
    console.log(`  2. paste changelog/v${next}.md as the body (or: gh release create v${next} --title v${next} --notes-file changelog/v${next}.md)`);
    console.log(`  3. when ci is green on this commit (or the release runs all of it again), click "Publish release" - that click starts the build + npm publish`);
  }
  console.log(`watch it: https://github.com/Moro-JS/engine/actions`);
}
