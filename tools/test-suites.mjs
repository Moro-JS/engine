#!/usr/bin/env node
// Runs test files under `node --test`, the way every lane runs them.
//
//   node tools/test-suites.mjs test/conformance.test.mjs test/http2.test.mjs
//
// What it adds to the bare command:
// - The spec reporter on every version of node (20 and 22 write TAP when
//   nobody is watching): what failed is listed again at the end, with why.
// - On GitHub Actions, failures are annotated (ci-reporter.mjs).
// - A file that does not end when its tests have is ended, and has failed
//   (test/ends.mjs). Node would wait for it for ever.

import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const files = process.argv.slice(2);
if (files.length === 0) {
  console.error('usage: node tools/test-suites.mjs <file.test.mjs> ...');
  process.exit(2);
}
const r = spawnSync(
  process.execPath,
  [
    '--test',
    '--import=./test/ends.mjs',
    '--test-reporter=spec',
    '--test-reporter=./tools/ci-reporter.mjs',
    '--test-reporter-destination=stdout',
    '--test-reporter-destination=stdout',
    ...files,
  ],
  { cwd: join(dirname(fileURLToPath(import.meta.url)), '..'), stdio: 'inherit' }
);
if (r.error) console.error(`test-suites: ${r.error.message}`);
process.exit(r.status ?? 1);
