// A reporter for `node --test` on GitHub Actions: each test that fails becomes
// an annotation. Its name and its error are then on the run's summary page and
// beside the line it is on, without a search through thousands of lines of
// log - and for people who have no login, whom GitHub shows no log at all.
//
// It prints nothing about what passes, and nothing at all elsewhere: it runs
// beside the reporter that does (test-suites.mjs). GitHub keeps the first ten
// annotations of a step.

import { relative, resolve } from 'node:path';

const MOST = 6000; // characters of one error
const KEPT = 60; // lines of what a file last wrote to stderr

const text = (s) => s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
const property = (s) => text(s).replaceAll(':', '%3A').replaceAll(',', '%2C');
const here = (file) => relative(process.cwd(), file).replaceAll('\\', '/');

export default async function* annotations(source) {
  const heard = new Map(); // file -> its last lines on stderr. (By full path: node gives it now one way, now the other.)
  for await (const { type, data } of source) {
    if (!process.env.GITHUB_ACTIONS) continue;
    if (type === 'test:stderr' && data.file) {
      const file = resolve(data.file);
      const lines = [...(heard.get(file) ?? []), ...data.message.split(/\r?\n/).filter(Boolean)];
      // (What a sanitizer says comes first and is long: it is kept whole.)
      const report = lines.findIndex((line) => /Sanitizer|runtime error:|Assertion|FATAL ERROR/.test(line));
      heard.set(file, report === -1 ? lines.slice(-KEPT) : lines.slice(report, report + 2 * KEPT));
    }
    if (type !== 'test:fail' || data.todo) continue;
    const error = data.details?.error;
    if (error?.failureType === 'subtestsFailed') continue; // what failed in it has said so itself
    const cause = error?.cause ?? error;
    let why = String(cause?.stack ?? cause?.message ?? cause);
    // The process of a whole file: how it ended, and what it said before.
    if (error?.exitCode !== undefined || error?.signal) {
      why = `the process of this file ended with ${error.signal ?? `exit code ${error.exitCode}`}\n${(heard.get(resolve(data.file)) ?? []).join('\n')}`;
    }
    why = why.split('\n').filter((line) => !/^\s+at .*\(node:internal/.test(line)).join('\n').slice(0, MOST);
    const where = data.file ? `file=${property(here(data.file))},line=${data.line ?? 1},` : '';
    const name = data.file && resolve(data.name) === resolve(data.file) ? here(data.file) : data.name;
    yield `::error ${where}title=${property(name)}::${text(why)}\n`;
  }
}
