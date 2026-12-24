#!/usr/bin/env node
// Runs the jobs of a workflow run again that never got a machine.
//
// GitHub cancels a job that has found no machine within fifteen minutes, and
// skips what needs it: a release stops although nothing is wrong with it.
// Since November 2026 that happens to Macs with Apple silicon every day, which
// GitHub has too few of (github.com/orgs/community/discussions/211885).
// .github/workflows/retry.yml calls this at the end of every run.
//
// A run is started again only when that is all that is wrong with it. One in
// which something else failed is left for somebody to look at; so is one that
// a person cancelled, and one that a newer push has replaced (starting it
// again would cancel the newer one, ci.yml's `concurrency`).
//
//   node tools/rerun-unstarted.mjs <run id> [--dry-run] [--attempt N]
//       --dry-run    say what would be done, and do nothing
//       --attempt N  judge that attempt of the run, not the last (dry run only)
//
// Uses `gh`, with a token that may read checks and write actions.

import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

// Each takes a quarter of an hour when there is no machine; GitHub allows 50.
export const MOST_ATTEMPTS = 40;

const NO_MACHINE = /was not acquired by Runner/;
// The job that only says whether the others passed.
const SUMS_UP = /(^|\/ )ci-success$/;

/** What to do about a finished run. `jobs`: those of its last attempt that
 *  neither passed nor were skipped, each with the errors GitHub noted on it. */
export function verdict({ attempt, newest }, jobs) {
  const stopped = jobs.filter((job) => !SUMS_UP.test(job.name));
  const unstarted = stopped.filter((job) => job.conclusion === 'cancelled' && job.errors.some((e) => NO_MACHINE.test(e)));
  const others = stopped.filter((job) => !unstarted.includes(job));
  const names = (list) => list.map((job) => job.name).join(', ');
  if (unstarted.length === 0) return { again: false, why: 'no job was without a machine' };
  if (others.length > 0) return { again: false, why: `not only for want of a machine: ${names(others)}` };
  if (!newest) return { again: false, why: 'a newer run has taken its place' };
  if (attempt >= MOST_ATTEMPTS) return { again: false, why: `still no machine after ${attempt} attempts: ${names(unstarted)}` };
  return { again: true, why: `no machine for: ${names(unstarted)}` };
}

// GitHub answers a call in a hundred or so with a 502.
function gh(args) {
  for (let left = 5; ; left--) {
    try {
      const out = execFileSync('gh', ['api', ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024 });
      return out ? JSON.parse(out) : null;
    } catch (err) {
      const said = String(err.stderr || err.message).trim();
      if (left === 0 || !/HTTP 5\d\d|timeout|connection|EOF/i.test(said)) throw new Error(`gh api ${args.join(' ')}: ${said}`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000);
    }
  }
}

function main(argv) {
  const dry = argv.includes('--dry-run');
  const at = argv.indexOf('--attempt');
  const asked = at === -1 ? null : Number(argv[at + 1]);
  const id = argv[0];
  if (!/^\d+$/.test(id ?? '') || (asked !== null && !(dry && asked >= 1))) {
    console.error('usage: node tools/rerun-unstarted.mjs <run id> [--dry-run [--attempt N]]');
    process.exit(2);
  }
  const repo = `repos/${process.env.GITHUB_REPOSITORY ?? '{owner}/{repo}'}`;
  const run = gh([`${repo}/actions/runs/${id}`]);
  if (!asked && run.status !== 'completed') return console.log(`run ${id} is ${run.status}: somebody has started it again`);
  const attempt = asked ?? run.run_attempt;

  const jobs = [];
  for (let page = 1; ; page++) {
    const got = gh([`${repo}/actions/runs/${id}/attempts/${attempt}/jobs?per_page=100&page=${page}`]);
    jobs.push(...got.jobs);
    if (got.jobs.length === 0 || jobs.length >= got.total_count) break;
  }
  const stopped = jobs
    .filter((job) => job.conclusion !== 'success' && job.conclusion !== 'skipped')
    .map((job) => ({
      name: job.name,
      conclusion: job.conclusion,
      errors: gh([`${repo}/check-runs/${job.id}/annotations?per_page=100`]).filter((a) => a.annotation_level === 'failure').map((a) => a.message),
    }));

  const branch = run.head_branch ? `&branch=${encodeURIComponent(run.head_branch)}` : '';
  const latest = gh([`${repo}/actions/workflows/${run.workflow_id}/runs?event=${run.event}${branch}&per_page=1`]).workflow_runs[0];
  const { again, why } = verdict({ attempt, newest: !latest || latest.id === run.id }, stopped);
  console.log(`${run.name}, run ${id}, attempt ${attempt}: ${again ? 'its failed jobs are run again' : 'left as it is'} (${why})`);
  if (again && !dry) gh(['--method', 'POST', `${repo}/actions/runs/${id}/rerun-failed-jobs`]);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) main(process.argv.slice(2));
