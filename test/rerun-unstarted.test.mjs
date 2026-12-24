// Which finished runs tools/rerun-unstarted.mjs starts again by itself. The
// jobs and what GitHub noted on them are those of real runs of this
// repository (December 2026). Needs no engine. Run with: node --test

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { MOST_ATTEMPTS, verdict } from '../tools/rerun-unstarted.mjs';

const NONE = 'The job was not acquired by Runner of type hosted even after multiple attempts';
const FAILED = 'Process completed with exit code 1.';
const PERSON = 'The run was canceled by @somebody.';
const job = (name, conclusion, ...errors) => ({ name, conclusion, errors });
const unstarted = (name) => job(name, 'cancelled', NONE);
const now = { attempt: 1, newest: true };

describe('jobs that never got a machine', () => {
  it('are run again when nothing else is wrong', () => {
    assert.equal(verdict(now, [unstarted('darwin (arm64)')]).again, true);
    assert.equal(verdict(now, [unstarted('darwin (arm64)'), unstarted('darwin (x64)')]).again, true);
    // The job that sums the others up fails with them, in a release under the gate's name.
    assert.equal(verdict(now, [unstarted('darwin'), job('ci-success', 'failure', FAILED)]).again, true);
    assert.equal(verdict(now, [unstarted('gate / darwin'), job('gate / ci-success', 'failure', FAILED)]).again, true);
  });

  it('are not, when a job failed beside them', () => {
    const r = verdict(now, [unstarted('darwin'), job('gate / conformance-windows', 'failure', FAILED, 'test timed out after 30000ms'), job('gate / ci-success', 'failure', FAILED)]);
    assert.equal(r.again, false);
    assert.match(r.why, /gate \/ conformance-windows/);
    assert.equal(verdict(now, [unstarted('smoke'), job('darwin', 'timed_out')]).again, false);
  });

  it('are not, when a person cancelled the run, or a newer one replaced it', () => {
    assert.equal(verdict(now, [unstarted('darwin'), job('pgo-linux', 'cancelled', PERSON, 'The operation was canceled.')]).again, false);
    assert.equal(verdict(now, [job('conformance-macos', 'cancelled', PERSON)]).again, false);
    assert.equal(verdict({ attempt: 1, newest: false }, [unstarted('darwin')]).again, false);
  });

  it('are not for ever', () => {
    assert.equal(verdict({ attempt: MOST_ATTEMPTS - 1, newest: true }, [unstarted('darwin')]).again, true);
    assert.equal(verdict({ attempt: MOST_ATTEMPTS, newest: true }, [unstarted('darwin')]).again, false);
  });

  it('and a run that failed of itself is left alone', () => {
    assert.equal(verdict(now, [job('darwin', 'failure', FAILED), job('ci-success', 'failure', FAILED)]).again, false);
    assert.equal(verdict(now, []).again, false);
  });
});
