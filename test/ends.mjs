// Loaded into every test file by tools/test-suites.mjs (node --import). A file
// has to end by itself once its tests are over: every server, connection and
// child process they made is gone by then. When one is left - by a test that
// failed half way, or by a handle the engine did not close - node waits for it
// for ever, and the whole run with it: a CI job then stands still for hours
// and names nothing. Here the file is ended, has failed, and says what it was.

import { after } from 'node:test';

// Far more than anything here takes to come to its end: a closed HTTP/3 server
// delivers its last answers for up to three seconds.
const GRACE_MS = 60000;

// Set in the process of a test file, and not in the runner's own.
if (process.env.NODE_TEST_CONTEXT) {
  after(() => {
    setTimeout(() => {
      const left = process.getActiveResourcesInfo().filter((type) => type !== 'PipeWrap'); // (its own output)
      console.error(`The tests of this file are over and it does not end (${GRACE_MS / 1000} s). Still active: ${left.join(', ') || 'nothing of node\'s, so something of the engine\'s'}.`);
      process.exit(1);
    }, GRACE_MS).unref();
  });
}
