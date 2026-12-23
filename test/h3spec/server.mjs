// The server h3spec is pointed at (test/run-h3spec.sh): HTTP/3 on PORT/udp
// (default 8443) with the fixture certificate. Every request is answered 200.
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const engine = require(path.join(here, '../../packages/engine'));
const port = Number(process.env.PORT || 8443);

const id = engine.serve(
  {
    onRequest(reqId) {
      engine.respond(reqId, 200, ['content-type', 'text/plain'], 'h3spec');
    },
    onAborted() {},
    onWritable() {},
  },
  {
    http3: true,
    ssl: {
      key_file_name: path.join(here, '../fixtures/tls/localhost.key'),
      cert_file_name: path.join(here, '../fixtures/tls/localhost.pem'),
    },
  }
);
engine.listen(id, '0.0.0.0', port);
console.log(`h3spec target: h3 on ${port}/udp (ngtcp2 ${engine.probe().quic.version})`);
