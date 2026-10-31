import http2 from 'node:http2';
import fs from 'node:fs';

const [dir, filename] = process.argv.slice(2);
if (!dir || !filename) throw new Error('fixture directory and filename required');
const body = fs.readFileSync(`${dir}/expected.bin`);
const log = line => fs.appendFileSync(`${dir}/h2-requests.log`, `${line}\n`);
let nextSession = 0;
const server = http2.createSecureServer({
  key: fs.readFileSync(`${dir}/test-key.pem`),
  cert: fs.readFileSync(`${dir}/test-cert.pem`),
});
server.on('session', session => {
  session.fixtureId = ++nextSession;
  log(`session=${session.fixtureId}`);
});
server.on('stream', (stream, headers) => {
  if (headers[':method'] !== 'GET' || headers[':path'] !== '/fixture.bin') {
    stream.respond({':status': 404});
    stream.end();
    return;
  }
  const range = headers.range || '';
  let start = 0;
  let end = body.length - 1;
  if (range) {
    const parsed = /^bytes=(\d+)-(\d*)$/.exec(range);
    if (!parsed) { stream.respond({':status': 416}); stream.end(); return; }
    start = Number(parsed[1]);
    if (parsed[2]) end = Math.min(Number(parsed[2]), end);
    if (start > end || end >= body.length) { stream.respond({':status': 416}); stream.end(); return; }
  }
  log(`stream_session=${stream.session.fixtureId} range=${range || 'none'}`);
  const response = {
    ':status': range ? 206 : 200,
    'content-length': String(end - start + 1),
    'content-type': 'application/octet-stream',
    'content-disposition': `attachment; filename=${filename}`,
    'accept-ranges': 'bytes',
    'etag': '"smartlb-fixture-v1"',
    'cache-control': 'no-store',
  };
  if (range) response['content-range'] = `bytes ${start}-${end}/${body.length}`;
  stream.respond(response);
  let cursor = start;
  const send = () => {
    if (stream.destroyed || stream.closed) return;
    if (cursor > end) { stream.end(); return; }
    const next = Math.min(cursor + 16384, end + 1);
    const ready = stream.write(body.subarray(cursor, next));
    cursor = next;
    if (ready) setTimeout(send, 20);
    else stream.once('drain', () => setTimeout(send, 20));
  };
  send();
});
server.on('error', error => { console.error(error.message); process.exitCode = 1; });
server.listen(0, '127.0.0.1', () => console.log(server.address().port));
