import fs from 'node:fs';
import crypto from 'node:crypto';
const [port, url, downloads, expected, filename, ignoreCertificate] = process.argv.slice(2);
if (!port || !url || !downloads || !expected || !filename) throw new Error('missing fixture argument');
const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const target = targets.find(item => item.type === 'page');
if (!target) throw new Error('isolated page missing');
const socket = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  socket.addEventListener('open', resolve, { once: true });
  socket.addEventListener('error', reject, { once: true });
});
let next = 0;
const pending = new Map();
socket.addEventListener('message', event => {
  const message = JSON.parse(event.data);
  const entry = pending.get(message.id);
  if (!entry) return;
  pending.delete(message.id);
  if (message.error) entry.reject(new Error(message.error.message));
  else entry.resolve(message.result || {});
});
function call(method, params = {}) {
  return new Promise((resolve, reject) => {
    const id = ++next;
    pending.set(id, {resolve, reject});
    socket.send(JSON.stringify({id, method, params}));
  });
}
if (ignoreCertificate === 'true') {
  // This CDP connection belongs to a disposable test profile and localhost
  // fixture only. No certificate is installed into the macOS trust store.
  await call('Security.enable');
  await call('Security.setIgnoreCertificateErrors', {ignore: true});
}
await call('Browser.setDownloadBehavior', {
  behavior: 'allow', downloadPath: downloads, eventsEnabled: true,
});
const start = performance.now();
const navigation = await call('Page.navigate', {url});
if (!navigation.isDownload) throw new Error(`download did not start: ${navigation.errorText || 'unknown'}`);
const file = `${downloads}/${filename}`;
const hash = path => crypto.createHash('sha256').update(fs.readFileSync(path)).digest('hex');
while (performance.now() - start < 45000) {
  if (fs.existsSync(file) && fs.statSync(file).size === 12582912) {
    if (hash(file) !== hash(expected)) throw new Error('download content mismatch');
    console.log(`complete_ms=${Math.round(performance.now() - start)} hash_match=yes`);
    socket.close();
    process.exit(0);
  }
  await new Promise(resolve => setTimeout(resolve, 100));
}
throw new Error('download did not complete');
