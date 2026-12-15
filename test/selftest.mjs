// End-to-end self-test against a throwaway archive: real libsodium sealing in the server's wire
// format, served from a local HTTP server, read back through the built bridge — once via --check
// and once as an MCP client over stdio. No network, no credentials, no TG Cerber account needed.
import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const sodium = createRequire(import.meta.url)('libsodium-wrappers-sumo');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENTRY = path.join(ROOT, 'dist', 'index.js');
const PASSWORD = 'selftest-password-123456';
const TOKEN = 'selftest-token';
// The suite runs twice. The first run serves every link inside the bundle, as a server older than the
// links endpoint does. It then starts itself again with --ondemand, where the bundle carries no object
// links and the bridge has to ask for them.
const ONDEMAND = process.argv.includes('--ondemand');
console.log(ONDEMAND ? '--- server that hands out links on demand ---' : '--- server that puts every link in the bundle ---');

await sodium.ready;
const B64 = sodium.base64_variants.ORIGINAL;
const b64 = bytes => sodium.to_base64(bytes, B64);

const keypair = sodium.crypto_box_keypair();
const params = {
  ops: sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
  mem: sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
  alg: sodium.crypto_pwhash_ALG_ARGON2ID13,
};
const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
const wrapKey = sodium.crypto_pwhash(sodium.crypto_secretbox_KEYBYTES, PASSWORD, salt, params.ops, params.mem, params.alg);
const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
const wrapped = {
  v: 1,
  salt: b64(salt),
  ...params,
  nonce: b64(nonce),
  ct: b64(sodium.crypto_secretbox_easy(keypair.privateKey, nonce, wrapKey)),
};
const seal = value => ({ sealedB64: b64(sodium.crypto_box_seal(sodium.from_string(JSON.stringify(value)), keypair.publicKey)) });

const PNG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
const messages = [
  { chatId: 42, chatTitle: 'David Klein', chatType: 'user', msgId: 1, date: '2026-09-01T14:02:00Z', type: 'text', text: 'Could you send the final version of the contract by Friday?', sender: 'David Klein', senderId: 7, legacy: true },
  { chatId: 42, chatTitle: 'David Klein', chatType: 'user', msgId: 2, date: '2026-09-01T14:07:00Z', type: 'text', text: 'Sending it by end of day.', sender: 'Alex Kade', senderId: 1, legacy: true },
  { chatId: 42, chatTitle: 'David Klein', chatType: 'user', msgId: 2, date: '2026-09-01T14:07:00Z', type: 'text', text: 'Sending it tomorrow, sorry.', sender: 'Alex Kade', senderId: 1, editDate: '2026-09-01T14:09:00Z', capturedAt: '2026-09-01T14:09:05Z' },
  { chatId: 99, chatTitle: 'Partners chat', chatType: 'group', msgId: 3, date: '2026-09-02T09:00:00Z', type: 'text', text: 'Quarterly numbers attached.', sender: 'Nina', senderId: 9 },
  { chatId: 99, chatTitle: 'Partners chat', chatType: 'group', msgId: 4, date: '2026-09-02T09:01:00Z', type: 'photo', text: 'the chart', sender: 'Nina', senderId: 9, media: { mediaType: 'photo', mimeType: 'image/png', bytes: PNG } },
  { chatId: 99, chatTitle: 'Partners chat', chatType: 'group', msgId: 5, date: '2026-09-02T09:02:00Z', type: 'document', text: '', sender: 'Nina', senderId: 9, media: { mediaType: 'document', fileName: 'q3.txt', mimeType: 'text/plain', bytes: sodium.from_string('Revenue grew 12 percent in Q3.') }, documentText: 'Revenue grew 12 percent in Q3.' },
  { chatId: -100, chatTitle: 'Team forum', chatType: 'chat', msgId: 10, date: '2026-08-01T09:00:00Z', type: 'service', text: 'Nina created the topic "Design"', sender: 'Nina', senderId: 9, action: 'topic_created', actionTitle: 'Design', event: { kind: 'topic_created', title: 'Design' } },
  { chatId: -100, chatTitle: 'Team forum', chatType: 'chat', msgId: 11, date: '2026-08-01T09:01:00Z', type: 'text', text: 'old design note', sender: 'Nina', senderId: 9 },
  { chatId: -100, chatTitle: 'Team forum', chatType: 'chat', msgId: 12, date: '2026-08-01T09:02:00Z', type: 'text', text: 'old note nobody placed', sender: 'Nina', senderId: 9 },
  { chatId: -100, chatTitle: 'Team forum', chatType: 'chat', msgId: 20, date: '2026-08-02T09:00:00Z', type: 'text', text: 'new design note', sender: 'Nina', senderId: 9, topicId: 10 },
];
const objects = {};
const entries = messages.map((m, i) => {
  const msgKey = `org/o/emp/e/msg/${i + 1}.json`;
  const { legacy, media, ...record } = m;
  let mediaKey = null;
  if (media) {
    const { bytes, ...facts } = media;
    Object.assign(record, facts);
    mediaKey = `org/o/emp/e/media/${i + 1}.json`;
    objects[mediaKey] = { v: 1, kind: 'media', envelope: sealMedia(bytes, mediaKey) };
    record.mediaKey = mediaKey;
    record.mediaBytes = bytes.length;
    record.mediaSaved = true;
  }
  objects[msgKey] = seal(record);
  const entry = { msgKey, mediaKey, type: m.type, chatTitle: m.chatTitle, chatId: m.chatId, chatType: m.chatType, date: m.date, msgId: m.msgId };
  if (!legacy) Object.assign(entry, { text: m.text, sender: m.sender, mediaType: media?.mediaType ?? null, fileName: media?.fileName ?? null, editDate: m.editDate ?? null, more: Boolean(m.documentText) });
  if (m.topicId !== undefined) entry.topicId = m.topicId;
  return entry;
});
// A group's member list as the sweep seals it (2026-09-15), and a readable service row after it.
const membersKey = 'org/o/emp/e/members/1.json';
objects[membersKey] = seal({
  type: 'members',
  chatId: 99,
  chatTitle: 'Partners chat',
  chatType: 'group',
  capturedAt: '2026-09-02T10:00:00Z',
  total: 3,
  truncated: false,
  members: [
    { id: 9, name: 'Nina', username: 'nina', role: 'owner', joinedAt: null },
    { id: 1, name: 'Alex Kade', username: null, role: 'member', joinedAt: '2026-09-01T09:00:00Z', invitedBy: { id: 9, name: 'Nina', username: 'nina' } },
    { id: 12, name: 'Quiet Quentin', username: null, role: 'member', joinedAt: '2026-09-01T09:00:00Z' },
  ],
});
entries.push({ msgKey: membersKey, mediaKey: null, type: 'members', chatTitle: 'Partners chat', chatId: 99, chatType: 'group', date: '2026-09-02T10:00:00Z', msgId: null, members: 3 });
const leftKey = 'org/o/emp/e/msg/left.json';
objects[leftKey] = seal({
  chatId: 99, chatTitle: 'Partners chat', chatType: 'group', msgId: 6, date: '2026-09-02T11:00:00Z', type: 'service',
  text: 'Quiet Quentin left the group', sender: 'Quiet Quentin', senderId: 12,
  event: { kind: 'member_left', action: 'user_left', by: 'Quiet Quentin', byId: 12, members: [{ id: 12, name: 'Quiet Quentin', username: null }] },
});
entries.push({ msgKey: leftKey, mediaKey: null, type: 'service', chatTitle: 'Partners chat', chatId: 99, chatType: 'group', date: '2026-09-02T11:00:00Z', msgId: 6, text: 'Quiet Quentin left the group', sender: 'Quiet Quentin' });

// A message the index lists but whose sealed record the server left out of the bundle, as it does past the
// newest objects of a large account: it must come back from the index, not vanish.
entries.push({ msgKey: 'org/o/emp/e/msg/gap.json', mediaKey: null, type: 'text', chatTitle: 'Old ledger', chatId: 55, chatType: 'user', date: '2026-08-01T08:00:00Z', msgId: 70, text: 'Ledger closed for July.', sender: 'Nina', senderId: 9, mediaType: null, fileName: null, editDate: null, more: false });
const manifestKey = 'org/o/emp/e/manifests/0.json';
objects[manifestKey] = seal({
  v: 1,
  seq: 0,
  objects: entries,
  counts: { messages: messages.length, media: 2 },
  chats: { '99': { title: 'Partners chat', type: 'chat', folders: ['Partners'], archived: false, at: '2026-09-10T00:00:00Z' } },
});

function sealMedia(plaintext, objectId) {
  const fileKey = sodium.crypto_secretstream_xchacha20poly1305_keygen();
  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(fileKey);
  const chunk = sodium.crypto_secretstream_xchacha20poly1305_push(state, plaintext, sodium.from_string(objectId), sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL);
  return { v: 1, sealedFileKey: b64(sodium.crypto_box_seal(fileKey, keypair.publicKey)), header: b64(header), chunks: [b64(chunk)] };
}

// A second archive for the on-demand run, large enough that one link request per record would show:
// 1200 messages the index carries no text for, so a search has to open each record, and 700 tombstones,
// which are opened while the account loads. A short second chat is left untouched for the failure test.
const big = {};
const bigEntries = [];
const bigManifestKey = 'org/o/emp/big/manifests/0.json';
if (ONDEMAND) {
  for (let i = 1; i <= 1200; i++) {
    const msgKey = `org/o/emp/big/msg/${i}.json`;
    const date = new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString();
    big[msgKey] = seal({ chatId: 7, chatTitle: 'Long thread', chatType: 'user', msgId: i, date, type: 'text', text: i % 100 === 0 ? `needle ${i}` : `hay ${i}`, sender: 'Nina', senderId: 9 });
    bigEntries.push({ msgKey, mediaKey: null, type: 'text', chatTitle: 'Long thread', chatId: 7, chatType: 'user', date, msgId: i });
  }
  for (let i = 1; i <= 700; i++) {
    const msgKey = `org/o/emp/big/del/${i}.json`;
    big[msgKey] = seal({ type: 'deletion', chatId: 7, msgIds: [i], deletedAt: '2026-02-01T00:00:00Z' });
    bigEntries.push({ msgKey, mediaKey: null, type: 'deletion', chatTitle: 'Long thread', chatId: 7, chatType: 'user', date: '2026-02-01T00:00:00Z', msgId: null });
  }
  for (let i = 1; i <= 3; i++) {
    const msgKey = `org/o/emp/big/short/${i}.json`;
    const date = `2026-03-01T00:00:0${i}Z`;
    big[msgKey] = seal({ chatId: 8, chatTitle: 'Short thread', chatType: 'user', msgId: i, date, type: 'text', text: `short ${i}`, sender: 'Nina', senderId: 9 });
    bigEntries.push({ msgKey, mediaKey: null, type: 'text', chatTitle: 'Short thread', chatId: 8, chatType: 'user', date, msgId: i, text: `short ${i}`, sender: 'Nina', mediaType: null, fileName: null, editDate: null, more: false });
  }
  big[bigManifestKey] = seal({ v: 1, seq: 0, objects: bigEntries, counts: { messages: 1203, media: 0 }, chats: {} });
}

let bundleFetches = 0;
let bundleFetchesOnDemand = 0;
let failLinks = 0;
let badLinks = 0;
const withheld = new Set();
let refusedLinks = 0;
const linkRequests = [];
const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const json = value => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(value));
  };
  const urlFor = key => `http://127.0.0.1:${server.address().port}/obj/${encodeURIComponent(key)}`;
  if (url.pathname === '/links' || url.pathname === '/big/links') {
    let body = '';
    req.on('data', chunk => (body += chunk));
    req.on('end', () => {
      const { employeeId, keys } = JSON.parse(body || '{}');
      if (req.method !== 'POST' || req.headers.authorization !== `Bearer ${TOKEN}` || !Array.isArray(keys) || keys.length < 1 || keys.length > 500) {
        refusedLinks += 1;
        res.writeHead(400, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ message: 'a link request carries 1 to 500 keys' }));
      }
      if (failLinks > 0) {
        failLinks -= 1;
        res.writeHead(403, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ message: 'refused once' }));
      }
      if (badLinks > 0) {
        badLinks -= 1;
        return json({ links: Object.fromEntries(keys.map(k => [k, null])) });
      }
      linkRequests.push(keys.length);
      const store = url.pathname === '/links' ? objects : big;
      json({ links: Object.fromEntries(keys.filter(k => store[k] && !withheld.has(k) && k.startsWith(`org/o/emp/${employeeId}/`)).map(k => [k, urlFor(k)])) });
    });
    return;
  }
  if (ONDEMAND && (url.pathname === '/big/archive' || url.pathname === '/big/list')) {
    return json({
      v: 2,
      organization: { orgId: 'selftest', name: 'Self Test' },
      key: { publicKeyB64: b64(keypair.publicKey), wrappedPrivateKey: wrapped },
      accounts: [{ employeeId: 'big', name: 'Big Account', phoneNumber: '+10000000001', manifests: [urlFor(bigManifestKey)] }],
      links: 'ondemand',
    });
  }
  if (url.pathname === '/archive' || url.pathname === '/list') {
    bundleFetches += 1;
    if (url.searchParams.get('objects') === 'ondemand' && url.searchParams.get('probe') === '1') bundleFetchesOnDemand += 1;
    if (req.headers.authorization !== `Bearer ${TOKEN}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ message: 'bad token' }));
    }
    return json({
      v: 2,
      organization: { orgId: 'selftest', name: 'Self Test' },
      key: { publicKeyB64: b64(keypair.publicKey), wrappedPrivateKey: wrapped },
      ...(ONDEMAND ? { links: 'ondemand' } : {}),
      accounts: [
        {
          employeeId: 'e',
          name: 'Alex Kade',
          phoneNumber: '+10000000000',
          manifests: [urlFor(manifestKey)],
          ...(ONDEMAND ? {} : { objects: Object.fromEntries(Object.keys(objects).filter(k => k !== manifestKey).map(k => [k, urlFor(k)])) }),
          coverage: { '42': { complete: true }, '99': { complete: false } },
          telegramUserId: '7',
          forums: { '-100': { backfilled: false, topicsKey: null, topicIds: { '10': [11, 9] } } },
          chatState: {
            '99': { at: '2026-09-16T10:00:00.000Z', ttl: 86400, unread: 0, policy: 'textOnly', policyFrom: 'auto' },
            '42': { at: '2026-09-16T10:00:00.000Z', ttl: 0, unread: 2, mentions: 1, lastReadIn: 1, lastReadOut: 2 },
          },
          archive: { status: 'idle', messages: 5, media: 2, bytes: 40, lastBackupAt: null, updatedAt: '2026-09-02T09:02:00Z', liveArchive: true },
        },
      ],
    });
  }
  if (url.pathname.startsWith('/obj/')) {
    const key = decodeURIComponent(url.pathname.slice(5));
    const sealed = objects[key] ?? big[key];
    if (!sealed) {
      res.writeHead(404);
      return res.end();
    }
    return json(sealed);
  }
  res.writeHead(404);
  res.end();
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const env = {
  TGCERBER_ARCHIVE_URL: `http://127.0.0.1:${server.address().port}/archive?probe=1`,
  TGCERBER_TOKEN: TOKEN,
  TGCERBER_VAULT_PASSWORD: PASSWORD,
};

function run(args, extraEnv, stdinMessages) {
  return new Promise(resolve => {
    const child = spawn(process.execPath, [ENTRY, ...args], { env: { ...process.env, ...env, ...extraEnv } });
    let out = '';
    let err = '';
    child.stdout.on('data', chunk => (out += chunk));
    child.stderr.on('data', chunk => (err += chunk));
    child.on('close', code => resolve({ code, out, err }));
    if (stdinMessages) {
      for (const message of stdinMessages) child.stdin.write(`${JSON.stringify(message)}\n`);
      setTimeout(() => child.kill(), 5000);
    }
  });
}

let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ` — ${detail}`}`);
  if (!ok) failures += 1;
};

const good = await run(['--check']);
check('--check reads the archive', good.code === 0 && /1 readable account/.test(good.err), good.err.trim());
// The bundle line is written before any account is loaded, so it comes ahead of the account's own line.
check('--check reports the bundle before the accounts load', /asking the server for the archive list[^]*bundle received: Self Test, 1 account\(s\)[^]*Alex Kade: \d+ archive entries ready/.test(good.err), good.err.trim());

const wrongPassword = await run(['--check'], { TGCERBER_VAULT_PASSWORD: 'not-it' });
check('wrong password is refused', wrongPassword.code === 1 && /wrong archive password/.test(wrongPassword.err), wrongPassword.err.trim());

const badToken = await run(['--check'], { TGCERBER_TOKEN: 'bad' });
check('bad token is refused', badToken.code === 1 && /HTTP 401/.test(badToken.err), badToken.err.trim());

// Every Claude session starts its own bridge: one that is never asked anything must not download the archive.
const fetchesBeforeIdle = bundleFetches;
const idle = await run([], {}, [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'selftest', version: '0' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
  { jsonrpc: '2.0', id: 2, method: 'tools/list' },
]);
check('a bridge that is only listed never downloads the archive', bundleFetches === fetchesBeforeIdle && /tools/.test(idle.out), `${bundleFetches - fetchesBeforeIdle} fetches`);

// A bridge that was used and then left alone gives the archive back, and the next call opens it again.
const fetchesBeforeIdleRelease = bundleFetches;
const released = await new Promise(resolve => {
  const child = spawn(process.execPath, [ENTRY], { env: { ...process.env, ...env, TGCERBER_IDLE_SECONDS: '1' } });
  let out = '';
  let err = '';
  const send = message => child.stdin.write(`${JSON.stringify(message)}\n`);
  child.stdout.on('data', chunk => (out += chunk));
  child.stderr.on('data', chunk => (err += chunk));
  child.on('close', () => resolve({ out, err }));
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'selftest', version: '0' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'list_accounts', arguments: {} } });
  setTimeout(() => send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'list_accounts', arguments: {} } }), 4000);
  setTimeout(() => child.kill(), 7000);
});
check(
  'an idle bridge releases the archive and opens it again on the next call',
  /archive released from memory/.test(released.err) && bundleFetches - fetchesBeforeIdleRelease === 2 && (released.out.match(/"id":3/g) ?? []).length === 1,
  `${bundleFetches - fetchesBeforeIdleRelease} fetches; ${released.err.trim()}`,
);

const session = await run([], {}, [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'selftest', version: '0' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
  { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'search_messages', arguments: { query: 'contract' } } },
  { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'list_chats', arguments: {} } },
  { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'Alex Kade', chat: 'david', limit: 10 } } },
  { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'alex', chat: 'david', limit: 10 } } },
  { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'get_message_history', arguments: { account: 'e', chat: '42', msgId: 2 } } },
  { jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'get_media', arguments: { account: 'e', chat: '99', msgId: 4 } } },
  { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'search_messages', arguments: { query: '12 percent' } } },
  { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'list_folders', arguments: {} } },
  { jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: 'david', limit: 0 } } },
  { jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'list_accounts', arguments: {} } },
  { jsonrpc: '2.0', id: 13, method: 'tools/call', params: { name: 'list_chat_members', arguments: { account: 'e', chat: '99' } } },
  { jsonrpc: '2.0', id: 14, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: '99', limit: 10, includeService: true } } },
  { jsonrpc: '2.0', id: 15, method: 'tools/call', params: { name: 'list_chat_members', arguments: { account: 'e', chat: '42' } } },
  { jsonrpc: '2.0', id: 16, method: 'tools/call', params: { name: 'list_chats', arguments: { unreadOnly: true } } },
  { jsonrpc: '2.0', id: 17, method: 'tools/call', params: { name: 'list_accounts', arguments: {} } },
  { jsonrpc: '2.0', id: 18, method: 'tools/call', params: { name: 'list_topics', arguments: { account: 'e', chat: '-100' } } },
  { jsonrpc: '2.0', id: 19, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: '-100', limit: 10 } } },
  { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: '-100', limit: 10, topic: 10 } } },
  { jsonrpc: '2.0', id: 21, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: '-100', limit: 10, topic: 0 } } },
  { jsonrpc: '2.0', id: 22, method: 'tools/call', params: { name: 'list_topics', arguments: { account: 'e', chat: '42' } } },
  { jsonrpc: '2.0', id: 23, method: 'tools/call', params: { name: 'search_messages', arguments: { query: 'note', topic: 10 } } },
  { jsonrpc: '2.0', id: 24, method: 'tools/call', params: { name: 'search_messages', arguments: { query: 'note', chat: '-100', topic: 10 } } },
  { jsonrpc: '2.0', id: 25, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: 'david', limit: 1 } } },
  { jsonrpc: '2.0', id: 26, method: 'tools/call', params: { name: 'get_chat_messages', arguments: { account: 'e', chat: '55', limit: 10 } } },
  { jsonrpc: '2.0', id: 27, method: 'tools/call', params: { name: 'get_message_history', arguments: { account: 'e', chat: '55', msgId: 70 } } },
  { jsonrpc: '2.0', id: 28, method: 'tools/call', params: { name: 'search_messages', arguments: { query: 'ledger closed' } } },
]);
const replies = Object.fromEntries(
  session.out
    .split('\n')
    .filter(Boolean)
    .map(line => {
      try {
        return JSON.parse(line);
      } catch {
        return null;
      }
    })
    .filter(reply => reply && reply.id != null)
    .map(reply => [reply.id, reply]),
);
const payload = id => JSON.parse(replies[id]?.result?.content?.[0]?.text ?? 'null');

check('initialize is answered', Boolean(replies[1]?.result?.serverInfo), JSON.stringify(replies[1]));
check('nine tools are listed', replies[2]?.result?.tools?.length === 9 && replies[2].result.tools.some(t => t.name === 'list_topics'), JSON.stringify(replies[2]?.result?.tools?.map(t => t.name)));
const search = payload(3);
check('search finds the contract message and says what it scanned', search?.hits?.length === 1 && /contract/.test(search.hits[0].text) && search.hits[0].matchedIn === 'text' && search.scanned === 9 && search.partial === false, JSON.stringify(search));
const chats = payload(4);
check('chats are listed newest first, with folders, completeness and member counts', Array.isArray(chats) && chats.length === 4 && chats[0].title === 'Partners chat' && chats[0].folders[0] === 'Partners' && chats[0].historyComplete === false && chats[1].historyComplete === true && chats[0].members === 3 && chats[0].messages === 3 && chats[1].members === null, JSON.stringify(chats));
const thread = payload(5)?.messages;
check('a chat is read in order, with edits folded', Array.isArray(thread) && thread.length === 2 && thread[0].msgId === 1 && thread[1].msgId === 2 && thread[1].edits === 1 && /tomorrow/.test(thread[1].text), JSON.stringify(thread));
check('an account fragment is refused', replies[6]?.result?.isError === true && /No account matching "alex"/.test(replies[6]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[6]?.result));
const history = payload(7);
check('message history returns the earlier version', history?.versions?.length === 1 && /end of day/.test(history.versions[0].text) && /tomorrow/.test(history.current.text), JSON.stringify(history));
const media = replies[8]?.result?.content ?? [];
check('a photo comes back as an image', media.length === 2 && media[1].type === 'image' && media[1].mimeType === 'image/png' && media[1].data === Buffer.from(PNG).toString('base64'), JSON.stringify(media.map(c => c.type)));
const doc = payload(9);
check('search reaches into a document', doc?.hits?.length === 1 && doc.hits[0].matchedIn === 'document' && doc.hits[0].media?.fileName === 'q3.txt', JSON.stringify(doc));
const folders = payload(10);
check('folders are listed', Array.isArray(folders) && folders.length === 1 && folders[0].folder === 'Partners' && folders[0].chats === 1, JSON.stringify(folders));
check('limit 0 is refused by the schema', replies[11]?.error?.code === -32602 || replies[11]?.result?.isError === true, JSON.stringify(replies[11]));
const accounts = payload(12);
// On demand the server signs whatever it holds, so the bridge has nothing to count as left out of the bundle,
// and the list carries no links whose number could be reported as objects.
check('accounts carry the archive state', accounts?.[0]?.archive?.messages === 9 && accounts[0].notInBundle === (ONDEMAND ? 0 : 1) && 'objects' in accounts[0] === !ONDEMAND && accounts[0].loading === undefined && accounts[0].archive.liveArchive === true, JSON.stringify(accounts));
const members = payload(13);
check(
  'a group lists its members, the silent one included, and applies the leave seen after the snapshot',
  members?.capturedAt === '2026-09-02T10:00:00Z' &&
    members.members.map(m => `${m.name}:${m.role}`).join(',') === 'Nina:owner,Alex Kade:member' &&
    members.members[1].invitedBy?.name === 'Nina' &&
    members.former.length === 1 &&
    members.former[0].name === 'Quiet Quentin' &&
    members.former[0].how === 'left' &&
    members.former[0].leftAt === '2026-09-02T11:00:00Z' &&
    members.changesSince.length === 1 &&
    members.note === undefined,
  JSON.stringify(members),
);
const withService = payload(14)?.messages;
check(
  'service rows carry the sentence and the event, and the snapshot is not a message',
  Array.isArray(withService) && withService.length === 4 && withService[3].type === 'service' && withService[3].text === 'Quiet Quentin left the group' && withService[3].event?.kind === 'member_left',
  JSON.stringify(withService?.map(m => [m.msgId, m.type, m.text])),
);
check('a private chat has no member list', replies[15]?.result?.isError === true && /private chat/.test(replies[15]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[15]?.result));

// Every bundle request, the refused ones included, went out with the parameter and with the query the URL was configured with.
check('the bundle is asked for links on demand and the configured query is kept', bundleFetches > 0 && bundleFetchesOnDemand === bundleFetches, `${bundleFetchesOnDemand} of ${bundleFetches}`);
if (!ONDEMAND) {
  // The bundle carried every link, so nothing was left to ask for.
  check('a server that puts links in the bundle is not asked for more', linkRequests.length === 0 && refusedLinks === 0, JSON.stringify(linkRequests));
  const otherPath = await run(['--check'], { TGCERBER_ARCHIVE_URL: `http://127.0.0.1:${server.address().port}/list?probe=1` });
  // With every link in the bundle the bridge never derives the address for link requests, so the path is free.
  check('an archive URL that does not end in /archive works with a server that puts links in the bundle', otherPath.code === 0 && /1 readable account/.test(otherPath.err), otherPath.err.trim());
} else {
  // The bundle carried no object links, so every record read above came through the links endpoint.
  check('records are read through link requests', linkRequests.length > 0 && refusedLinks === 0, JSON.stringify(linkRequests));

  const { openVault } = await import(pathToFileURL(path.join(ROOT, 'dist', 'open.js')).href);
  const origin = `http://127.0.0.1:${server.address().port}`;
  const vault = await openVault({ archiveUrl: `${origin}/big/archive`, token: TOKEN, password: PASSWORD, refreshMs: 3_600_000, idleMs: 0 });
  linkRequests.length = 0;
  failLinks = 1;
  await vault.warmUp();
  const unloaded = (await vault.listAccounts({ waitMs: 0 }))[0];
  // The first request for tombstone links was refused. A load that went on without them would show deleted messages as present.
  check(
    'an account whose tombstone links were refused is not loaded and says why',
    /did not hand out links to the messages \(HTTP 403/.test(unloaded?.loadError ?? '') && unloaded.loading === undefined && unloaded.chats === null && failLinks === 0,
    JSON.stringify(unloaded),
  );
  // Listing the accounts started the next attempt, and the server answers link requests again.
  await vault.warmUp();
  const longThread = (await vault.listChats('big')).find(c => c.chat === '7');
  check('the next attempt loads it with every tombstone applied', longThread?.deleted === 700 && (await vault.listAccounts({ waitMs: 0 }))[0].loadError === undefined, JSON.stringify(longThread));
  // 700 tombstones are asked for 500 keys at a time. The refused request is not in this count.
  check('loading an account asks for tombstone links in batches', linkRequests.length === 2, JSON.stringify(linkRequests));

  failLinks = 1;
  const refusedPage = await vault.getMessages('big', '7', { limit: 500 }).catch(error => error);
  // The index holds no text for this chat, so without links there is nothing truthful to return.
  check('a page the index has no text for fails while links are refused', refusedPage instanceof Error && /did not hand out links to the messages \(HTTP 403/.test(refusedPage.message), String(refusedPage?.message ?? JSON.stringify(refusedPage)));
  failLinks = 1;
  const indexPage = await vault.getMessages('big', '8', { limit: 10 });
  // The index holds the text of the short chat, so the page is served from it and marked.
  check('a page the index has the text for is served from the index meanwhile', indexPage.count === 3 && indexPage.messages.every(m => m.fromIndex === true) && failLinks === 0, JSON.stringify(indexPage.messages));
  const page = await vault.getMessages('big', '7', { limit: 500 });
  // The page is the newest 500 messages, and the tombstones cover only messages 1 to 700.
  check('a page of 500 opens from sealed records with one link request', page.count === 500 && page.messages.every(m => !m.fromIndex && !m.deletedAt) && linkRequests.length === 3, `${page.count} messages, ${JSON.stringify(linkRequests)}`);
  failLinks = 1;
  const cut = await vault.search('needle', { limit: 200 });
  // The page above left the newest 500 records open. The request for the next 500 links is refused, so the search
  // has read 500 records and the 3 index entries of the short chat, and 5 of those 500 carry the word.
  check('a search stops at a refused link request and says it is partial', cut.partial === true && cut.scanned === 503 && cut.hits.length === 5, JSON.stringify({ hits: cut.hits.length, scanned: cut.scanned, partial: cut.partial }));
  const found = await vault.search('needle', { limit: 200 });
  // Every hundredth message carries the word, and those up to 700 have a tombstone.
  check(
    'a search that opens every record finds them all and knows which are deleted',
    found.hits.length === 12 && found.scanned === 1203 && found.partial === false && found.hits.filter(h => h.deletedAt).length === 7,
    JSON.stringify({ hits: found.hits.length, scanned: found.scanned, partial: found.partial }),
  );
  // 1900 records were opened in all. One request per record would be 1900 requests, and 32 at a time about 60.
  check(
    'the number of link requests is bounded by batches of 500',
    linkRequests.length >= 4 && linkRequests.length <= 6 && linkRequests.every(n => n <= 500) && refusedLinks === 0,
    JSON.stringify(linkRequests),
  );
  const oversized = await fetch(`${origin}/big/links`, {
    method: 'POST',
    headers: { authorization: `Bearer ${TOKEN}`, 'content-type': 'application/json' },
    body: JSON.stringify({ employeeId: 'big', keys: Object.keys(big).slice(0, 501) }),
  });
  // The test server enforces the limit, so a bridge that sent a larger batch would have failed the checks above.
  check('a link request over 500 keys is refused', oversized.status === 400 && refusedLinks === 1, `HTTP ${oversized.status}`);

  failLinks = 1;
  const failed = await vault.getMessageHistory('big', '8', 2).catch(error => error);
  // Nothing in the short chat was opened before, so the record needs a link, and the server refuses that one request.
  check('a failed link request fails the call', failed instanceof Error && /did not hand out links to the messages \(HTTP 403/.test(failed.message) && failLinks === 0, String(failed?.message ?? JSON.stringify(failed)));
  const recovered = await vault.getMessageHistory('big', '8', 2).catch(error => error);
  // The failure was not kept as an answer about the record, so the same call asks for the link again.
  check('the next call asks again and reads the record', recovered?.current?.text === 'short 2', String(recovered?.message ?? JSON.stringify(recovered)));

  linkRequests.length = 0;
  await Promise.all([vault.getMessageHistory('big', '8', 1), vault.getMessageHistory('big', '8', 3)]);
  // Both calls reach their record in the same turn of the event loop, before the pending link request is sent.
  check('two lookups made together share one link request', JSON.stringify(linkRequests) === '[2]', JSON.stringify(linkRequests));

  const otherPath = await run(['--check'], { TGCERBER_ARCHIVE_URL: `${origin}/big/list` });
  // On demand the address for link requests is derived from the archive URL, and this one gives nothing to derive it from.
  check(
    'on demand, an archive URL that does not end in /archive is refused as soon as the list has arrived',
    otherPath.code === 1 && /TGCERBER_ARCHIVE_URL does not end in \/archive/.test(otherPath.err) && !/Try again|bundle received/.test(otherPath.err),
    otherPath.err.trim(),
  );

  for (const name of ['del/1', 'msg/100', 'msg/1150']) withheld.add(`org/o/emp/big/${name}.json`);
  const holed = await openVault({ archiveUrl: `${origin}/big/archive`, token: TOKEN, password: PASSWORD, refreshMs: 3_600_000, idleMs: 0 });
  await holed.warmUp();
  const holedAccount = (await holed.listAccounts({ waitMs: 0 }))[0];
  const holedThread = (await holed.listChats('big')).find(c => c.chat === '7');
  // The server answers in good form without the key of one tombstone. Loading goes on, one deletion is unknown, and the count says so.
  check('a tombstone the server gave no link for is counted and does not stop loading', holedAccount.notInBundle === 1 && holedAccount.loadError === undefined && holedThread?.deleted === 699, JSON.stringify([holedAccount, holedThread?.deleted]));
  const holedCheck = await run(['--check'], { TGCERBER_ARCHIVE_URL: `${origin}/big/archive` });
  check('--check shows that count on the line of the account', holedCheck.code === 0 && /Big Account {2}\S+ {2}big {2}2 chats · 1 records could not be opened/.test(holedCheck.err), holedCheck.err.trim());
  const holedPage = await holed.getMessages('big', '7', { limit: 500 });
  // Message 1150 is on the newest page, has no link and no text in the index.
  check('a page says how many of its messages it had to leave out', holedPage.count === 499 && holedPage.unreadable === 1 && page.unreadable === undefined, JSON.stringify({ count: holedPage.count, unreadable: holedPage.unreadable }));
  const holedSearch = await holed.search('needle', { limit: 200 });
  // Messages 100 and 1150 were not read, and message 100 is one of the twelve that carry the word.
  check('a search that could not open a record says it is partial and does not count the record', holedSearch.partial === true && holedSearch.scanned === 1201 && holedSearch.hits.length === 11, JSON.stringify({ hits: holedSearch.hits.length, scanned: holedSearch.scanned, partial: holedSearch.partial }));
  withheld.clear();
  badLinks = 1;
  const malformed = await holed.getMessageHistory('big', '8', 2).catch(error => error);
  // The reply maps every key to null, which is no link, so it is treated as a request that failed.
  check('a links reply with values that are not links is a failed request', malformed instanceof Error && /did not hand out links to the messages \(the answer is not a list of links\)\. Try again in a minute\./.test(malformed.message) && badLinks === 0, String(malformed?.message ?? JSON.stringify(malformed)));

  failLinks = 1;
  const brokenCheck = await run(['--check'], { TGCERBER_ARCHIVE_URL: `${origin}/big/archive` });
  // The only account of this archive fails to load, so the check must not pass.
  check(
    '--check exits with code 1 and gives the reason on the line of the account that did not load',
    brokenCheck.code === 1 && /Big Account {2}\S+ {2}big {2}NOT LOADED: The server did not hand out links to the messages \(HTTP 403/.test(brokenCheck.err) && /1 account\(s\) could not be loaded/.test(brokenCheck.err),
    brokenCheck.err.trim(),
  );
}

server.close();
// The 2026-09-16 review: the dialog facts the archive used to drop.
const timed = chats.find(c => c.chat === '99');
const direct = chats.find(c => c.chat === '42');
check(
  'the auto-delete timer is reported, and being off is told apart from never having looked',
  timed?.autoDelete?.enabled === true && timed.autoDelete.seconds === 86400 && direct?.autoDelete?.enabled === false,
  JSON.stringify([timed?.autoDelete, direct?.autoDelete]),
);
check('the retention policy in force is shown per chat', timed?.mediaPolicy?.policy === 'textOnly' && timed.mediaPolicy.source === 'auto', JSON.stringify(timed?.mediaPolicy));
check('unread state is reported with what it was true at', direct?.unread?.count === 2 && direct.unread.mentions === 1 && typeof direct.unread.seenAt === 'string', JSON.stringify(direct?.unread));
const unreadOnly = payload(16);
check('unreadOnly keeps only the chats with something unread', Array.isArray(unreadOnly) && unreadOnly.length === 1 && unreadOnly[0].chat === '42', JSON.stringify(unreadOnly?.map(c => c.chat)));
const listed = payload(17);
check(
  'account counts agree with list_chats, and the raw object count is reported beside them',
  listed?.[0]?.archive?.messages === chats.reduce((sum, c) => sum + c.messages, 0) && listed[0].archive.sealedObjects === 7 && listed[0].chats === chats.length,
  JSON.stringify(listed?.[0]?.archive),
);

const forumChat = chats.find(c => c.chat === '-100');
check('list_chats marks the forum and only the forum', forumChat?.forum === true && chats.filter(c => c.forum).length === 1, JSON.stringify(chats.map(c => [c.chat, c.forum])));
const topics = payload(18);
check(
  'list_topics names topics from the archive, counts them and reports the undetermined rest',
  topics?.namesFrom === 'archive' &&
    JSON.stringify(topics.topics) === JSON.stringify([{ topicId: 10, title: 'Design', messages: 2, lastAt: '2026-08-02T09:00:00.000Z' }, { topicId: 1, title: 'General', messages: 0, lastAt: null }]) &&
    topics.unsorted.messages === 1 &&
    topics.countsComplete === false &&
    /topicId null/.test(topics.note ?? ''),
  JSON.stringify(topics),
);
const forumPage = payload(19)?.messages ?? [];
const topicOf = Object.fromEntries(forumPage.map(m => [m.msgId, [m.topicId, m.topicTitle]]));
check(
  'forum messages carry topicId and topicTitle from the record or the bundle, null when unknown',
  JSON.stringify(topicOf) === JSON.stringify({ 11: [10, 'Design'], 12: [null, null], 20: [10, 'Design'] }),
  JSON.stringify(topicOf),
);
check('a page of a private chat carries no topic fields', thread?.every(m => !('topicId' in m) && !('topicTitle' in m)), JSON.stringify(thread));
check('topic filters a page', JSON.stringify(payload(20)?.messages?.map(m => m.msgId)) === '[11,20]', JSON.stringify(payload(20)));
check('topic 0 reads the undetermined messages', JSON.stringify(payload(21)?.messages?.map(m => m.msgId)) === '[12]', JSON.stringify(payload(21)));
check('list_topics refuses a chat that is not a forum', replies[22]?.result?.isError === true && /not a forum/.test(replies[22]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[22]?.result));
check('search refuses topic without chat', replies[23]?.result?.isError === true && /needs "chat"/.test(replies[23]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[23]?.result));
check('search inside one topic', JSON.stringify(payload(24)?.hits?.map(h => [h.msgId, h.topicTitle]).sort()) === '[[11,"Design"],[20,"Design"]]', JSON.stringify(payload(24)));
const paged = payload(25);
check('a page says whether there is more and where to continue', paged?.count === 1 && paged.more === true && paged.nextBefore === '2026-09-01T14:07:00Z' && paged.nextAfter === null, JSON.stringify(paged));
const gap = payload(26)?.messages;
check('a message missing from the bundle is read from the index, marked fromIndex', gap?.length === 1 && gap[0].msgId === 70 && gap[0].text === 'Ledger closed for July.' && gap[0].sender === 'Nina' && gap[0].fromIndex === true, JSON.stringify(payload(26)));
// On demand a missing link is the server declining that one key, so the reason given is that the message could not be opened.
check('its history is refused with the reason', replies[27]?.result?.isError === true && (ONDEMAND ? /could not be opened/ : /no link to its sealed record/).test(replies[27]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[27]?.result));
const gapSearch = payload(28);
check('search finds it in the index', gapSearch?.hits?.length === 1 && gapSearch.hits[0].fromIndex === true && gapSearch.hits[0].matchedIn === 'text', JSON.stringify(gapSearch));

if (!ONDEMAND && spawnSync(process.execPath, [fileURLToPath(import.meta.url), '--ondemand'], { stdio: 'inherit' }).status !== 0) failures += 1;
process.exit(failures ? 1 : 0);
