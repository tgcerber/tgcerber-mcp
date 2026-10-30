// End-to-end self-test against a throwaway archive: real libsodium sealing in the server's wire
// format, served from a local HTTP server, read back through the built bridge — once via --check
// and once as an MCP client over stdio. No network, no credentials, no TG Cerber account needed.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const sodium = createRequire(import.meta.url)('libsodium-wrappers-sumo');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ENTRY = path.join(ROOT, 'dist', 'index.js');
const PASSWORD = 'selftest-password-123456';
const TOKEN = 'selftest-token';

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

let bundleFetches = 0;
const server = createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const json = value => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(value));
  };
  if (url.pathname === '/archive') {
    bundleFetches += 1;
    if (req.headers.authorization !== `Bearer ${TOKEN}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ message: 'bad token' }));
    }
    const base = `http://127.0.0.1:${server.address().port}/obj/`;
    const urlFor = key => base + encodeURIComponent(key);
    return json({
      v: 2,
      organization: { orgId: 'selftest', name: 'Self Test' },
      key: { publicKeyB64: b64(keypair.publicKey), wrappedPrivateKey: wrapped },
      accounts: [
        {
          employeeId: 'e',
          name: 'Alex Kade',
          phoneNumber: '+10000000000',
          manifests: [urlFor(manifestKey)],
          objects: Object.fromEntries(Object.keys(objects).filter(k => k !== manifestKey).map(k => [k, urlFor(k)])),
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
    const sealed = objects[decodeURIComponent(url.pathname.slice(5))];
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
  TGCERBER_ARCHIVE_URL: `http://127.0.0.1:${server.address().port}/archive`,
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
check('accounts carry the archive state', accounts?.[0]?.archive?.messages === 9 && accounts[0].notInBundle === 1 && accounts[0].loading === undefined && accounts[0].archive.liveArchive === true, JSON.stringify(accounts));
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
check('its history is refused with the reason', replies[27]?.result?.isError === true && /no link to its sealed record/.test(replies[27]?.result?.content?.[0]?.text ?? ''), JSON.stringify(replies[27]?.result));
const gapSearch = payload(28);
check('search finds it in the index', gapSearch?.hits?.length === 1 && gapSearch.hits[0].fromIndex === true && gapSearch.hits[0].matchedIn === 'text', JSON.stringify(gapSearch));

process.exit(failures ? 1 : 0);
