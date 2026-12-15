import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { AmbiguousError, NotFoundError, type MediaContent, type Vault } from './vault.js';

const text = (value: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] });
const failure = (error: unknown) => ({
  content: [{ type: 'text' as const, text: error instanceof Error ? error.message : String(error) }],
  isError: true,
});

/** Same names, arguments and answers as TG Cerber's cloud mode, so a prompt written against one works against the other. */
export function createServer(vault: <T>(use: (v: Vault) => Promise<T>) => Promise<T>, version: string): McpServer {
  const server = new McpServer(
    { name: 'tgcerber-archive', version },
    {
      instructions: [
        'TG Cerber archive: read-only access to archived Telegram messages and files, decrypted on this machine.',
        'Two error channels, by MCP convention: a malformed call is a protocol error and nothing ran; an answer about the archive ("no such chat", "several chats match", "no such message") is a tool result with isError=true and a message you can act on.',
        'Limits differ on purpose: get_chat_messages accepts limit 1–500, search_messages 1–200.',
        'A photo never has a fileName. media.facts="basic" means the message was archived before file facts were kept, so a missing name, transcript or text says nothing about the file.',
        'A deleted message is still returned, with deletedAt and deletedReason (ttl = the disappearing-message timer on the chat, manual = somebody deleted it, unknown = not decidable); nothing is ever removed from the archive, a timer included. An edited one carries edits and editedAt, and get_message_history returns the earlier wordings captured since 2026-09-10.',
        'Telegram renames a deleted account to "Deleted Account" everywhere and retroactively. Where that has happened the archive answers with lastKnownName, lastKnownUsername and lastKnownAt — the last identity that id was ever seen under in any archive this bridge covers. All three null means the archive never saw one, not that it did not look.',
        'Read state and disappearing-message timers come from the dialog list, re-read every couple of minutes and by every full check; each answer carries the seenAt it was true at. A chat whose state has never been observed answers null rather than zero.',
        'Media retention is a per-chat setting (mediaPolicy on list_chats): all, documentsOnly, textOnly or none. Under anything but all a message still carries its text and the name, type and declared size of the file, and media.saved is false with the policy named — it is not a failed download.',
        'get_chat_messages answers a page: {messages, count, more, nextBefore, nextAfter}. By default it is the newest `limit` messages of the window; `more` says whether the chat holds messages beyond the returned window in the paging direction, and nextBefore / nextAfter are the timestamps to pass as `before` / `after` to continue (null when the chat holds nothing older / newer). With `after` alone the page is the OLDEST `limit` messages past that point. Messages sent within the same second (an album, for one) are never split across pages.',
        'Forum groups (Telegram groups with topics): list_chats marks them with forum=true; list_topics lists a forum\'s topics with id, title, message count and last message time; every message of a forum carries topicId and topicTitle (General is topic 1). topicId null means the archive cannot tell which topic the message belongs to — it was archived before topics were recorded and Telegram has not been asked yet; it is never guessed. get_chat_messages and search_messages take `topic` (a topic id, or 0 for those undetermined messages).',
        'Group membership: list_chat_members returns everyone in a group (silent members included) with role, join date and inviter as of the last full check (capturedAt), plus former members and the joins/leaves seen since. Service rows (includeService=true) say what happened in `text` and structured in `event` (kind member_added / member_left / member_removed / chat_renamed / photo_changed / message_pinned / …); rows archived before 2026-09-15 have an empty text.',
        'fromIndex: true on a message means its sealed record could not be opened, so text, sender, date, type and file name come from the archive index, without its media facts, transcript, document text and earlier versions. With an older server that is permanent for the older messages of a large account, and get_message_history and get_media refuse them. With a server that hands out links on demand it means a link request failed just now, and the next call reads the record.',
      ].join('\n'),
    },
  );

  const account = z
    .string()
    .min(1)
    .describe('Account id, exact name, or phone number — see list_accounts. No partial matches. Where optional, omitting it means every account this bridge can read.');
  const includeDocumentText = z
    .boolean()
    .default(false)
    .describe('Put the full extracted text of each document into media.documentText.text, so a batch of files needs no get_media per file.');
  const chat = z.string().min(1).describe('Chat id (preferred) or title. A title that matches several chats is refused with the candidates listed.');
  const folder = z.string().min(1).describe('Only chats in this Telegram folder of the account (exact folder name, see list_folders).');
  const includeService = z
    .boolean()
    .default(false)
    .describe(
      'Include service rows: members added, joined, left or removed, renames, photo changes, pins, calls. Each carries a readable `text` ("Fazil Suleymanov added Fedor Erashev") and a structured `event` {kind, by, byId, members[{id,name,username}], title, pinnedMsgId}. Off by default.',
    );
  const msgId = z.number().int().min(1).describe('The Telegram message id.');
  const topic = z
    .number()
    .int()
    .min(0)
    .describe('Only messages of this forum topic (topicId from list_topics; General is 1). 0 means the messages whose topic the archive cannot determine (topicId null). Refused for a chat that is not a forum.');
  const dateTime = z.string().datetime({ offset: true });

  const guarded = async (fn: () => Promise<unknown>) => {
    try {
      return text(await fn());
    } catch (error) {
      // Ambiguity and absence are answers about the archive; the model reads them and acts.
      if (error instanceof AmbiguousError || error instanceof NotFoundError) return failure(error);
      return failure(error);
    }
  };

  server.registerTool(
    'list_accounts',
    {
      description:
        "The Telegram accounts this bridge can read, with each archive's state: message count, size, when it last " +
        'received a message, and — while a sweep is filling it — how many chats of how many have been read. ' +
        'archive.messages and archive.media are the same counts list_chats reports, so they add up; ' +
        'archive.sealedObjects is the raw number of objects in the vault, which is larger because it counts every ' +
        'version of an edited message, member-list snapshots and service rows. Right after the bridge starts, a large ' +
        'account may still be loading: it answers loading: true with chats, archive.messages and archive.media null; ' +
        'ask again in a minute. loadError in place of loading means the last attempt to load the account failed for the ' +
        'reason given; the next call tries again. notInBundle counts the messages an older server handed no link for ' +
        '(for a large account such a server hands out links to the newest objects only); those are read from the archive ' +
        'index, marked fromIndex: true. With a server that hands out links on demand it counts the records that loading ' +
        'needed (deletion markers, old entries without an id) and could not open: above 0 means some deletions or old ' +
        'messages may be missing from the answers. objects ' +
        '(the number of links in the list) is absent with such a server.',
      inputSchema: {},
    },
    async () => guarded(async () => vault(v => v.listAccounts())),
  );

  server.registerTool(
    'list_folders',
    {
      description: 'The Telegram folders the account owner keeps, with how many archived chats each holds. Folder names are accepted by list_chats and search_messages.',
      inputSchema: { account: account.optional() },
    },
    async ({ account }) => guarded(async () => vault(v => v.listFolders(account))),
  );

  server.registerTool(
    'list_chats',
    {
      description:
        'Chats in the archive, newest first, with their Telegram folders, message/media/deleted/edited counts, the oldest ' +
        'archived message, whether the history is complete back to the first message (historyComplete=false means the ' +
        'archive is still being filled for that chat) and, for groups, the member count of the last recorded member list ' +
        '(`members`, null when none is recorded yet). Also per chat: `autoDelete` — Telegram\'s disappearing-message ' +
        'timer ({enabled, seconds, seenAt}; {enabled:false} when off; null when the archive has never looked) — ' +
        '`unread` ({count, mentions, lastReadMsgId, lastReadAt, seenAt}, null when never looked), and `mediaPolicy`, ' +
        "how much of this chat's media the archive keeps, and `forum` — true for a Telegram group with topics (see " +
        'list_topics). Optionally limited to one account, one folder, or chats with unread messages.',
      inputSchema: {
        account: account.optional(),
        folder: folder.optional(),
        unreadOnly: z
          .boolean()
          .optional()
          .describe(
            'Only chats with unread messages, or marked unread by hand. Chats whose read state the archive has never observed are left out — their unread is null, not zero.',
          ),
      },
    },
    async ({ account, folder, unreadOnly }) => guarded(async () => vault(v => v.listChats(account, folder, { unreadOnly }))),
  );

  server.registerTool(
    'list_chat_members',
    {
      description:
        'Who is in a group chat — every member, the silent ones included — with name, username, id, role (owner / admin / ' +
        "member / restricted), when they joined and who invited them, as Telegram listed them at the account's last full " +
        'check (`capturedAt`; a check runs every 24 h). Also `former`: people who were in an earlier list or whose leaving / ' +
        'removal the archive saw (with when and how), and `changesSince`: the joins and leaves witnessed after the snapshot, ' +
        'already applied to `members`. Groups and supergroups only; a private chat or a broadcast channel → tool result with ' +
        'isError. `note` explains a partial answer (no list recorded yet, or Telegram hides the members).',
      inputSchema: { account, chat },
    },
    async ({ account, chat }) => guarded(async () => vault(v => v.listChatMembers(account, chat))),
  );

  server.registerTool(
    'list_topics',
    {
      description:
        "The topics of a forum group (a chat list_chats marks forum=true): each topic's id, title, archived message count and " +
        'last message time, newest first, with closed / pinned / hidden when Telegram said so. General is topic 1. `unsorted` ' +
        'counts the messages whose topic the archive cannot determine (topicId null on the messages; read them with topic: 0), ' +
        'and while there are any, `countsComplete` is false: per-topic counts cover only the messages whose topic is known. ' +
        '`namesFrom` says where titles come from: telegram (the topic list as Telegram gave it, at namesSeenAt), archive (the ' +
        'archived messages that created or renamed each topic) or null; a topic with no known title has title null. ' +
        '`note` explains any gap. A chat that is not a forum → tool result with isError.',
      inputSchema: { account, chat },
    },
    async ({ account, chat }) => guarded(async () => vault(v => v.listTopics(account, chat))),
  );

  server.registerTool(
    'get_chat_messages',
    {
      description:
        'Messages of one chat in chronological order, newest `limit` (1–500, default 50) by default; page back with `before`. ' +
        'unreadable: n on the answer means n messages of the page are left out, because neither their sealed record could be opened nor the index holds their text. ' +
        'The answer is {messages, count, more, nextBefore, nextAfter}: `more` says whether the chat holds messages beyond the ' +
        'returned window in the paging direction, `nextBefore` is the timestamp to pass as `before` for the next older page ' +
        '(null when nothing older exists), `nextAfter` likewise for `after`. With `after` alone the page is the OLDEST `limit` ' +
        'messages past that point and `more` looks forward. Each ' +
        'message carries its media facts (file name — never for photos —, MIME type, size, whether the file was saved, a voice ' +
        'transcript, a document\'s text length), `deletedAt` when Telegram deleted it (the archive keeps it), `edits` when ' +
        'earlier versions exist (see get_message_history), and in a forum group `topicId` + `topicTitle` (null when the topic ' +
        'cannot be determined; `topic` narrows the page to one topic).',
      inputSchema: {
        account,
        chat,
        limit: z.number().int().min(1).max(500).default(50).describe('1–500.'),
        before: dateTime.optional().describe('ISO timestamp; only messages before it.'),
        after: dateTime.optional().describe('ISO timestamp; only messages after it.'),
        topic: topic.optional(),
        includeService,
        includeDocumentText,
      },
    },
    async ({ account, chat, limit, before, after, topic, includeService, includeDocumentText }) =>
      guarded(async () => vault(v => v.getMessages(account, chat, { limit, before, after, topic, includeService, includeDocumentText }))),
  );

  server.registerTool(
    'search_messages',
    {
      description:
        'Case-insensitive substring search over message text and captions, sender names, file names, the extracted text of ' +
        'documents (PDF, Word, Excel, plain text) and voice transcripts; newest first, at most `limit` (1–200, default 30) hits. ' +
        'Each hit says where it matched (matchedIn) and shows a snippet. The result reports how many messages were examined and ' +
        '`partial: true` if the time budget ran out before all of them were — narrow by account, chat, folder, sender or dates, ' +
        'or repeat the query. Hits in a forum group carry topicId and topicTitle; `topic` (with `chat`) searches one topic.',
      inputSchema: {
        query: z.string().trim().min(1),
        account: account.optional(),
        chat: chat.optional(),
        folder: folder.optional(),
        sender: z.string().min(1).optional().describe('Only messages whose sender name contains this.'),
        before: dateTime.optional(),
        after: dateTime.optional(),
        topic: topic.optional().describe('Only hits in this forum topic (0 = topic undetermined). Needs `chat`.'),
        includeService,
        includeDocumentText,
        limit: z.number().int().min(1).max(200).default(30).describe('1–200.'),
      },
    },
    async ({ query, account, chat, folder, sender, before, after, topic, includeService, includeDocumentText, limit }) =>
      guarded(async () => vault(v => v.search(query, { account, chat, folder, sender, before, after, topic, includeService, includeDocumentText, limit }))),
  );

  server.registerTool(
    'get_message_history',
    {
      description:
        'Every archived version of one message, oldest first, with when each was captured — what the text said before it was ' +
        'edited — plus the current version and its deletion time if Telegram deleted it. Versions exist only for edits the ' +
        'archive witnessed since 2026-09-10; an edited message with none says so in `note`.',
      inputSchema: { account, chat, msgId },
    },
    async ({ account, chat, msgId }) => guarded(async () => vault(v => v.getMessageHistory(account, chat, msgId))),
  );

  server.registerTool(
    'get_media',
    {
      description:
        'The file attached to one message. Always returns its facts (name, MIME type, size, saved or not). Returns a photo or ' +
        'sticker as an image, a voice message as audio plus its transcript, and a document as its extracted text (PDF, Word, ' +
        'Excel, plain text); other files come back as a binary resource when under the size limit.',
      inputSchema: { account, chat, msgId },
    },
    async ({ account, chat, msgId }) => {
      try {
        return mediaContent(await vault(v => v.getMedia(account, chat, msgId)));
      } catch (error) {
        return failure(error);
      }
    },
  );

  return server;
}

/** The facts as text; then an image, audio or binary block for the bytes; then a document's text. */
function mediaContent(out: MediaContent) {
  const content: Array<
    | { type: 'text'; text: string }
    | { type: 'image'; data: string; mimeType: string }
    | { type: 'audio'; data: string; mimeType: string }
    | { type: 'resource'; resource: { uri: string; mimeType: string; blob: string } }
  > = [{ type: 'text', text: JSON.stringify({ media: out.info, message: out.message, ...(out.reason ? { reason: out.reason } : {}) }, null, 2) }];
  if (out.data) {
    const mime = out.data.mimeType;
    if (mime.startsWith('image/')) content.push({ type: 'image', data: out.data.base64, mimeType: mime });
    else if (mime.startsWith('audio/')) content.push({ type: 'audio', data: out.data.base64, mimeType: mime });
    else if (!out.text) {
      content.push({
        type: 'resource',
        resource: { uri: `tgcerber://archive/${out.message.account}/${out.message.chat}/${out.message.msgId}`, mimeType: mime, blob: out.data.base64 },
      });
    }
  }
  if (out.text) content.push({ type: 'text', text: out.text });
  return { content };
}
