/**
 * Reads a TG Cerber for Business archive on this machine.
 *
 * Everything the server hands out is ciphertext: sealed boxes to the organization's X25519 public
 * key, plus that key's private half wrapped under Argon2id(password). This module unwraps the key
 * with the password you supply and opens objects in memory. Nothing decrypted is written to disk,
 * and the password never leaves this process.
 *
 * Wire format (from the server):
 *   - bundle           `{ v, organization, key: { publicKeyB64, wrappedPrivateKey }, accounts[] }`
 *   - every object     `{ sealedB64 }` → libsodium `crypto_box_seal` of a JSON document
 *   - manifest shard   opens to `{ objects: ManifestEntry[], chats?: Record<chatId, ChatMeta> }`
 *   - message object   opens to `MessageRecord`
 *   - media object     `{ envelope }` → a chunked XChaCha20-Poly1305 secretstream, file key sealed
 *
 * This mirrors the server's cloud reader tool for tool (`b2b/backend/src/mcp/vault-reader.ts` in the
 * TG Cerber repository), so a prompt written against one mode works against the other.
 */
import { createRequire } from 'node:module';
import { type Intern, packEntries, withFold } from './packed-entry.js';
import {
  autoDeleteView,
  type AutoDeleteView,
  type ChatStates,
  deletionReason,
  type MediaPolicy,
  readState,
  type UnreadView,
  unreadView,
} from './chat-state.js';
import {
  decodeTopicIds,
  type ForumPointer,
  GENERAL_TOPIC,
  knownTopic,
  lookupTopic,
  summarizeTopics,
  type TopicIdTable,
  type TopicListing,
  topicMatches,
  type TopicNames,
  topicNames,
  type TopicServiceRecord,
  topicRoots,
  topicTitle,
  withTopicRoots,
} from './forum.js';

// The package's ESM entry references a file it does not ship; its CommonJS build is complete.
const require = createRequire(import.meta.url);
const sodium = require('libsodium-wrappers-sumo') as typeof import('libsodium-wrappers-sumo');

export interface WrappedPrivateKey {
  v: 1;
  salt: string;
  ops: number;
  mem: number;
  alg: number;
  nonce: string;
  ct: string;
}

export interface ArchiveStatus {
  status: string;
  messages: number;
  media: number;
  bytes: number;
  lastBackupAt: string | null;
  updatedAt: string | null;
  liveArchive: boolean;
  running?: { phase: string; startedAt: string | null; dialogsDone: number; dialogsTotal: number | null; currentChat: string | null };
}

export interface Account {
  employeeId: string;
  name: string;
  phoneNumber: string;
  manifests: string[];
  objects?: Record<string, string>;
  /** Per chat, whether a sweep has read the history down to the first message. Bundle v2. */
  coverage?: Record<string, { complete: boolean }>;
  /**
   * Per chat, what Telegram says about the DIALOG rather than about its messages: the auto-delete
   * timer, the unread counters and the read markers, each stamped with when it was observed.
   * Absent on a server that has never read a dialog list for this account, in which case
   * `autoDelete` and `unread` answer null rather than guessing.
   */
  chatState?: ChatStates;
  /** The account's own Telegram user id, so a message can be told outgoing on older records. */
  telegramUserId?: string | null;
  forums?: Record<string, ForumPointer>;
  archive?: ArchiveStatus;
}

export interface Bundle {
  v: 1 | 2;
  organization: { orgId: string; name: string };
  key: { publicKeyB64: string; wrappedPrivateKey: WrappedPrivateKey };
  accounts: Account[];
  links?: 'ondemand';
}

export interface ManifestEntry {
  msgKey: string;
  mediaKey: string | null;
  type: string;
  chatTitle: string;
  chatId?: string | number | null;
  chatType?: string | null;
  date?: string | null;
  msgId?: number | null;
  /** Text and sender on the manifest (since 2026-09-10); absent means "open the record". */
  text?: string;
  sender?: string | null;
  /** The sender's Telegram id and @handle, on manifests written since 2026-09-16. */
  senderId?: number | null;
  senderUsername?: string | null;
  /** True when the account owner sent it. Absent on manifests written before 2026-09-16. */
  outgoing?: boolean;
  mediaType?: string | null;
  fileName?: string | null;
  editDate?: string | null;
  /** The record holds more searchable text: a transcript or a document's contents. */
  more?: boolean;
  topicId?: number | null;
  /** On a `type: 'members'` entry: how many members the snapshot holds. The object is a `MembersSnapshot`. */
  members?: number;
  deletedAt?: string | null;
  versions?: ManifestEntry[];
}

export interface NamedUser {
  id: number;
  name: string | null;
  username: string | null;
}

/** What a service row says happened (records sealed since 2026-09-15). */
export interface ServiceEvent {
  kind: string;
  action: string;
  by: string | null;
  byId: number | null;
  members?: NamedUser[];
  title?: string;
  pinnedMsgId?: number;
  inviter?: NamedUser;
  [extra: string]: unknown;
}

export type MemberRole = 'owner' | 'admin' | 'member' | 'restricted';

export interface MemberRecord extends NamedUser {
  role: MemberRole;
  title?: string;
  joinedAt: string | null;
  invitedBy?: NamedUser;
  promotedBy?: NamedUser;
  bot?: true;
  deleted?: true;
  premium?: true;
  phone?: string;
}

/** A group's member list as the sweep sealed it. */
export interface MembersSnapshot {
  type: 'members';
  chatId?: string | number | null;
  chatTitle: string;
  chatType?: string | null;
  capturedAt: string;
  total: number | null;
  truncated: boolean;
  unavailable?: string;
  members: MemberRecord[];
}

export interface MemberView extends MemberRecord, Partial<LastKnownIdentity> {
  status: 'current' | 'left';
  source: 'snapshot' | 'event';
  leftAt?: string;
  how?: 'left' | 'removed';
  removedBy?: string | null;
}

export interface MembershipChange {
  date: string | null;
  msgId: number | null;
  kind: string;
  by: string | null;
  byId: number | null;
  members: NamedUser[];
  text: string;
}

export interface ChatMembers {
  account: string;
  accountName: string;
  chat: string;
  title: string;
  type: string | null;
  capturedAt: string | null;
  total: number | null;
  truncated: boolean;
  unavailable?: string;
  members: MemberView[];
  former: MemberView[];
  changesSince: MembershipChange[];
  note?: string;
}

export interface ChatMeta {
  title: string;
  type: string | null;
  folders: string[];
  archived: boolean;
  at: string;
}

interface ManifestShard {
  objects?: ManifestEntry[];
  chats?: Record<string, ChatMeta>;
}

interface DeletionRecord {
  type: 'deletion';
  msgIds?: number[];
  chatId?: string | number | null;
  deletedAt: string;
}

export interface MessageRecord {
  chatId?: string | number | null;
  chatTitle: string;
  chatType?: string | null;
  msgId: number | null;
  date: string | null;
  type: string;
  text: string;
  sender: string | null;
  senderId?: number | null;
  senderUsername?: string | null;
  outgoing?: boolean;
  replyToId?: number | null;
  editDate?: string | null;
  capturedAt?: string | null;
  mediaKey?: string;
  mediaType?: string;
  mediaBytes?: number;
  mediaSaved?: boolean;
  mediaError?: boolean;
  /** The retention policy that kept this file out of the vault, when one did. */
  mediaSkipped?: MediaPolicy;
  fileName?: string | null;
  mimeType?: string | null;
  fileSize?: number | null;
  duration?: number;
  width?: number;
  height?: number;
  isRound?: boolean;
  emoji?: string;
  documentText?: string;
  documentTextKind?: string;
  documentTextTruncated?: boolean;
  documentPages?: number;
  transcript?: string;
  transcriptPartial?: boolean;
  transcriptUnavailable?: string;
  action?: string;
  actionTitle?: string | null;
  topicId?: number | null;
  event?: ServiceEvent;
  fromIndex?: boolean;
}

export interface ChatSummary {
  account: string;
  accountName: string;
  chat: string;
  title: string;
  type: string | null;
  folders: string[];
  archived: boolean;
  forum: boolean;
  messages: number;
  media: number;
  deleted: number;
  edited: number;
  historyFrom: string | null;
  lastAt: string | null;
  historyComplete: boolean | null;
  /** Members in the last recorded member list of a group; null when none is recorded. */
  members: number | null;
  /**
   * Telegram's auto-delete timer on this chat as the archive last saw it — `{enabled:false}` when
   * it is off, and null when the archive has never looked, which is not the same claim. The archive
   * keeps its copy either way; `deletedAt` / `deletedReason` say what Telegram did.
   */
  autoDelete: AutoDeleteView | null;
  /** What the owner has not read here, as of `seenAt`; null when the archive has never looked. */
  unread: UnreadView | null;
  /** How much of this chat's media the archive keeps, and which rule decided. */
  mediaPolicy: { policy: MediaPolicy; source: string } | null;
}

export interface MediaInfo {
  mediaType: string;
  /** `full` since 2026-09-10; `basic` for a record archived before facts were kept (no name, transcript or text — that says nothing about the file). */
  facts: 'full' | 'basic';
  /** Always null for a `photo`. */
  fileName: string | null;
  mimeType: string | null;
  bytes: number | null;
  declaredBytes: number | null;
  saved: boolean;
  /** Not saved because the chat's retention policy says so — nothing failed. */
  skippedByPolicy?: MediaPolicy;
  duration?: number;
  width?: number;
  height?: number;
  isRound?: boolean;
  emoji?: string;
  documentText?: { kind: string; chars: number; truncated: boolean; pages?: number; text?: string };
  transcript?: string;
  transcriptPartial?: boolean;
  transcriptUnavailable?: string;
}

/**
 * What the archive still knows about a person Telegram has stopped naming.
 *
 * Telegram replaces a deleted account's name and username with "Deleted Account", for everybody,
 * retroactively. These carry the last name and handle that id was ever observed under, anywhere in
 * the archives this bundle covers. All three are null together when there is no such observation —
 * an answer, not a gap.
 */
export interface LastKnownIdentity {
  lastKnownName: string | null;
  lastKnownUsername: string | null;
  lastKnownAt: string | null;
}

export interface Message extends Partial<LastKnownIdentity> {
  account: string;
  accountName: string;
  chat: string;
  chatTitle: string;
  folders?: string[];
  msgId: number | null;
  date: string | null;
  sender: string | null;
  senderId?: number | null;
  senderUsername?: string | null;
  /** True when the account owner sent it. */
  outgoing?: boolean;
  /**
   * Whether the account owner has read this message; absent when the archive has never read the
   * chat's read markers. Always true for a message they sent — `readByRecipient` is the question
   * that is actually interesting about those.
   */
  read?: boolean;
  readByRecipient?: boolean;
  type: string;
  text: string;
  replyToId?: number | null;
  topicId?: number | null;
  topicTitle?: string | null;
  media?: MediaInfo;
  mediaType?: string;
  /** On a service row: what happened, structured; `text` is the sentence. */
  event?: ServiceEvent;
  deletedAt?: string;
  /**
   * Why it is gone from Telegram: the chat's auto-delete timer (`ttl`), somebody's hand (`manual`),
   * or not decidable (`unknown`). Telegram attributes nothing, so this is inferred from how long the
   * message lived against the timer the chat carries; `manual` is asserted only when the timer
   * cannot have done it.
   */
  deletedReason?: 'ttl' | 'manual' | 'unknown';
  edits?: number;
  editedAt?: string;
  fromIndex?: true;
}

export interface MessagePage {
  messages: Message[];
  count: number;
  more: boolean;
  nextBefore: string | null;
  nextAfter: string | null;
  unreadable?: number;
}

export interface SearchHit extends Message {
  matchedIn: 'text' | 'sender' | 'fileName' | 'document' | 'transcript';
  snippet?: string;
}

export interface SearchResult {
  query: string;
  hits: SearchHit[];
  scanned: number;
  total: number;
  partial: boolean;
  accounts: number;
}

export interface MessageHistory {
  current: Message;
  versions: Array<{ text: string; capturedAt: string | null; editDate: string | null; media?: MediaInfo }>;
  versionsKeptSince: string;
  note?: string;
}

export interface MediaContent {
  info: MediaInfo;
  message: Message;
  data?: { base64: string; mimeType: string; bytes: number };
  text?: string;
  reason?: 'not_saved' | 'too_large' | 'no_media';
}

export class WrongPasswordError extends Error {
  constructor() {
    super('Wrong archive password.');
  }
}
export class AmbiguousError extends Error {}
export class NotFoundError extends Error {}

const FETCH_CONCURRENCY = 32;
export const VERSIONS_KEPT_SINCE = '2026-09-10';
const SEARCH_BUDGET_MS = 20_000;
const DEFAULT_REFRESH_MS = 30_000;
const MAX_MEDIA_BYTES = 20 * 1024 * 1024;

const FETCH_ATTEMPTS = 3;
const BUNDLE_TIMEOUT_MS = 300_000;
const LINKS_TIMEOUT_MS = 60_000;
const OBJECT_TIMEOUT_MS = 300_000;
const ERROR_BODY_MAX = 300;
const LINK_BATCH = 500;
const PROGRESS_MS = 10_000;

async function getJson<T>(
  url: string,
  init: RequestInit | undefined,
  timeoutMs: number,
  fail: (res: Response) => Promise<Error>,
  timedOut: string,
  retryTimeout = false,
): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      if (res.ok) return (await res.json()) as T;
      if ((res.status >= 500 || res.status === 429) && attempt < FETCH_ATTEMPTS) {
        await res.body?.cancel().catch(() => {});
      } else {
        throw await fail(res);
      }
    } catch (error) {
      const late = (error as Error | null)?.name === 'TimeoutError';
      if (late && (!retryTimeout || attempt >= FETCH_ATTEMPTS)) throw new Error(timedOut);
      if (!(error instanceof TypeError || late) || attempt >= FETCH_ATTEMPTS) throw error;
    }
    await new Promise(resolve => setTimeout(resolve, 500 * attempt));
  }
}

const objectFetchFailed = async (res: Response): Promise<Error> => new Error(`Archive object fetch failed: HTTP ${res.status}`);
const OBJECT_TIMED_OUT = `Archive object fetch timed out after ${OBJECT_TIMEOUT_MS / 1000} s.`;

export async function fetchBundle(archiveUrl: string, token: string): Promise<Bundle> {
  const url = new URL(archiveUrl);
  url.searchParams.set('objects', 'ondemand');
  const bundle = await getJson<Bundle>(
    url.href,
    { headers: { authorization: `Bearer ${token}` } },
    BUNDLE_TIMEOUT_MS,
    async res => new Error(`Archive request failed: HTTP ${res.status} ${(await res.text().catch(() => '')).slice(0, ERROR_BODY_MAX)}`.trim()),
    `The archive server did not answer within ${BUNDLE_TIMEOUT_MS / 1000} s. A server without on-demand links may be too slow for a large archive.`,
  );
  if ((bundle?.v !== 1 && bundle?.v !== 2) || !bundle.key?.publicKeyB64 || !Array.isArray(bundle.accounts)) {
    throw new Error('The archive endpoint returned something that is not a TG Cerber bundle.');
  }
  return bundle;
}

export function linksUrl(archiveUrl: string): string {
  const url = new URL(archiveUrl);
  if (!/\/archive\/?$/.test(url.pathname)) {
    throw new Error('TGCERBER_ARCHIVE_URL does not end in /archive, so the address for link requests cannot be derived from it.');
  }
  url.pathname = url.pathname.replace(/\/archive\/?$/, '/links');
  return url.href;
}

export async function fetchLinks(archiveUrl: string, token: string, employeeId: string, keys: string[]): Promise<Record<string, string>> {
  const body = await getJson<{ links?: unknown }>(
    linksUrl(archiveUrl),
    {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ employeeId, keys }),
    },
    LINKS_TIMEOUT_MS,
    async res => new Error(`HTTP ${res.status} ${(await res.text().catch(() => '')).slice(0, ERROR_BODY_MAX)}`.trim()),
    `no answer within ${LINKS_TIMEOUT_MS / 1000} s`,
  );
  const links = body?.links;
  if (!links || typeof links !== 'object' || Array.isArray(links) || Object.values(links).some(link => typeof link !== 'string')) {
    throw new Error('the answer is not a list of links');
  }
  return links as Record<string, string>;
}

interface AccountState {
  account: Account;
  shards: Map<string, ManifestShard>;
  entries: ManifestEntry[] | null;
  /** The bundle moved; the entries already built keep serving until the rebuild lands. */
  stale: boolean;
  chats: Record<string, ChatMeta>;
  building: Promise<ManifestEntry[]> | null;
  generation: number;
  loadError: string | null;
  notInBundle: number | null;
  forums: Map<string, ForumData>;
  forumKeys: { entries: ManifestEntry[] | null; pointers: unknown; keys: Set<string> };
}

export interface AccountListing {
  account: string;
  name: string;
  phoneNumber: string;
  objects?: number;
  chats: number | null;
  loading?: true;
  loadError?: string;
  notInBundle: number | null;
  archive: (Omit<ArchiveStatus, 'messages' | 'media'> & { messages: number | null; media: number | null; sealedObjects?: number }) | null;
}

interface ForumData {
  entries: ManifestEntry[];
  pointer: ForumPointer | undefined;
  table: TopicIdTable;
  names: TopicNames;
}

const TOPIC_SERVICE_MAX = 1000;

function freshState(account: Account): AccountState {
  return {
    account,
    shards: new Map(),
    entries: null,
    stale: false,
    chats: {},
    building: null,
    generation: 0,
    loadError: null,
    notInBundle: null,
    forums: new Map(),
    forumKeys: { entries: null, pointers: null, keys: new Set() },
  };
}

const LIST_ACCOUNTS_WAIT_MS = 15_000;
const REFRESH_PER_FETCH = 5;

function waitAtMost(work: Promise<unknown>, ms: number): Promise<void> {
  return new Promise(resolve => {
    const timer = setTimeout(resolve, ms);
    timer.unref();
    const done = (): void => {
      clearTimeout(timer);
      resolve();
    };
    work.then(done, done);
  });
}

export class Vault {
  private readonly states = new Map<string, AccountState>();
  private readonly records = new Map<string, Promise<MessageRecord | null>>();
  private readonly linkBatches = new Map<string, { keys: Set<string>; links: Promise<Record<string, string>> }>();
  /**
   * The last name and handle every Telegram id was ever seen under, across every archive in this
   * bundle. Shared across accounts on purpose: a colleague who deleted their account is anonymous
   * in one employee's archive and named in another's, and the organization owns both. Only ever
   * added to, so a rebuild of one account cannot forget what another one taught it.
   */
  private readonly identities = new Map<number, { name: string | null; username: string | null; at: string | null }>();
  private fetchedAt = Date.now();
  private refreshing: Promise<void> | null = null;
  private warming: Promise<void> | null = null;
  private readonly strings = new Map<string, string>();
  private readonly intern: Intern = value => {
    const held = this.strings.get(value);
    if (held !== undefined) return held;
    this.strings.set(value, value);
    return value;
  };

  private constructor(
    private readonly pub: Uint8Array,
    private readonly priv: Uint8Array,
    readonly organization: Bundle['organization'],
    accounts: Account[],
    private readonly refetch: (() => Promise<Bundle>) | null,
    private readonly links: ((employeeId: string, keys: string[]) => Promise<Record<string, string>>) | null,
    private readonly refreshMs: number,
    private fetchMs: number,
  ) {
    for (const account of accounts) this.states.set(account.employeeId, freshState(account));
  }

  /** Unwraps the key with the password. */
  static async open(
    bundle: Bundle,
    password: string,
    opts: {
      refetch?: () => Promise<Bundle>;
      links?: (employeeId: string, keys: string[]) => Promise<Record<string, string>>;
      refreshMs?: number;
      fetchMs?: number;
    } = {},
  ): Promise<Vault> {
    await sodium.ready;
    const priv = unwrap(bundle.key.wrappedPrivateKey, password);
    const pub = sodium.from_base64(bundle.key.publicKeyB64, sodium.base64_variants.ORIGINAL);
    return new Vault(
      pub,
      priv,
      bundle.organization,
      bundle.accounts,
      opts.refetch ?? null,
      opts.links ?? null,
      opts.refreshMs ?? DEFAULT_REFRESH_MS,
      opts.fetchMs ?? 0,
    );
  }

  warmUp(): Promise<void> {
    if (!this.warming) {
      this.warming = (async () => {
        const pending = [...this.states.values()].filter(s => !s.entries).sort((a, b) => a.account.manifests.length - b.account.manifests.length);
        for (const state of pending) {
          if (!this.states.has(state.account.employeeId)) continue;
          try {
            await this.entriesFor(state.account);
          } catch (e) {
            process.stderr.write(`tgcerber-mcp: could not load ${state.account.name}: ${e instanceof Error ? e.message : String(e)}\n`);
          }
        }
      })().finally(() => {
        this.warming = null;
      });
    }
    return this.warming;
  }

  get accounts(): Account[] {
    return [...this.states.values()].map(s => s.account);
  }

  /**
   * The accounts in this bundle, with counts that agree with what the other tools return.
   *
   * `archive.messages` used to be the server's row, which counts sealed OBJECTS — re-seals, every
   * version of an edited message, member snapshots and service rows included — while
   * `list_chats.messages` counts conversation messages after folding. The two disagreed by more
   * than four times on a real account (test report 2026-09-16). Both numbers here now come from the
   * same aggregation `list_chats` uses; the server's raw count stays beside them as `sealedObjects`.
   */
  async listAccounts(opts: { waitMs?: number } = {}): Promise<AccountListing[]> {
    this.maybeRefresh();
    await waitAtMost(this.warmUp(), opts.waitMs ?? LIST_ACCOUNTS_WAIT_MS);
    const out: AccountListing[] = [];
    for (const acc of this.accounts) {
      const state = this.state(acc);
      const row = acc.archive ?? null;
      const base = { account: acc.employeeId, name: acc.name, phoneNumber: acc.phoneNumber, ...(acc.objects ? { objects: Object.keys(acc.objects).length } : {}) };
      if (!state.entries) {
        out.push({
          ...base,
          chats: null,
          ...(state.loadError ? { loadError: state.loadError } : { loading: true as const }),
          notInBundle: null,
          archive: row ? { ...row, messages: null, media: null, sealedObjects: row.messages + row.media } : null,
        });
        continue;
      }
      const chats = this.chatSummaries(acc, state.entries);
      const messages = chats.reduce((sum, c) => sum + c.messages, 0);
      const media = chats.reduce((sum, c) => sum + c.media, 0);
      out.push({
        ...base,
        chats: chats.length,
        notInBundle: state.notInBundle,
        archive: row ? { ...row, messages, media, sealedObjects: row.messages + row.media } : null,
      });
    }
    return out;
  }

  async listFolders(account?: string): Promise<Array<{ account: string; accountName: string; folder: string; chats: number }>> {
    this.maybeRefresh();
    const out: Array<{ account: string; accountName: string; folder: string; chats: number }> = [];
    for (const acc of account ? [this.resolveAccount(account)] : this.accounts) {
      await this.entriesFor(acc);
      const counts = new Map<string, number>();
      for (const meta of Object.values(this.state(acc).chats)) {
        for (const folder of meta.folders) counts.set(folder, (counts.get(folder) ?? 0) + 1);
      }
      for (const [folder, chats] of counts) out.push({ account: acc.employeeId, accountName: acc.name, folder, chats });
    }
    return out.sort((a, b) => a.accountName.localeCompare(b.accountName) || a.folder.localeCompare(b.folder));
  }

  async listChats(account?: string, folder?: string, opts: { unreadOnly?: boolean } = {}): Promise<ChatSummary[]> {
    this.maybeRefresh();
    const selected = account ? [this.resolveAccount(account)] : this.accounts;
    const out: ChatSummary[] = [];
    for (const acc of selected) {
      for (const chat of this.chatSummaries(acc, await this.entriesFor(acc))) {
        if (folder && !chat.folders.some(f => f.toLowerCase() === folder.trim().toLowerCase())) continue;
        // A chat the owner marked unread by hand counts as unread even at zero, which is what the
        // mark is for; a chat whose read state was never observed is not claimed either way.
        if (opts.unreadOnly && !(chat.unread && (chat.unread.count > 0 || chat.unread.manuallyUnread))) continue;
        out.push(chat);
      }
    }
    return out.sort((a, b) => Date.parse(b.lastAt ?? '') - Date.parse(a.lastAt ?? '') || a.title.localeCompare(b.title));
  }

  /**
   * One account's chats, aggregated. The single place a chat's counts are computed, so `list_chats`
   * and `list_accounts` cannot disagree about how many messages an archive holds.
   */
  private chatSummaries(acc: Account, entries: ManifestEntry[]): ChatSummary[] {
    const forums = this.forumKeys(acc, entries);
    const chatState = acc.chatState ?? {};
    const chats = new Map<
      string,
      ChatSummary & { lastMs: number; firstMs: number; membersMs: number; dates: Map<number, string> }
    >();
    for (const e of entries) {
      const key = chatKey(e);
      let chat = chats.get(key);
      if (!chat) {
        const meta = this.state(acc).chats[key];
        const state = chatState[key];
        chat = {
          account: acc.employeeId,
          accountName: acc.name,
          chat: key,
          title: meta?.title || e.chatTitle || 'Chat',
          type: meta?.type ?? e.chatType ?? null,
          folders: meta?.folders ?? [],
          archived: meta?.archived ?? false,
          forum: forums.has(key),
          messages: 0,
          media: 0,
          deleted: 0,
          edited: 0,
          historyFrom: null,
          lastAt: null,
          historyComplete: acc.coverage ? (acc.coverage[key]?.complete ?? false) : null,
          members: null,
          autoDelete: autoDeleteView(state),
          unread: null,
          mediaPolicy: state?.policy ? { policy: state.policy, source: state.policyFrom ?? 'none' } : null,
          lastMs: 0,
          firstMs: Number.MAX_SAFE_INTEGER,
          membersMs: -1,
          dates: new Map(),
        };
        chats.set(key, chat);
      }
      if (e.type === 'members') {
        const ms = e.date ? Date.parse(e.date) || 0 : 0;
        if (ms >= chat.membersMs) {
          chat.membersMs = ms;
          chat.members = typeof e.members === 'number' ? e.members : chat.members;
        }
        continue;
      }
      if (e.type !== 'service') chat.messages += 1;
      if (e.mediaKey) chat.media += 1;
      if (e.deletedAt) chat.deleted += 1;
      if (e.versions?.length) chat.edited += 1;
      if (e.msgId != null && e.date) chat.dates.set(e.msgId, e.date);
      const ms = e.date ? Date.parse(e.date) || 0 : 0;
      if (ms > chat.lastMs) {
        chat.lastMs = ms;
        chat.lastAt = e.date ?? null;
      }
      if (ms && ms < chat.firstMs) {
        chat.firstMs = ms;
        chat.historyFrom = e.date ?? null;
      }
    }
    // A chat Telegram lists but the archive holds nothing from yet — one with an auto-delete timer
    // that emptied before the first sweep reached it — still has state worth answering with.
    for (const [key, state] of Object.entries(chatState)) {
      if (chats.has(key)) continue;
      const meta = this.state(acc).chats[key];
      if (!meta) continue;
      chats.set(key, {
        account: acc.employeeId,
        accountName: acc.name,
        chat: key,
        title: meta.title || key,
        type: meta.type ?? null,
        folders: meta.folders ?? [],
        archived: meta.archived ?? false,
        forum: forums.has(key),
        messages: 0,
        media: 0,
        deleted: 0,
        edited: 0,
        historyFrom: null,
        lastAt: null,
        historyComplete: acc.coverage ? (acc.coverage[key]?.complete ?? false) : null,
        members: null,
        autoDelete: autoDeleteView(state),
        unread: null,
        mediaPolicy: state.policy ? { policy: state.policy, source: state.policyFrom ?? 'none' } : null,
        lastMs: 0,
        firstMs: Number.MAX_SAFE_INTEGER,
        membersMs: -1,
        dates: new Map(),
      });
    }
    const out: ChatSummary[] = [];
    for (const [key, chat] of chats) {
      const { lastMs: _l, firstMs: _f, membersMs: _m, dates, ...summary } = chat;
      const unread = unreadView(chatState[key]);
      if (unread) {
        // When the last-read message is itself in the archive we can say WHEN it was sent, which is
        // what turns "12 unread" into "nothing since Tuesday".
        summary.unread = {
          ...unread,
          lastReadAt: unread.lastReadMsgId ? (dates.get(unread.lastReadMsgId) ?? null) : null,
        };
      }
      out.push(summary);
    }
    return out;
  }

  async getMessages(
    account: string,
    chat: string,
    opts: { limit: number; before?: string; after?: string; includeService?: boolean; includeDocumentText?: boolean; topic?: number },
  ): Promise<MessagePage> {
    this.maybeRefresh();
    const acc = this.resolveAccount(account);
    const resolved = await this.resolveChat(acc, chat);
    const entries = await this.inTopic(acc, resolved, opts.topic);
    const beforeMs = opts.before ? Date.parse(opts.before) : Number.NaN;
    const afterMs = opts.after ? Date.parse(opts.after) : Number.NaN;
    const time = (e: ManifestEntry): number => (e.date ? Date.parse(e.date) || 0 : 0);
    const second = (e: ManifestEntry): number => Math.floor(time(e) / 1000);
    const limit = clamp(opts.limit, 1, 500);
    const all = sortedByTime(entries.filter(e => isMessage(e) || (opts.includeService && e.type === 'service')));
    let scoped = all;
    if (!Number.isNaN(beforeMs)) scoped = scoped.filter(e => time(e) < beforeMs);
    if (!Number.isNaN(afterMs)) scoped = scoped.filter(e => time(e) > afterMs);
    const forward = !Number.isNaN(afterMs) && Number.isNaN(beforeMs);
    let picked = forward ? scoped.slice(0, limit) : scoped.slice(-limit);
    if (picked.length) {
      const edge = second(forward ? picked[picked.length - 1]! : picked[0]!);
      if (forward) {
        let end = picked.length;
        while (end < scoped.length && second(scoped[end]!) === edge) end += 1;
        picked = scoped.slice(0, end);
      } else {
        let start = scoped.length - picked.length;
        while (start > 0 && second(scoped[start - 1]!) === edge) start -= 1;
        picked = scoped.slice(start);
      }
    }
    const oldestAt = picked.length ? time(picked[0]!) : 0;
    const newestAt = picked.length ? time(picked[picked.length - 1]!) : 0;
    const records = (await this.recordsFor(acc, picked, true)).map((r, i) => this.orIndex(r, picked[i]!));
    const messages = await this.withTopics(acc, records.flatMap((r, i) => (r ? [this.toMessage(acc, picked[i]!, r, opts.includeDocumentText)] : [])));
    const unreadable = records.filter(r => !r).length;
    const oldest = picked[0];
    const newest = picked[picked.length - 1];
    const nextBefore = oldest && all.some(e => time(e) < oldestAt) ? (oldest.date ?? null) : null;
    const nextAfter = newest && all.some(e => time(e) > newestAt) ? (newest.date ?? null) : null;
    return {
      messages,
      count: messages.length,
      more: forward ? nextAfter !== null : nextBefore !== null,
      nextBefore,
      nextAfter,
      ...(unreadable ? { unreadable } : {}),
    };
  }

  async listTopics(account: string, chat: string): Promise<TopicListing> {
    this.maybeRefresh();
    const acc = this.resolveAccount(account);
    const { key, entries } = await this.resolveChat(acc, chat);
    const all = await this.entriesFor(acc);
    const title = this.state(acc).chats[key]?.title || entries[entries.length - 1]?.chatTitle || 'Chat';
    if (!this.forumKeys(acc, all).has(key)) {
      throw new NotFoundError(`"${title}" (${key}) is not a forum: Telegram shows it as one conversation without topics.`);
    }
    const data = await this.forumData(acc, key);
    const rows = entries
      .filter(e => isMessage(e) || e.type === 'service')
      .map(e => ({ topic: this.topicAt(e, data.table), ms: e.date ? Date.parse(e.date) || 0 : 0, service: e.type === 'service' }));
    const { topics, unsorted } = summarizeTopics(rows, data.names);
    const untitled = topics.filter(t => t.title === null).length;
    const notes = [
      ...(unsorted.messages
        ? [
            `${unsorted.messages} message(s) answer topicId null: they were archived before the archive recorded topics for this chat, and Telegram has not been asked where they belong yet. Pass topic: 0 to read them.`,
          ]
        : []),
      ...(unsorted.messages ? ['Message counts cover only the messages whose topic is known (countsComplete: false).'] : []),
      ...(untitled ? [`${untitled} topic(s) have no title in the archive: the topic list has not been read from Telegram for this chat, and the archive holds no message that created or renamed them.`] : []),
    ];
    return {
      account: acc.employeeId,
      accountName: acc.name,
      chat: key,
      title,
      topics,
      unsorted,
      countsComplete: unsorted.messages === 0,
      namesFrom: data.names.from,
      namesSeenAt: data.names.telegramAt,
      ...(notes.length ? { note: notes.join(' ') } : {}),
    };
  }

  async search(
    query: string,
    opts: { account?: string; chat?: string; folder?: string; sender?: string; before?: string; after?: string; includeService?: boolean; includeDocumentText?: boolean; topic?: number; limit: number },
  ): Promise<SearchResult> {
    this.maybeRefresh();
    const needle = query.trim().toLowerCase();
    if (!needle) throw new NotFoundError('search_messages: "query" must not be empty');
    if (opts.topic !== undefined && !opts.chat) throw new NotFoundError('search_messages: "topic" needs "chat" — a topic id means something only inside one forum chat.');
    const selected = opts.account ? [this.resolveAccount(opts.account)] : this.accounts;
    const senderNeedle = opts.sender?.trim().toLowerCase();
    const folderNeedle = opts.folder?.trim().toLowerCase();
    const beforeMs = opts.before ? Date.parse(opts.before) : Number.NaN;
    const afterMs = opts.after ? Date.parse(opts.after) : Number.NaN;
    const deadline = Date.now() + SEARCH_BUDGET_MS;
    const spent = new Promise<void>(resolve => setTimeout(resolve, SEARCH_BUDGET_MS).unref());
    const limit = clamp(opts.limit, 1, 200);
    const hits: SearchHit[] = [];
    let scanned = 0;
    let total = 0;
    let partial = false;
    let missed = false;

    for (const acc of selected) {
      let entries = opts.chat ? await this.inTopic(acc, await this.resolveChat(acc, opts.chat), opts.topic) : await this.entriesFor(acc);
      entries = entries.filter(e => isMessage(e) || (opts.includeService && e.type === 'service'));
      if (folderNeedle) {
        const chats = this.state(acc).chats;
        entries = entries.filter(e => chats[chatKey(e)]?.folders.some(f => f.toLowerCase() === folderNeedle));
      }
      if (!Number.isNaN(beforeMs)) entries = entries.filter(e => (e.date ? Date.parse(e.date) : 0) < beforeMs);
      if (!Number.isNaN(afterMs)) entries = entries.filter(e => (e.date ? Date.parse(e.date) : 0) > afterMs);
      if (senderNeedle) entries = entries.filter(e => e.sender === undefined || (e.sender ?? '').toLowerCase().includes(senderNeedle));
      total += entries.length;

      const needRecord: ManifestEntry[] = [];
      const matched: Array<{ e: ManifestEntry; where: Where }> = [];
      for (const e of entries) {
        if (e.text === undefined) {
          needRecord.push(e);
          continue;
        }
        scanned += 1;
        const where = matchManifest(e, needle);
        if (where) {
          matched.push({ e, where });
          continue;
        }
        if (e.more) needRecord.push(e);
      }
      const newestMatches = matched
        .map(m => ({ ...m, at: m.e.date ? Date.parse(m.e.date) || 0 : 0 }))
        .sort((x, y) => y.at - x.at)
        .slice(0, limit);
      const opened = (await Promise.race([this.recordsFor(acc, newestMatches.map(m => m.e), true), spent])) ?? [];
      newestMatches.forEach(({ e, where }, i) => {
        const record = this.orIndex(opened[i] ?? null, e);
        if (record) hits.push({ ...this.toMessage(acc, e, record, opts.includeDocumentText), matchedIn: where.in, snippet: where.snippet });
      });

      const newestFirst = sortedByTime(needRecord).reverse();
      for (let from = 0; from < newestFirst.length && !partial; from += LINK_BATCH) {
        const batch = newestFirst.slice(from, from + LINK_BATCH);
        const links = this.linksFor(acc, batch.map(e => e.msgKey));
        let index = 0;
        const worker = async (): Promise<void> => {
          while (index < batch.length) {
            if (Date.now() > deadline) {
              partial = true;
              return;
            }
            const at = index++;
            const e = batch[at]!;
            const record = await Promise.race([this.recordFor(acc, e.msgKey, links[at]), spent]).catch(() => undefined);
            if (record === undefined) {
              partial = true;
              return;
            }
            if (!record) {
              missed = true;
              continue;
            }
            if (e.text === undefined) scanned += 1;
            if (senderNeedle && !(record.sender ?? '').toLowerCase().includes(senderNeedle)) continue;
            const where = matchRecord(record, needle);
            if (where) hits.push({ ...this.toMessage(acc, e, record, opts.includeDocumentText), matchedIn: where.in, snippet: where.snippet });
          }
        };
        await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, batch.length) }, worker));
      }
      if (partial) break;
    }
    hits.sort((a, b) => Date.parse(b.date ?? '') - Date.parse(a.date ?? ''));
    const page = hits.slice(0, limit);
    for (const acc of selected) await this.withTopics(acc, page.filter(h => h.account === acc.employeeId));
    return { query, hits: page, scanned, total, partial: partial || missed, accounts: selected.length };
  }

  /** Manifests written before 2026-09-10 carry no `msgId`; for those the chat's records are opened and compared. */
  private async entryByMsgId(acc: Account, entries: ManifestEntry[], msgId: number): Promise<ManifestEntry> {
    const direct = entries.find(e => e.msgId === msgId);
    if (direct) return direct;
    const legacy = entries.filter(e => e.msgId == null && e.type !== 'members');
    const records = await this.recordsFor(acc, legacy);
    const at = records.findIndex(r => r?.msgId === msgId);
    if (at >= 0) return legacy[at]!;
    throw new NotFoundError(`No message ${msgId} in that chat of ${acc.name}'s archive.`);
  }

  async getMessageHistory(account: string, chat: string, msgId: number): Promise<MessageHistory> {
    this.maybeRefresh();
    const acc = this.resolveAccount(account);
    const { entries } = await this.resolveChat(acc, chat);
    const entry = await this.entryByMsgId(acc, entries, msgId);
    const current = await this.recordFor(acc, entry.msgKey);
    if (!current) throw this.unreadable(acc, entry, msgId);
    const olders = await this.recordsFor(acc, entry.versions ?? []);
    const versions = olders.flatMap(r =>
      r ? [{ text: r.text ?? '', capturedAt: r.capturedAt ?? null, editDate: r.editDate ?? null, ...(r.mediaType ? { media: mediaInfo(r) } : {}) }] : [],
    );
    const message = (await this.withTopics(acc, [this.toMessage(acc, entry, current)]))[0]!;
    return {
      current: message,
      versions,
      versionsKeptSince: VERSIONS_KEPT_SINCE,
      ...(olders.some(r => !r)
        ? { note: `${olders.filter(r => !r).length} earlier version(s) of this message are in the archive but could not be opened.` }
        : !versions.length && message.editedAt
        ? { note: `Telegram says this message was edited, but its earlier wording was not captured: versions are kept only for edits the archive witnessed after ${VERSIONS_KEPT_SINCE}.` }
        : {}),
    };
  }

  /**
   * Who is in a group — silent members included — and who used to be. Same rules as the server's
   * cloud reader: the newest `members` snapshot is the list, the service rows after it are applied
   * to it, earlier snapshots and leave/removal rows give `former`.
   */
  async listChatMembers(account: string, chat: string): Promise<ChatMembers> {
    this.maybeRefresh();
    const acc = this.resolveAccount(account);
    const { key, entries } = await this.resolveChat(acc, chat);
    const meta = this.state(acc).chats[key];
    const type = meta?.type ?? entries.find(e => e.chatType)?.chatType ?? null;
    const title = meta?.title || entries[entries.length - 1]?.chatTitle || key;
    if (type === 'user' || type === 'bot') throw new NotFoundError(`"${title}" is a private chat; list_chat_members is for groups and supergroups.`);
    if (type === 'channel') throw new NotFoundError(`"${title}" is a broadcast channel; subscriber lists are not archived (Telegram shows them to admins only).`);

    const snapshotEntries = sortedByTime(entries.filter(e => e.type === 'members'));
    const snapshots = ((await this.recordsFor(acc, snapshotEntries.slice(-30))) as Array<MembersSnapshot | null>).filter(
      (s): s is MembersSnapshot => Boolean(s && Array.isArray(s.members)),
    );
    for (const snap of snapshots) {
      for (const m of snap.members) this.noteIdentity(m.id, m.name, m.username, snap.capturedAt);
    }
    const latest = snapshots[snapshots.length - 1] ?? null;
    const capturedAt = latest?.capturedAt ?? null;
    const capturedMs = capturedAt ? Date.parse(capturedAt) : Number.NEGATIVE_INFINITY;

    const serviceEntries = sortedByTime(entries.filter(e => e.type === 'service'));
    const serviceRecords = await this.recordsFor(acc, serviceEntries);
    const events: Array<{ record: MessageRecord; event: ServiceEvent; ms: number }> = [];
    serviceRecords.forEach((r, i) => {
      if (!r?.event) return;
      const date = r.date ?? serviceEntries[i]!.date ?? null;
      this.noteIdentity(r.event.byId, r.event.by, null, date);
      for (const person of r.event.members ?? []) this.noteIdentity(person.id, person.name, person.username, date);
      if (!MEMBERSHIP_KINDS.has(r.event.kind)) return;
      events.push({ record: r, event: r.event, ms: date ? Date.parse(date) || 0 : 0 });
    });

    const current = new Map<number, MemberView>();
    const former = new Map<number, MemberView>();
    for (const m of latest?.members ?? []) current.set(m.id, { ...m, status: 'current', source: 'snapshot' });
    for (const s of snapshots.slice(0, -1)) {
      for (const m of s.members) if (!current.has(m.id) && !former.has(m.id)) former.set(m.id, { ...m, status: 'left', source: 'snapshot' });
    }
    const changesSince: MembershipChange[] = [];
    for (const { record, event, ms } of events) {
      const people = event.members ?? [];
      const after = ms > capturedMs;
      if (after) changesSince.push({ date: record.date ?? null, msgId: record.msgId, kind: event.kind, by: event.by, byId: event.byId, members: people, text: record.text ?? '' });
      if (event.kind === 'chat_created' && after && event.byId !== null && !current.has(event.byId)) {
        current.set(event.byId, { id: event.byId, name: event.by, username: null, role: 'owner', joinedAt: record.date ?? null, status: 'current', source: 'event' });
      }
      for (const p of people) {
        if (event.kind === 'member_added' || event.kind === 'member_joined' || event.kind === 'chat_created') {
          if (!after) continue;
          former.delete(p.id);
          if (!current.has(p.id)) {
            current.set(p.id, { ...p, role: 'member', joinedAt: record.date ?? null, status: 'current', source: 'event', ...((event.kind === 'member_added' || event.kind === 'chat_created') && event.by ? { invitedBy: { id: event.byId ?? 0, name: event.by, username: null } } : {}) });
          }
        } else if (event.kind === 'member_left' || event.kind === 'member_removed') {
          const how = event.kind === 'member_left' ? 'left' : 'removed';
          const known = current.get(p.id);
          if (after && known) {
            current.delete(p.id);
            former.set(p.id, { ...known, status: 'left', leftAt: record.date ?? undefined, how, ...(how === 'removed' ? { removedBy: event.by } : {}) });
          } else if (!current.has(p.id)) {
            const prior = former.get(p.id);
            former.set(p.id, {
              ...(prior ?? { ...p, role: 'member' as const, joinedAt: null, source: 'event' as const }),
              status: 'left',
              ...(prior?.leftAt && Date.parse(prior.leftAt) > ms ? {} : { leftAt: record.date ?? undefined, how, ...(how === 'removed' ? { removedBy: event.by } : {}) }),
            });
          }
        }
      }
    }
    const byRole = (a: MemberView, b: MemberView): number => ROLE_ORDER[a.role] - ROLE_ORDER[b.role] || (a.name ?? '').localeCompare(b.name ?? '');
    const out: ChatMembers = {
      account: acc.employeeId,
      accountName: acc.name,
      chat: key,
      title,
      type,
      capturedAt,
      total: latest?.total ?? null,
      truncated: latest?.truncated ?? false,
      ...(latest?.unavailable ? { unavailable: latest.unavailable } : {}),
      members: [...current.values()].sort(byRole).map(m => this.named(m)),
      former: [...former.values()]
        .sort((a, b) => leftMs(b) - leftMs(a) || (a.name ?? '').localeCompare(b.name ?? ''))
        .map(m => this.named(m)),
      changesSince,
    };
    if (!latest) {
      out.note =
        (snapshotEntries.length
          ? 'The member lists recorded for this chat could not be opened. '
          : "No member list has been recorded for this chat yet: lists are captured by the account's full check (every 24 h, since 2026-09-15). ") +
        'What is shown comes from the joins and leaves the archive witnessed and is not the whole membership.';
    } else if (latest.unavailable) {
      out.note = `Telegram refused the member list at the last check (${latest.unavailable}): the group hides its members from non-admins, or the account is no longer in it. Only changes seen in service messages are listed.`;
    }
    return out;
  }

  async getMedia(account: string, chat: string, msgId: number): Promise<MediaContent> {
    this.maybeRefresh();
    const acc = this.resolveAccount(account);
    const { entries } = await this.resolveChat(acc, chat);
    const entry = await this.entryByMsgId(acc, entries, msgId);
    const record = await this.recordFor(acc, entry.msgKey);
    if (!record) throw this.unreadable(acc, entry, msgId);
    const message = (await this.withTopics(acc, [this.toMessage(acc, entry, record)]))[0]!;
    if (!record.mediaType) throw new NotFoundError(`Message ${msgId} carries no file.`);
    const info = mediaInfo(record);
    const mediaKey = record.mediaKey ?? entry.mediaKey;
    if (!mediaKey || record.mediaSaved === false || record.mediaError) {
      return { info, message, reason: 'not_saved', ...(record.documentText ? { text: record.documentText } : {}) };
    }
    if ((record.mediaBytes ?? 0) > MAX_MEDIA_BYTES) {
      return { info, message, reason: 'too_large', ...(record.documentText ? { text: record.documentText } : {}) };
    }
    const url = await this.linkFor(acc, mediaKey);
    if (!url) {
      throw new NotFoundError(
        acc.objects
          ? `The file of message ${msgId} is not in this bundle; restart the bridge to fetch a fresh one.`
          : `The server gave no link to the file of message ${msgId}.`,
      );
    }
    const body = await getJson<{ envelope?: MediaEnvelope }>(url, undefined, OBJECT_TIMEOUT_MS, objectFetchFailed, OBJECT_TIMED_OUT, true);
    if (!body?.envelope) throw new Error('Archive object is not a sealed file.');
    const bytes = openMedia(body.envelope, this.pub, this.priv, mediaKey);
    const mimeType = record.mimeType ?? sniffMime(bytes) ?? 'application/octet-stream';
    let text = record.documentText;
    if (!text && record.mediaType === 'document') {
      const doc = await extractDocumentText(bytes, record.fileName ?? null, mimeType);
      if (doc) text = doc;
    }
    return { info, message, data: { base64: Buffer.from(bytes).toString('base64'), mimeType, bytes: bytes.length }, ...(text ? { text } : {}) };
  }

  // ---- forum topics ----

  private forumKeys(acc: Account, entries: ManifestEntry[]): Set<string> {
    const state = this.state(acc);
    const pointers = state.account.forums ?? null;
    const held = state.forumKeys;
    if (held.entries === entries && held.pointers === pointers) return held.keys;
    const keys = new Set<string>(Object.keys(pointers ?? {}));
    for (const e of entries) if (this.topicAt(e, null) !== null) keys.add(chatKey(e));
    state.forumKeys = { entries, pointers, keys };
    return keys;
  }

  private topicAt(e: ManifestEntry, table: TopicIdTable | null): number | null {
    return knownTopic(e.topicId, ...(e.versions ?? []).map(v => v.topicId)) ?? lookupTopic(table, e.msgId);
  }

  private async inTopic(acc: Account, chat: { key: string; entries: ManifestEntry[] }, topic: number | undefined): Promise<ManifestEntry[]> {
    if (topic === undefined) return chat.entries;
    if (!this.forumKeys(acc, await this.entriesFor(acc)).has(chat.key)) {
      throw new NotFoundError(`Chat ${chat.key} is not a forum, so it has no topics; leave out "topic".`);
    }
    const { table } = await this.forumData(acc, chat.key);
    return chat.entries.filter(e => topicMatches(topic, this.topicAt(e, table)));
  }

  private async forumData(acc: Account, key: string): Promise<ForumData> {
    const state = this.state(acc);
    const entries = await this.entriesFor(acc);
    const pointer = state.account.forums?.[key];
    const held = state.forums.get(key);
    if (held && held.entries === entries && held.pointer === pointer) return held;
    const table = decodeTopicIds(pointer?.topicIds);
    const list = entries.filter(e => chatKey(e) === key);
    const known = new Set<number>(table.topics);
    for (const e of list) {
      const t = knownTopic(e.topicId);
      if (t !== null) known.add(t);
    }
    const named = (e: ManifestEntry): boolean => {
      const topic = this.topicAt(e, table);
      return (e.msgId != null && known.has(e.msgId)) || (topic !== null && topic > GENERAL_TOPIC);
    };
    const time = (e: ManifestEntry): number => (e.date ? Date.parse(e.date) || 0 : 0);
    const service = list
      .filter(e => e.type === 'service')
      .sort((a, b) => Number(named(b)) - Number(named(a)) || time(b) - time(a))
      .slice(0, TOPIC_SERVICE_MAX);
    const records = (await this.recordsFor(acc, service)).map((r, i): TopicServiceRecord | null => {
      if (!r) return null;
      const e = service[i]!;
      const event = r.event as { kind?: string; title?: string } | undefined;
      return { msgId: r.msgId ?? e.msgId ?? null, date: r.date ?? null, action: r.action, actionTitle: r.actionTitle ?? null, event, topicId: knownTopic(this.topicAt(e, table), r.topicId) };
    });
    const url = pointer?.topicsKey ? await this.linkFor(acc, pointer.topicsKey) : undefined;
    const sealed = url ? await this.openJson<unknown>(url).catch(() => null) : null;
    const opened = records.filter((r): r is TopicServiceRecord => r !== null);
    const data: ForumData = { entries, pointer, table: withTopicRoots(table, topicRoots(opened)), names: topicNames(sealed, opened) };
    state.forums.set(key, data);
    return data;
  }

  private async withTopics<T extends Message>(acc: Account, messages: T[]): Promise<T[]> {
    if (!messages.length) return messages;
    const forums = this.forumKeys(acc, await this.entriesFor(acc));
    const data = new Map<string, ForumData>();
    for (const key of new Set(messages.map(m => m.chat))) {
      if (forums.has(key) || messages.some(m => m.chat === key && knownTopic(m.topicId) !== null)) data.set(key, await this.forumData(acc, key));
    }
    for (const m of messages) {
      const forum = data.get(m.chat);
      if (!forum) {
        delete m.topicId;
        delete m.topicTitle;
        continue;
      }
      const topic = knownTopic(m.topicId) ?? lookupTopic(forum.table, m.msgId);
      m.topicId = topic;
      m.topicTitle = topicTitle(forum.names, topic);
    }
    return messages;
  }

  // ---- resolution ----

  resolveAccount(selector: string): Account {
    const s = selector.trim();
    const byId = this.states.get(s)?.account;
    if (byId) return byId;
    const lower = s.toLowerCase();
    const digits = s.replace(/[^\d]/g, '');
    const matches = this.accounts.filter(a => a.name.toLowerCase() === lower || (digits.length >= 7 && a.phoneNumber.replace(/[^\d]/g, '') === digits));
    if (matches.length === 1) return matches[0]!;
    if (matches.length > 1) {
      throw new AmbiguousError(`Several accounts are called "${s}": ${matches.map(a => `${a.employeeId} (${a.phoneNumber})`).join(', ')}. Pass the account id.`);
    }
    const available = this.accounts.slice(0, 20).map(a => `${a.name} (${a.employeeId})`).join(', ');
    throw new NotFoundError(`No account matching "${s}". This connection can read: ${available || 'no accounts'}.`);
  }

  private async resolveChat(acc: Account, selector: string): Promise<{ key: string; entries: ManifestEntry[] }> {
    const s = selector.trim();
    const lower = s.toLowerCase();
    const entries = await this.entriesFor(acc);
    const byKey = new Map<string, ManifestEntry[]>();
    for (const e of entries) {
      const key = chatKey(e);
      const list = byKey.get(key);
      if (list) list.push(e);
      else byKey.set(key, [e]);
    }
    const exact = byKey.get(s);
    if (exact) return { key: s, entries: exact };
    const titleOf = (key: string, list: ManifestEntry[]): string => this.state(acc).chats[key]?.title || list[list.length - 1]!.chatTitle || '';
    const pick = (test: (title: string) => boolean): string[] => [...byKey.entries()].filter(([k, l]) => test(titleOf(k, l).toLowerCase())).map(([k]) => k);
    let keys = pick(t => t === lower);
    if (!keys.length) keys = pick(t => t.includes(lower));
    if (keys.length === 1) return { key: keys[0]!, entries: byKey.get(keys[0]!)! };
    if (keys.length > 1) {
      const listed = keys
        .slice(0, 12)
        .map(k => `${k} — "${titleOf(k, byKey.get(k)!)}" (${byKey.get(k)!.filter(e => e.type !== 'service').length} messages)`)
        .join('; ');
      throw new AmbiguousError(`"${s}" matches ${keys.length} chats in ${acc.name}'s archive: ${listed}${keys.length > 12 ? '; …' : ''}. Pass the chat id.`);
    }
    throw new NotFoundError(`No chat matching "${s}" in ${acc.name}'s archive. Use list_chats to see what is there.`);
  }

  // ---- manifests ----

  private state(acc: Account): AccountState {
    const state = this.states.get(acc.employeeId);
    if (!state) throw new NotFoundError(`Account ${acc.employeeId} is not readable by this connection.`);
    return state;
  }

  private maybeRefresh(): void {
    const every = Math.max(this.refreshMs, this.fetchMs * REFRESH_PER_FETCH);
    if (!this.refetch || this.refreshing || Date.now() - this.fetchedAt < every) return;
    const started = Date.now();
    this.refreshing = (async () => {
      try {
        const bundle = await this.refetch!();
        for (const account of bundle.accounts) {
          const state = this.states.get(account.employeeId);
          if (state) {
            state.account = account;
            state.stale = true; // the open shard may have grown; rebuilt from cached shards plus one fetch
            state.generation += 1;
          } else {
            this.states.set(account.employeeId, freshState(account));
          }
        }
        for (const id of [...this.states.keys()]) {
          if (!bundle.accounts.some(a => a.employeeId === id)) this.states.delete(id);
        }
        void this.warmUp();
      } catch (e) {
        process.stderr.write(`tgcerber-mcp: refresh failed, serving the previous view: ${e instanceof Error ? e.message : String(e)}\n`);
      } finally {
        this.fetchMs = Date.now() - started;
        this.fetchedAt = Date.now();
        this.refreshing = null;
      }
    })();
  }

  private async entriesFor(acc: Account): Promise<ManifestEntry[]> {
    const state = this.state(acc);
    if (!state.entries) return this.rebuild(state);
    if (state.stale && !state.building) {
      this.rebuild(state).catch(e => process.stderr.write(`tgcerber-mcp: could not refresh ${state.account.name}, serving the previous view: ${e instanceof Error ? e.message : String(e)}\n`));
    }
    return state.entries;
  }

  private rebuild(state: AccountState): Promise<ManifestEntry[]> {
    if (!state.building) {
      state.building = this.buildEntries(state)
        .catch(e => {
          state.loadError = e instanceof Error ? e.message : String(e);
          throw e;
        })
        .finally(() => {
          state.building = null;
        });
    }
    return state.building;
  }

  private async buildEntries(state: AccountState): Promise<ManifestEntry[]> {
    const started = Date.now();
    const generation = state.generation;
    const first = state.entries === null;
    const acc = state.account;
    const urls = acc.manifests;
    const keys = urls.map(keyOf);
    let read = 0;
    let reported = started;
    const shards = await mapLimit(urls, async (url, i) => {
      const key = keys[i]!;
      const cached = i !== urls.length - 1 ? state.shards.get(key) : undefined;
      if (cached) return cached;
      const opened = await this.openJson<ManifestShard>(url);
      const shard: ManifestShard = { objects: packEntries(opened?.objects ?? [], this.intern), chats: opened?.chats ?? {} };
      state.shards.set(key, shard);
      read += 1;
      if (first && Date.now() - reported >= PROGRESS_MS) {
        reported = Date.now();
        process.stderr.write(`tgcerber-mcp: ${acc.name}: ${read} of ${urls.length} manifest shards read\n`);
      }
      return shard;
    });
    const listed = new Set(keys);
    for (const key of state.shards.keys()) if (!listed.has(key)) state.shards.delete(key);
    const all = shards.flatMap(s => s?.objects ?? []);
    const chats: Record<string, ChatMeta> = {};
    for (const s of shards) {
      for (const [id, meta] of Object.entries(s?.chats ?? {})) {
        if (!chats[id] || meta.at >= chats[id]!.at) chats[id] = meta;
      }
    }
    state.chats = chats;

    const tombstones = all.filter(e => e.type === 'deletion');
    const deletedAnywhere = new Map<number, string>();
    const deletedInChat = new Map<string, string>();
    let unopened = 0;
    if (tombstones.length) {
      const records = (await this.recordsFor(acc, tombstones)) as Array<DeletionRecord | null>;
      for (const rec of records) {
        if (!rec) unopened += 1;
        if (!rec?.deletedAt) continue;
        for (const id of rec.msgIds ?? []) {
          if (rec.chatId == null || rec.chatId === '') {
            if (!deletedAnywhere.has(id)) deletedAnywhere.set(id, rec.deletedAt);
          } else if (!deletedInChat.has(`${rec.chatId}:${id}`)) {
            deletedInChat.set(`${rec.chatId}:${id}`, rec.deletedAt);
          }
        }
      }
    }
    for (const e of all) this.noteIdentity(e.senderId, e.sender, e.senderUsername, e.date);

    unopened += await this.learnLegacyIds(acc, all);
    const anyDeleted = deletedInChat.size > 0 || deletedAnywhere.size > 0;
    const entries = foldVersions(all, e =>
      anyDeleted ? (deletedInChat.get(`${e.chatId}:${e.msgId}`) ?? (e.msgId != null ? deletedAnywhere.get(e.msgId) : undefined) ?? null) : null,
    );
    let notInBundle = acc.objects ? 0 : unopened;
    if (acc.objects) for (const e of entries) if (isMessage(e) && !acc.objects[e.msgKey]) notInBundle += 1;
    if (!acc.objects && notInBundle && notInBundle !== state.notInBundle) {
      process.stderr.write(`tgcerber-mcp: ${acc.name}: ${notInBundle} records needed for loading could not be opened, so some deletions or old messages may be missing\n`);
    }
    state.entries = entries;
    state.loadError = null;
    state.notInBundle = notInBundle;
    state.stale = state.generation !== generation;
    if (first) {
      process.stderr.write(`tgcerber-mcp: ${acc.name}: ${entries.length} archive entries ready in ${((Date.now() - started) / 1000).toFixed(1)} s\n`);
    }
    return entries;
  }

  /** Legacy entries (no `msgId` on the manifest) in a chat the sweep has re-sealed: learn their ids from the records so they fold. */
  private async learnLegacyIds(acc: Account, all: ManifestEntry[]): Promise<number> {
    const withIds = new Set<string>();
    for (const e of all) if (e.msgId != null) withIds.add(chatKey(e));
    const legacy = all.filter(e => e.msgId == null && e.type !== 'deletion' && e.type !== 'members' && withIds.has(chatKey(e)));
    if (!legacy.length) return 0;
    const records = await this.recordsFor(acc, legacy);
    records.forEach((r, i) => {
      if (!r) return;
      this.noteIdentity(r.senderId, r.sender, r.senderUsername, r.date);
      if (typeof r.msgId !== 'number') return;
      legacy[i]!.msgId = r.msgId;
      if (r.editDate !== undefined) legacy[i]!.editDate = r.editDate;
    });
    return records.filter(r => !r).length;
  }

  private linkFor(acc: Account, key: string): Promise<string | undefined> {
    const { account } = this.state(acc);
    if (account.objects) return Promise.resolve(account.objects[key]);
    const resolve = this.links;
    if (!resolve) return Promise.resolve(undefined);
    const id = account.employeeId;
    let batch = this.linkBatches.get(id);
    if (!batch || (batch.keys.size >= LINK_BATCH && !batch.keys.has(key))) {
      const keys = new Set<string>();
      const links = new Promise<void>(flush => setImmediate(flush))
        .then(() => {
          if (this.linkBatches.get(id)?.keys === keys) this.linkBatches.delete(id);
          return resolve(id, [...keys]);
        })
        .catch(e => {
          const reason = e instanceof Error ? e.message : String(e);
          throw new Error(`The server did not hand out links to the messages (${reason}).${/^HTTP 40[134]\b/.test(reason) ? '' : ' Try again in a minute.'}`);
        });
      batch = { keys, links };
      this.linkBatches.set(id, batch);
    }
    batch.keys.add(key);
    const link = batch.links.then(links => links[key]);
    link.catch(() => {});
    return link;
  }

  private linksFor(acc: Account, msgKeys: string[]): Array<Promise<string | undefined> | undefined> {
    return msgKeys.map(key => (this.records.has(key) ? undefined : this.linkFor(acc, key)));
  }

  private async recordsFor(acc: Account, entries: Array<{ msgKey: string; text?: string }>, orIndex = false): Promise<Array<MessageRecord | null>> {
    const out: Array<MessageRecord | null> = [];
    for (let from = 0; from < entries.length; from += LINK_BATCH) {
      const batch = entries.slice(from, from + LINK_BATCH);
      const keys = batch.map(e => e.msgKey);
      const links = this.linksFor(acc, keys);
      out.push(
        ...(await mapLimit(keys, (key, i) => {
          const record = this.recordFor(acc, key, links[i]);
          return orIndex && batch[i]!.text !== undefined ? record.catch(() => null) : record;
        })),
      );
    }
    return out;
  }

  private recordFor(acc: Account, msgKey: string, link?: Promise<string | undefined>): Promise<MessageRecord | null> {
    let pending = this.records.get(msgKey);
    if (!pending) {
      const forget = (): null => {
        this.records.delete(msgKey);
        return null;
      };
      pending = (link ?? this.linkFor(acc, msgKey)).then(
        url => (url ? this.openJson<MessageRecord>(url).catch(forget) : forget()),
        error => {
          this.records.delete(msgKey);
          throw error;
        },
      );
      this.records.set(msgKey, pending);
    }
    return pending;
  }

  private orIndex(record: MessageRecord | null, e: ManifestEntry): MessageRecord | null {
    if (record || e.text === undefined) return record;
    return {
      chatId: e.chatId,
      chatTitle: e.chatTitle,
      chatType: e.chatType,
      msgId: e.msgId ?? null,
      date: e.date ?? null,
      type: e.type,
      text: e.text ?? '',
      sender: e.sender ?? null,
      senderId: e.senderId,
      senderUsername: e.senderUsername,
      outgoing: e.outgoing,
      editDate: e.editDate,
      topicId: e.topicId,
      ...(e.mediaType
        ? { mediaType: e.mediaType, ...(e.mediaKey ? { mediaKey: e.mediaKey } : {}), ...(e.fileName !== undefined ? { fileName: e.fileName } : {}) }
        : {}),
      fromIndex: true,
    };
  }

  private unreadable(acc: Account, e: ManifestEntry, msgId: number): NotFoundError {
    if (!acc.objects || acc.objects[e.msgKey]) return new NotFoundError(`Message ${msgId} could not be opened.`);
    return new NotFoundError(
      `Message ${msgId} is in the archive index, but the server handed this bridge no link to its sealed record: for a large account it ` +
        'hands out links to the newest objects only. get_chat_messages and search_messages return its text from the index (fromIndex: true); ' +
        'its edit history and its file cannot be read through this bridge.',
    );
  }

  private async openJson<T>(url: string): Promise<T> {
    const body = await getJson<{ sealedB64?: string }>(url, undefined, OBJECT_TIMEOUT_MS, objectFetchFailed, OBJECT_TIMED_OUT, true);
    if (!body?.sealedB64) throw new Error('Archive object is not a sealed message.');
    const sealed = sodium.from_base64(body.sealedB64, sodium.base64_variants.ORIGINAL);
    const opened = sodium.crypto_box_seal_open(sealed, this.pub, this.priv);
    return JSON.parse(sodium.to_string(opened)) as T;
  }

  private toMessage(acc: Account, e: ManifestEntry, r: MessageRecord, includeDocumentText = false): Message {
    const key = chatKey(e);
    const meta = this.state(acc).chats[key];
    const state = acc.chatState?.[key];
    const date = r.date ?? e.date ?? null;
    const senderId = typeof r.senderId === 'number' ? r.senderId : typeof e.senderId === 'number' ? e.senderId : null;
    const outgoing =
      r.outgoing ?? e.outgoing ?? (senderId !== null && acc.telegramUserId ? String(senderId) === acc.telegramUserId : false);
    const read = readState(state, { msgId: r.msgId, outgoing });
    return {
      account: acc.employeeId,
      accountName: acc.name,
      chat: key,
      chatTitle: meta?.title || r.chatTitle || e.chatTitle,
      ...(meta?.folders.length ? { folders: meta.folders } : {}),
      msgId: r.msgId,
      date,
      sender: r.sender,
      ...(senderId !== null ? { senderId } : {}),
      ...(r.senderUsername ? { senderUsername: r.senderUsername } : {}),
      // Only for a sender Telegram no longer names — otherwise every message would carry three
      // fields repeating what `sender` already says.
      ...(isAnonymousSender(r.sender) ? this.lastKnownFor(senderId) : {}),
      ...(outgoing ? { outgoing: true } : {}),
      ...(read ?? {}),
      type: r.type,
      text: r.text ?? '',
      ...(typeof r.replyToId === 'number' ? { replyToId: r.replyToId } : {}),
      ...(knownTopic(r.topicId, e.topicId) !== null ? { topicId: knownTopic(r.topicId, e.topicId) } : {}),
      ...(r.mediaType ? { mediaType: r.mediaType, media: mediaInfo(r, includeDocumentText) } : {}),
      ...(r.event ? { event: r.event } : {}),
      ...(r.fromIndex ? { fromIndex: true as const } : {}),
      ...(e.deletedAt
        ? {
            deletedAt: e.deletedAt,
            deletedReason: deletionReason({ sentAt: date, deletedAt: e.deletedAt, autoDelete: autoDeleteView(state) }),
          }
        : {}),
      ...(e.versions?.length ? { edits: e.versions.length } : {}),
      ...(r.editDate ? { editedAt: r.editDate } : {}),
    };
  }

  /**
   * The last name and handle an id was ever observed under, or three nulls when there is none.
   *
   * Three nulls rather than an absent field: "this person was already anonymous everywhere the
   * bundle reaches" is an answer an investigator needs to see, and an absent field reads as
   * "not checked".
   */
  private lastKnownFor(senderId: number | null): LastKnownIdentity {
    const known = senderId === null ? undefined : this.identities.get(senderId);
    return {
      lastKnownName: known?.name ?? null,
      lastKnownUsername: known?.username ?? null,
      lastKnownAt: known && (known.name || known.username) ? known.at : null,
    };
  }

  /** A member row named from what the rest of the archive remembers, when Telegram will not name them. */
  private named(member: MemberView): MemberView {
    if (!isAnonymousSender(member.name) && !member.deleted) return member;
    return { ...member, ...this.lastKnownFor(member.id) };
  }

  /**
   * Records that this id was seen under this name at this time, if it is better than what is held.
   *
   * "Better" is newer, and only a real name counts: an observation of "Deleted Account" carries no
   * information and must never overwrite the name from 2023 that does. The username is tracked
   * separately because Telegram drops it before the name in some states.
   */
  private noteIdentity(senderId: unknown, name: unknown, username: unknown, at: unknown): void {
    if (typeof senderId !== 'number' || !Number.isFinite(senderId)) return;
    const realName = typeof name === 'string' && !isAnonymousSender(name) ? name : null;
    const handle = typeof username === 'string' && username.trim() ? username.trim() : null;
    if (!realName && !handle) return;
    const when = typeof at === 'string' && at ? at : null;
    const held = this.identities.get(senderId);
    if (!held) {
      this.identities.set(senderId, { name: realName, username: handle, at: when });
      return;
    }
    const newer = !held.at || (when !== null && when >= held.at);
    this.identities.set(senderId, {
      name: realName && (newer || !held.name) ? realName : held.name,
      username: handle && (newer || !held.username) ? handle : held.username,
      at: when && (newer || !held.at) ? when : held.at,
    });
  }
}

/**
 * Is this the name Telegram gives someone it will not name?
 *
 * Telegram does not blank a deleted account's name, it REPLACES it — with a fixed phrase, the same
 * one for everybody, in the interface language of whoever is looking. A name matching the phrase
 * therefore carries no information, and is the signal to go looking for what the archive remembers
 * instead. The Russian form is here because the monitoring session's own language decides which one
 * Telegram sent us.
 */
export function isAnonymousSender(name: unknown): boolean {
  if (typeof name !== 'string') return true;
  const trimmed = name.trim();
  if (!trimmed) return true;
  return /^(deleted account|удал[её]нный аккаунт)$/i.test(trimmed);
}

// ---- crypto ----

function unwrap(wrapped: WrappedPrivateKey, password: string): Uint8Array {
  const b64 = (s: string): Uint8Array => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);
  const key = sodium.crypto_pwhash(sodium.crypto_secretbox_KEYBYTES, password, b64(wrapped.salt), wrapped.ops, wrapped.mem, wrapped.alg);
  try {
    return sodium.crypto_secretbox_open_easy(b64(wrapped.ct), b64(wrapped.nonce), key);
  } catch {
    throw new WrongPasswordError();
  }
}

export interface MediaEnvelope {
  v: 1;
  sealedFileKey: string;
  header: string;
  chunks: string[];
}

/** Opens a media envelope: the file key is a sealed box, the body a secretstream bound to the object key. */
export function openMedia(envelope: MediaEnvelope, pub: Uint8Array, priv: Uint8Array, objectId: string): Uint8Array {
  const b64 = (s: string): Uint8Array => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);
  const fileKey = sodium.crypto_box_seal_open(b64(envelope.sealedFileKey), pub, priv);
  const state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(b64(envelope.header), fileKey);
  const ad = sodium.from_string(objectId);
  const parts: Uint8Array[] = [];
  envelope.chunks.forEach((chunk, i) => {
    const res = sodium.crypto_secretstream_xchacha20poly1305_pull(state, b64(chunk), ad) as unknown as false | { message: Uint8Array; tag: number };
    if (!res) throw new Error(`media chunk ${i} failed to open`);
    parts.push(res.message);
  });
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// ---- helpers ----

const MEMBERSHIP_KINDS = new Set(['member_added', 'member_joined', 'member_left', 'member_removed', 'chat_created']);
const ROLE_ORDER: Record<MemberRole, number> = { owner: 0, admin: 1, member: 2, restricted: 3 };
const leftMs = (m: { leftAt?: string }): number => (m.leftAt ? Date.parse(m.leftAt) || 0 : 0);

/** A conversation row: not a service line, not a member-list snapshot. */
export function isMessage(e: { type: string }): boolean {
  return e.type !== 'service' && e.type !== 'members' && e.type !== 'deletion';
}

export function chatKey(e: { chatId?: string | number | null; chatTitle: string }): string {
  return e.chatId != null && e.chatId !== '' ? String(e.chatId) : `title:${e.chatTitle}`;
}

export function keyOf(url: string): string {
  try {
    const path = new URL(url).pathname;
    const local = path.indexOf('/local-object/');
    if (local >= 0) return decodeURIComponent(path.slice(local + '/local-object/'.length));
    return decodeURIComponent(path.replace(/^\/+/, ''));
  } catch {
    return url;
  }
}

function sortedByTime(entries: ManifestEntry[]): ManifestEntry[] {
  const at = (e: ManifestEntry): number => (e.date ? Date.parse(e.date) || Number.MAX_SAFE_INTEGER : Number.MAX_SAFE_INTEGER);
  return entries
    .map(e => ({ e, at: at(e), key: e.msgKey }))
    .sort((a, b) => a.at - b.at || a.key.localeCompare(b.key))
    .map(k => k.e);
}

/** Same rule as the server's reader: an original never supersedes; equal known edit times are one version. */
export function sameVersion(current: ManifestEntry, next: ManifestEntry): boolean {
  if (next.editDate === null) return current.editDate === null || current.editDate === undefined;
  return typeof next.editDate === 'string' && next.editDate === current.editDate;
}

export function foldVersions(all: ManifestEntry[], deletedAt: (e: ManifestEntry) => string | null): ManifestEntry[] {
  const at = new Map<string, Map<number, number>>();
  const out: ManifestEntry[] = [];
  for (const entry of all) {
    if (entry.type === 'deletion') continue;
    if (entry.msgId == null) {
      out.push(entry);
      continue;
    }
    const chat = chatKey(entry);
    let inChat = at.get(chat);
    if (!inChat) at.set(chat, (inChat = new Map()));
    const index = inChat.get(entry.msgId);
    if (index === undefined) {
      inChat.set(entry.msgId, out.length);
      const gone = deletedAt(entry);
      out.push(gone ? withFold(entry, gone, undefined) : entry);
      continue;
    }
    const current = out[index]!;
    if (sameVersion(current, entry)) {
      out[index] = withFold(entry, current.deletedAt, current.versions);
    } else {
      out[index] = withFold(entry, current.deletedAt, [...(current.versions ?? []), withFold(current, current.deletedAt, undefined)]);
    }
  }
  return out;
}

export function mediaInfo(r: MessageRecord, includeDocumentText = false): MediaInfo {
  const saved = r.mediaSaved ?? (Boolean(r.mediaKey) && !r.mediaError);
  const facts: MediaInfo['facts'] = r.mediaSaved === undefined && r.fileName === undefined ? 'basic' : 'full';
  return {
    mediaType: r.mediaType ?? 'document',
    facts,
    fileName: r.fileName ?? null,
    mimeType: r.mimeType ?? null,
    bytes: saved ? (r.mediaBytes ?? null) : null,
    declaredBytes: r.fileSize ?? null,
    saved,
    ...(r.mediaSkipped ? { skippedByPolicy: r.mediaSkipped } : {}),
    ...(r.duration !== undefined ? { duration: r.duration } : {}),
    ...(r.width !== undefined && r.height !== undefined ? { width: r.width, height: r.height } : {}),
    ...(r.isRound ? { isRound: true } : {}),
    ...(r.emoji ? { emoji: r.emoji } : {}),
    ...(r.documentText
      ? { documentText: { kind: r.documentTextKind ?? 'text', chars: r.documentText.length, truncated: Boolean(r.documentTextTruncated), ...(r.documentPages ? { pages: r.documentPages } : {}), ...(includeDocumentText ? { text: r.documentText } : {}) } }
      : {}),
    ...(r.transcript ? { transcript: r.transcript } : {}),
    ...(r.transcriptPartial ? { transcriptPartial: true } : {}),
    ...(r.transcriptUnavailable
      ? { transcriptUnavailable: r.transcriptUnavailable }
      : facts === 'basic' && (r.mediaType === 'voice' || r.mediaType === 'audio')
        ? { transcriptUnavailable: 'archived_before_transcription' }
        : {}),
  };
}

type Where = { in: SearchHit['matchedIn']; snippet?: string };

function matchManifest(e: ManifestEntry, needle: string): Where | null {
  if ((e.text ?? '').toLowerCase().includes(needle)) return { in: 'text', snippet: snippet(e.text ?? '', needle) };
  if ((e.sender ?? '').toLowerCase().includes(needle)) return { in: 'sender', snippet: e.sender ?? undefined };
  if ((e.fileName ?? '').toLowerCase().includes(needle)) return { in: 'fileName', snippet: e.fileName ?? undefined };
  return null;
}

function matchRecord(r: MessageRecord, needle: string): Where | null {
  if ((r.text ?? '').toLowerCase().includes(needle)) return { in: 'text', snippet: snippet(r.text ?? '', needle) };
  if ((r.sender ?? '').toLowerCase().includes(needle)) return { in: 'sender', snippet: r.sender ?? undefined };
  if ((r.fileName ?? '').toLowerCase().includes(needle)) return { in: 'fileName', snippet: r.fileName ?? undefined };
  if ((r.documentText ?? '').toLowerCase().includes(needle)) return { in: 'document', snippet: snippet(r.documentText ?? '', needle) };
  if ((r.transcript ?? '').toLowerCase().includes(needle)) return { in: 'transcript', snippet: snippet(r.transcript ?? '', needle) };
  return null;
}

export function snippet(haystack: string, needle: string, radius = 80): string {
  const at = haystack.toLowerCase().indexOf(needle);
  if (at < 0) return haystack.slice(0, radius * 2);
  let start = Math.max(0, at - radius);
  let end = Math.min(haystack.length, at + needle.length + radius);
  if (start > 0) {
    const space = haystack.indexOf(' ', start);
    if (space >= 0 && space < at) start = space + 1;
  }
  if (end < haystack.length) {
    const space = haystack.lastIndexOf(' ', end);
    if (space > at + needle.length) end = space;
  }
  return `${start > 0 ? '…' : ''}${haystack.slice(start, end).replace(/\s+/g, ' ').trim()}${end < haystack.length ? '…' : ''}`;
}

function sniffMime(bytes: Uint8Array): string | null {
  const h = Array.from(bytes.slice(0, 4)).map(b => b.toString(16).padStart(2, '0')).join('');
  if (h.startsWith('ffd8ff')) return 'image/jpeg';
  if (h.startsWith('89504e47')) return 'image/png';
  if (h.startsWith('52494646')) return 'image/webp';
  if (h.startsWith('25504446')) return 'application/pdf';
  if (h.startsWith('4f676753')) return 'audio/ogg';
  if (Buffer.from(bytes.slice(4, 8)).toString() === 'ftyp') return 'video/mp4';
  return null;
}

/** Text out of a PDF, Word or Excel document, or plain text; null for anything else or on failure. */
async function extractDocumentText(bytes: Uint8Array, fileName: string | null, mimeType: string): Promise<string | null> {
  const ext = (fileName ?? '').toLowerCase().split('.').pop() ?? '';
  const mime = mimeType.toLowerCase();
  const buf = Buffer.from(bytes);
  try {
    if (ext === 'pdf' || mime === 'application/pdf') {
      const pdfParse = require('pdf-parse') as (data: Buffer) => Promise<{ text: string }>;
      return tidy((await pdfParse(buf)).text);
    }
    if (ext === 'docx' || mime.includes('wordprocessingml')) {
      const mammoth = require('mammoth') as { extractRawText(input: { buffer: Buffer }): Promise<{ value: string }> };
      return tidy((await mammoth.extractRawText({ buffer: buf })).value);
    }
    if (['xlsx', 'xlsm', 'xls', 'ods'].includes(ext) || mime.includes('spreadsheetml') || mime === 'application/vnd.ms-excel') {
      const xlsx = require('xlsx') as typeof import('xlsx');
      const book = xlsx.read(buf, { type: 'buffer' });
      return tidy(book.SheetNames.map(n => `# ${n}\n${xlsx.utils.sheet_to_csv(book.Sheets[n]!, { blankrows: false })}`).join('\n\n'));
    }
    if (mime.startsWith('text/') || mime === 'application/json' || ['txt', 'md', 'csv', 'json', 'log', 'xml', 'html'].includes(ext)) {
      return tidy(buf.toString('utf8'));
    }
  } catch {
    return null;
  }
  return null;
}

function tidy(text: string): string | null {
  const out = text.replace(/\r\n?/g, '\n').replace(/[ \t\f\v]+/g, ' ').replace(/ ?\n ?/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  return out || null;
}

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, Number.isFinite(n) ? Math.trunc(n) : lo));
}

async function mapLimit<T, R>(items: T[], fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(FETCH_CONCURRENCY, items.length) }, worker));
  return out;
}
