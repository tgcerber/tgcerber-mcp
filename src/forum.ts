export const GENERAL_TOPIC = 1;
export const UNSORTED_TOPIC = 0;
export const GENERAL_TITLE = 'General';

export type TopicIdsWire = Record<string, number[]>;

export interface ForumPointer {
  backfilled: boolean;
  topicsKey: string | null;
  topicIds?: TopicIdsWire;
}

export interface TopicIdTable {
  ids: Uint32Array;
  topics: Uint32Array;
}

export interface TopicName {
  title: string;
  closed?: boolean;
  pinned?: boolean;
  hidden?: boolean;
}

export interface TopicNames {
  byId: Map<number, TopicName>;
  from: 'telegram' | 'archive' | null;
  telegramAt: string | null;
}

export interface TopicSummary {
  topicId: number;
  title: string | null;
  messages: number;
  lastAt: string | null;
  closed?: boolean;
  pinned?: boolean;
  hidden?: boolean;
}

export interface TopicListing {
  account: string;
  accountName: string;
  chat: string;
  title: string;
  topics: TopicSummary[];
  unsorted: { messages: number; lastAt: string | null };
  countsComplete: boolean;
  namesFrom: 'telegram' | 'archive' | null;
  namesSeenAt: string | null;
  note?: string;
}

export interface TopicServiceRecord {
  msgId: number | null;
  date: string | null;
  action?: string;
  actionTitle?: string | null;
  event?: { kind?: string; title?: string };
  topicId?: number | null;
}

export function decodeTopicIds(wire: TopicIdsWire | undefined | null): TopicIdTable {
  const pairs: Array<[number, number]> = [];
  for (const [topic, deltas] of Object.entries(wire ?? {})) {
    const topicId = Number(topic);
    if (!Number.isInteger(topicId) || topicId <= 0 || !Array.isArray(deltas)) continue;
    let id = 0;
    for (const d of deltas) {
      id += d;
      if (id > 0) pairs.push([id, topicId]);
    }
  }
  pairs.sort((a, b) => a[0] - b[0]);
  const ids = new Uint32Array(pairs.length);
  const topics = new Uint32Array(pairs.length);
  pairs.forEach(([id, topic], i) => {
    ids[i] = id;
    topics[i] = topic;
  });
  return { ids, topics };
}

export function lookupTopic(table: TopicIdTable | null | undefined, msgId: number | null | undefined): number | null {
  if (!table || typeof msgId !== 'number' || !table.ids.length) return null;
  let lo = 0;
  let hi = table.ids.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const v = table.ids[mid] as number;
    if (v === msgId) return table.topics[mid] || null;
    if (v < msgId) lo = mid + 1;
    else hi = mid - 1;
  }
  return null;
}

export function withTopicRoots(table: TopicIdTable, roots: Iterable<number>): TopicIdTable {
  const extra = [...new Set(roots)].filter(id => id > 0 && lookupTopic(table, id) === null);
  if (!extra.length) return table;
  const pairs: Array<[number, number]> = extra.map(id => [id, id]);
  table.ids.forEach((id, i) => pairs.push([id, table.topics[i] as number]));
  pairs.sort((a, b) => a[0] - b[0]);
  return { ids: Uint32Array.from(pairs, p => p[0]), topics: Uint32Array.from(pairs, p => p[1]) };
}

export function topicRoots(service: TopicServiceRecord[]): number[] {
  return service.filter(r => (r.event?.kind ?? r.action) === 'topic_created' && typeof r.msgId === 'number').map(r => r.msgId as number);
}

export function knownTopic(...candidates: Array<number | null | undefined>): number | null {
  for (const c of candidates) if (typeof c === 'number' && Number.isInteger(c) && c > 0) return c;
  return null;
}

export function topicNames(sealed: unknown, service: TopicServiceRecord[]): TopicNames {
  const byId = new Map<number, TopicName>();
  const fromArchive = new Map<number, { title: string; at: number; closed?: boolean }>();
  const at = (r: TopicServiceRecord): number => (r.date ? Date.parse(r.date) || 0 : 0);
  for (const r of [...service].sort((a, b) => at(a) - at(b) || (a.msgId ?? 0) - (b.msgId ?? 0))) {
    const kind = r.event?.kind ?? r.action;
    const title = typeof r.event?.title === 'string' ? r.event.title : typeof r.actionTitle === 'string' ? r.actionTitle : undefined;
    if (kind === 'topic_created' && typeof r.msgId === 'number' && title) {
      fromArchive.set(r.msgId, { title, at: at(r) });
    } else if (kind === 'topic_edited') {
      const topic = knownTopic(r.topicId);
      if (topic !== null && title) fromArchive.set(topic, { title, at: at(r) });
    }
  }
  for (const [id, { title }] of fromArchive) byId.set(id, { title });
  const body = sealed && typeof sealed === 'object' ? (sealed as { topics?: unknown; at?: unknown }) : null;
  const listed = Array.isArray(body?.topics) ? (body?.topics as Array<Record<string, unknown>>) : null;
  if (listed) {
    for (const t of listed) {
      if (typeof t?.id !== 'number' || t.id <= 0) continue;
      const title = typeof t.title === 'string' && t.title ? t.title : byId.get(t.id)?.title ?? (t.id === GENERAL_TOPIC ? GENERAL_TITLE : '');
      byId.set(t.id, {
        title,
        ...(t.closed === true ? { closed: true } : {}),
        ...(t.pinned === true ? { pinned: true } : {}),
        ...(t.hidden === true ? { hidden: true } : {}),
      });
    }
  }
  if (!byId.has(GENERAL_TOPIC)) byId.set(GENERAL_TOPIC, { title: GENERAL_TITLE });
  return {
    byId,
    from: listed ? 'telegram' : fromArchive.size ? 'archive' : null,
    telegramAt: listed && typeof body?.at === 'string' ? body.at : null,
  };
}

export function topicTitle(names: TopicNames | null | undefined, topicId: number | null): string | null {
  if (topicId === null) return null;
  const title = names?.byId.get(topicId)?.title;
  if (title) return title;
  return topicId === GENERAL_TOPIC ? GENERAL_TITLE : null;
}

export function summarizeTopics(
  rows: Iterable<{ topic: number | null; ms: number; service: boolean }>,
  names: TopicNames | null,
): { topics: TopicSummary[]; unsorted: { messages: number; lastAt: string | null } } {
  const held = new Map<number, { messages: number; last: number }>();
  let unsortedMessages = 0;
  let unsortedLast = 0;
  for (const r of rows) {
    if (r.topic === null) {
      if (!r.service) unsortedMessages += 1;
      if (r.ms > unsortedLast) unsortedLast = r.ms;
      continue;
    }
    let t = held.get(r.topic);
    if (!t) held.set(r.topic, (t = { messages: 0, last: 0 }));
    if (!r.service) t.messages += 1;
    if (r.ms > t.last) t.last = r.ms;
  }
  for (const id of names?.byId.keys() ?? []) if (!held.has(id)) held.set(id, { messages: 0, last: 0 });
  const iso = (ms: number): string | null => (ms > 0 ? new Date(ms).toISOString() : null);
  const topics = [...held.entries()]
    .map(([topicId, t]): TopicSummary => {
      const name = names?.byId.get(topicId);
      return {
        topicId,
        title: topicTitle(names, topicId),
        messages: t.messages,
        lastAt: iso(t.last),
        ...(name?.closed ? { closed: true } : {}),
        ...(name?.pinned ? { pinned: true } : {}),
        ...(name?.hidden ? { hidden: true } : {}),
      };
    })
    .sort((a, b) => (b.lastAt ? Date.parse(b.lastAt) : 0) - (a.lastAt ? Date.parse(a.lastAt) : 0) || a.topicId - b.topicId);
  return { topics, unsorted: { messages: unsortedMessages, lastAt: iso(unsortedLast) } };
}

export function topicMatches(filter: number | undefined, topic: number | null): boolean {
  if (filter === undefined) return true;
  return filter === UNSORTED_TOPIC ? topic === null : topic === filter;
}
