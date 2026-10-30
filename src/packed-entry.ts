import type { ManifestEntry } from './vault.js';

const ABSENT = 0xffffffff;
const NULL = 0xfffffffe;
const PACKED_FIELDS = ['msgKey', 'text', 'date', 'editDate', 'fileName', 'mediaKey'] as const;
const HEADER_BYTES = PACKED_FIELDS.length * 4;

export type Intern = (value: string) => string;

export class PackedEntry implements ManifestEntry {
  declare deletedAt?: string | null;
  declare versions?: ManifestEntry[];
  declare editDateOverride?: string | null;

  constructor(
    private readonly bytes: Buffer,
    private readonly at: number,
    public type: string,
    public chatTitle: string,
    public chatId: string | number | null | undefined,
    public chatType: string | null | undefined,
    public msgId: number | null | undefined,
    public sender: string | null | undefined,
    public senderId: number | null | undefined,
    public senderUsername: string | null | undefined,
    public outgoing: boolean | undefined,
    public mediaType: string | null | undefined,
    public more: boolean | undefined,
    public topicId: number | null | undefined,
    public members: number | undefined,
  ) {}

  get msgKey(): string {
    return this.field(0) ?? '';
  }

  get text(): string | undefined {
    return this.field(1) as string | undefined;
  }

  get date(): string | null | undefined {
    return this.field(2);
  }

  get editDate(): string | null | undefined {
    return Object.hasOwn(this, 'editDateOverride') ? this.editDateOverride : this.field(3);
  }

  set editDate(value: string | null | undefined) {
    this.editDateOverride = value;
  }

  get fileName(): string | null | undefined {
    return this.field(4);
  }

  get mediaKey(): string | null {
    return this.field(5) ?? null;
  }

  private field(index: number): string | null | undefined {
    let start = this.at + HEADER_BYTES;
    for (let i = 0; i < index; i++) {
      const length = this.bytes.readUInt32LE(this.at + i * 4);
      if (length < NULL) start += length;
    }
    const length = this.bytes.readUInt32LE(this.at + index * 4);
    if (length === ABSENT) return undefined;
    if (length === NULL) return null;
    return this.bytes.toString('utf8', start, start + length);
  }
}

function packable(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return value;
  return typeof value === 'string' ? value : String(value);
}

export function packEntries(entries: ManifestEntry[], intern: Intern): PackedEntry[] {
  const values = entries.map(e => PACKED_FIELDS.map(field => packable(e[field])));
  const sizes = values.map(row => row.map(v => (typeof v === 'string' ? Buffer.byteLength(v, 'utf8') : 0)));
  const total = sizes.reduce((sum, row) => sum + HEADER_BYTES + row.reduce((a, b) => a + b, 0), 0);
  const bytes = Buffer.allocUnsafeSlow(total);
  const shared = <T>(v: T): T => (typeof v === 'string' ? (intern(v) as T) : v);
  let at = 0;
  return entries.map((e, i) => {
    const row = values[i]!;
    const size = sizes[i]!;
    const start = at;
    let cursor = at + HEADER_BYTES;
    row.forEach((v, f) => {
      bytes.writeUInt32LE(v === undefined ? ABSENT : v === null ? NULL : size[f]!, start + f * 4);
      if (typeof v === 'string') cursor += bytes.write(v, cursor, 'utf8');
    });
    at = cursor;
    return new PackedEntry(
      bytes,
      start,
      shared(e.type),
      shared(e.chatTitle),
      shared(e.chatId),
      shared(e.chatType),
      e.msgId,
      shared(e.sender),
      e.senderId,
      shared(e.senderUsername),
      e.outgoing,
      shared(e.mediaType),
      e.more,
      e.topicId,
      e.members,
    );
  });
}

export function withFold<T extends ManifestEntry>(entry: T, deletedAt: string | null | undefined, versions: ManifestEntry[] | undefined): T {
  const copy = Object.assign(Object.create(Object.getPrototypeOf(entry) as object) as T, entry);
  copy.deletedAt = deletedAt;
  copy.versions = versions;
  return copy;
}
