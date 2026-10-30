import { type ChildProcess, fork } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import type { Vault } from './vault.js';

export interface ArchiveRequest {
  id: number;
  method: string;
  args: unknown[];
}

export type ArchiveReply = { id: number; result?: unknown; error?: string } | { failed: string };

interface Running {
  child: ChildProcess;
  pending: Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void }>;
  failure: string | null;
}

const ENTRY = fileURLToPath(new URL('./archive-process.js', import.meta.url));

export class ArchiveClient {
  private running: Running | null = null;
  private nextId = 1;
  private active = 0;
  private lastUse = Date.now();
  private readonly vault = new Proxy({} as Vault, {
    get: (_, method) => (method === 'then' || typeof method !== 'string' ? undefined : (...args: unknown[]) => this.call(method, args)),
  });

  constructor(private readonly idleMs: number) {
    if (idleMs > 0) setInterval(() => this.releaseIfIdle(), Math.min(60_000, Math.max(1_000, idleMs / 2))).unref();
  }

  async use<T>(work: (vault: Vault) => Promise<T>): Promise<T> {
    this.active += 1;
    this.lastUse = Date.now();
    try {
      return await work(this.vault);
    } finally {
      this.active -= 1;
      this.lastUse = Date.now();
    }
  }

  private call(method: string, args: unknown[]): Promise<unknown> {
    const running = this.running ?? this.start();
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      running.pending.set(id, { resolve, reject });
      running.child.send({ id, method, args } satisfies ArchiveRequest);
    });
  }

  private start(): Running {
    process.stderr.write('tgcerber-mcp: opening the archive\n');
    const child = fork(ENTRY, [], { stdio: ['ignore', 'ignore', 'inherit', 'ipc'] });
    const running: Running = { child, pending: new Map(), failure: null };
    child.on('message', (reply: ArchiveReply) => {
      if ('failed' in reply) {
        running.failure = reply.failed;
        return;
      }
      const waiting = running.pending.get(reply.id);
      if (!waiting) return;
      running.pending.delete(reply.id);
      if (reply.error !== undefined) waiting.reject(new Error(reply.error));
      else waiting.resolve(reply.result);
    });
    child.on('exit', code => {
      if (this.running === running) this.running = null;
      const reason = running.failure ?? `The archive process stopped (exit code ${code}); the next call starts it again.`;
      for (const waiting of running.pending.values()) waiting.reject(new Error(reason));
      running.pending.clear();
    });
    this.running = running;
    return running;
  }

  private releaseIfIdle(): void {
    const running = this.running;
    if (!running || this.active > 0 || running.pending.size > 0 || Date.now() - this.lastUse < this.idleMs) return;
    this.running = null;
    running.child.kill();
    process.stderr.write(`tgcerber-mcp: no tool call for ${Math.round(this.idleMs / 1000)} s, archive released from memory\n`);
  }
}
