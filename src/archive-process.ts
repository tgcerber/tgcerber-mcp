import { config, openVault } from './open.js';
import type { ArchiveReply, ArchiveRequest } from './archive-client.js';

const send = (reply: ArchiveReply): void => {
  process.send?.(reply);
};

const opening = openVault(config());
opening.then(
  vault => {
    process.stderr.write(`tgcerber-mcp: serving ${vault.accounts.length} account(s) of ${vault.organization.name} over stdio\n`);
    void vault.warmUp();
  },
  error => {
    const reason = error instanceof Error ? error.message : String(error);
    process.stderr.write(`tgcerber-mcp: cannot open the archive: ${reason}\n`);
    send({ failed: reason });
    setImmediate(() => process.exit(1));
  },
);

process.on('message', async (request: ArchiveRequest) => {
  try {
    const vault = (await opening) as unknown as Record<string, unknown>;
    const method = vault[request.method];
    if (typeof method !== 'function') throw new Error(`The archive has no operation "${request.method}".`);
    send({ id: request.id, result: await (method as (...args: unknown[]) => Promise<unknown>).apply(vault, request.args) });
  } catch (error) {
    send({ id: request.id, error: error instanceof Error ? error.message : String(error) });
  }
});

process.on('disconnect', () => process.exit(0));
