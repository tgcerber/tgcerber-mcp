#!/usr/bin/env node
/**
 * tgcerber-mcp — the local bridge.
 *
 * Runs as an MCP server over stdio for Claude Desktop or Claude Code. stdout is the protocol, so
 * every diagnostic goes to stderr.
 *
 * Configuration is environment-only, because MCP clients launch this process with no terminal:
 *   TGCERBER_ARCHIVE_URL          the archive endpoint from the console (required)
 *   TGCERBER_TOKEN                the connection token from the console (required)
 *   TGCERBER_VAULT_PASSWORD       the organization archive password (this, or the next)
 *   TGCERBER_VAULT_PASSWORD_FILE  a file whose first line is that password
 *   TGCERBER_REFRESH_SECONDS      how often to re-fetch the archive list while serving (default 30)
 *
 * `--check` fetches the bundle, unwraps the key, prints what is readable, and exits — a way to
 * verify the setup before involving an MCP client.
 */
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createRequire } from 'node:module';
import { ArchiveClient } from './archive-client.js';
import { config, fail, openVault } from './open.js';
import { createServer } from './server.js';
import type { AccountListing } from './vault.js';

const VERSION: string = (createRequire(import.meta.url)('../package.json') as { version: string }).version;

function describeArchive(a: AccountListing): string {
  if (a.loadError) return `NOT LOADED: ${a.loadError}`;
  const s = a.archive;
  const left = !a.notInBundle
    ? []
    : [a.objects === undefined ? `${a.notInBundle} records could not be opened, some deletions or old messages may be missing` : `${a.notInBundle} messages readable from the index only`];
  if (!s) return [a.objects === undefined ? `${a.chats} chats` : `${a.objects} objects`, ...left].join(' · ');
  const parts = [`${s.messages} messages`, `${s.media} media`, `${Math.round(s.bytes / 1024 / 1024)} MB`];
  if (s.running) {
    parts.push(`READING HISTORY ${s.running.dialogsDone}${s.running.dialogsTotal ? `/${s.running.dialogsTotal}` : ''} chats`);
  } else if (s.updatedAt) {
    parts.push(`last message ${s.updatedAt}`);
  }
  if (s.liveArchive) parts.push('live');
  parts.push(...left);
  return parts.join(' · ');
}

async function main(): Promise<void> {
  const args = new Set(process.argv.slice(2));
  if (args.has('--version') || args.has('-v')) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (args.has('--help') || args.has('-h')) {
    process.stdout.write(
      [
        `tgcerber-mcp ${VERSION}`,
        'Local MCP bridge for TG Cerber for Business archives.',
        '',
        'Environment:',
        '  TGCERBER_ARCHIVE_URL           archive endpoint from the console',
        '  TGCERBER_TOKEN                 connection token from the console',
        '  TGCERBER_VAULT_PASSWORD        organization archive password',
        '  TGCERBER_VAULT_PASSWORD_FILE   or a file whose first line is the password',
        '  TGCERBER_REFRESH_SECONDS       least seconds between re-fetches of the archive list while serving (default 30)',
        '  TGCERBER_IDLE_SECONDS          release the archive from memory after this long without a tool call (default 900, 0 = never)',
        '',
        'Flags:',
        '  --check     verify the connection and password, print readable accounts, exit',
        '  --version   print the version',
        '',
        'Tools served: list_accounts, list_folders, list_chats, list_topics, list_chat_members,',
        '              get_chat_messages, search_messages, get_message_history, get_media',
        '',
      ].join('\n'),
    );
    return;
  }

  const cfg = config();

  if (args.has('--check')) {
    process.stderr.write('tgcerber-mcp: asking the server for the archive list\n');
    const vault = await openVault(cfg);
    process.stderr.write(`tgcerber-mcp: bundle received: ${vault.organization.name}, ${vault.accounts.length} account(s); loading them\n`);
    await vault.warmUp();
    const accounts = await vault.listAccounts({ waitMs: 0 });
    process.stderr.write(`tgcerber-mcp: ${vault.organization.name} (${vault.organization.orgId}) — ${accounts.length} readable account(s)\n`);
    for (const a of accounts) process.stderr.write(`  ${a.name}  ${a.phoneNumber}  ${a.account}  ${describeArchive(a)}\n`);
    const failed = accounts.filter(a => a.loadError).length;
    if (failed) fail(`${failed} account(s) could not be loaded`);
    return;
  }

  const archive = new ArchiveClient(cfg.idleMs);
  const server = createServer(work => archive.use(work), VERSION);
  await server.connect(new StdioServerTransport());
  process.stderr.write('tgcerber-mcp: connected over stdio; the archive opens on the first tool call\n');
}

main().catch(error => fail(error instanceof Error ? error.message : String(error)));
