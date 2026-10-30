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
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from './server.js';
import { type AccountListing, Vault, WrongPasswordError, fetchBundle } from './vault.js';

const VERSION: string = (createRequire(import.meta.url)('../package.json') as { version: string }).version;

function fail(message: string): never {
  process.stderr.write(`tgcerber-mcp: ${message}\n`);
  process.exit(1);
}

function config(): { archiveUrl: string; token: string; password: string; refreshMs: number } {
  const archiveUrl = process.env['TGCERBER_ARCHIVE_URL']?.trim();
  const token = process.env['TGCERBER_TOKEN']?.trim();
  let password = process.env['TGCERBER_VAULT_PASSWORD'];
  const passwordFile = process.env['TGCERBER_VAULT_PASSWORD_FILE']?.trim();
  if (!password && passwordFile) {
    try {
      password = readFileSync(passwordFile, 'utf8').split(/\r?\n/)[0];
    } catch {
      fail(`cannot read TGCERBER_VAULT_PASSWORD_FILE (${passwordFile})`);
    }
  }
  if (!archiveUrl) fail('TGCERBER_ARCHIVE_URL is not set');
  if (!token) fail('TGCERBER_TOKEN is not set');
  if (!password) fail('set TGCERBER_VAULT_PASSWORD or TGCERBER_VAULT_PASSWORD_FILE');
  const refreshSeconds = Number(process.env['TGCERBER_REFRESH_SECONDS'] ?? '30');
  const refreshMs = Number.isFinite(refreshSeconds) && refreshSeconds >= 5 ? refreshSeconds * 1000 : 30_000;
  return { archiveUrl, token, password, refreshMs };
}

async function open({ archiveUrl, token, password, refreshMs }: ReturnType<typeof config>): Promise<Vault> {
  const started = Date.now();
  const bundle = await fetchBundle(archiveUrl, token);
  const fetchMs = Date.now() - started;
  try {
    // The bundle is fetched again while serving, so an archive that grows after the bridge started
    // — the live tap seals messages every few seconds — is read as it is now, not as it was.
    return await Vault.open(bundle, password, { refetch: () => fetchBundle(archiveUrl, token), refreshMs, fetchMs });
  } catch (error) {
    if (error instanceof WrongPasswordError) throw new Error('wrong archive password');
    throw error;
  }
}

function describeArchive(a: AccountListing): string {
  const s = a.archive;
  if (!s) return `${a.objects} objects`;
  const parts = [`${s.messages} messages`, `${s.media} media`, `${Math.round(s.bytes / 1024 / 1024)} MB`];
  if (s.running) {
    parts.push(`READING HISTORY ${s.running.dialogsDone}${s.running.dialogsTotal ? `/${s.running.dialogsTotal}` : ''} chats`);
  } else if (s.updatedAt) {
    parts.push(`last message ${s.updatedAt}`);
  }
  if (s.liveArchive) parts.push('live');
  if (a.notInBundle) parts.push(`${a.notInBundle} messages readable from the index only`);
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
    const vault = await open(cfg);
    await vault.warmUp();
    const accounts = await vault.listAccounts();
    process.stderr.write(`tgcerber-mcp: ${vault.organization.name} (${vault.organization.orgId}) — ${accounts.length} readable account(s)\n`);
    for (const a of accounts) process.stderr.write(`  ${a.name}  ${a.phoneNumber}  ${a.account}  ${describeArchive(a)}\n`);
    return;
  }

  let opening: Promise<Vault> | null = null;
  const vault = (): Promise<Vault> => {
    if (!opening) {
      process.stderr.write('tgcerber-mcp: opening the archive\n');
      const attempt = open(cfg);
      opening = attempt;
      attempt.then(
        v => {
          process.stderr.write(`tgcerber-mcp: serving ${v.accounts.length} account(s) of ${v.organization.name} over stdio\n`);
          void v.warmUp();
        },
        error => {
          process.stderr.write(`tgcerber-mcp: cannot open the archive: ${error instanceof Error ? error.message : String(error)}\n`);
          if (opening === attempt) opening = null;
        },
      );
    }
    return opening;
  };
  const server = createServer(vault, VERSION);
  await server.connect(new StdioServerTransport());
  process.stderr.write('tgcerber-mcp: connected over stdio; the archive opens on the first tool call\n');
}

main().catch(error => fail(error instanceof Error ? error.message : String(error)));
