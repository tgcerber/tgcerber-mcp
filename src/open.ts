import { readFileSync } from 'node:fs';
import { Vault, WrongPasswordError, fetchBundle, fetchLinks, linksUrl } from './vault.js';

export interface Config {
  archiveUrl: string;
  token: string;
  password: string;
  refreshMs: number;
  idleMs: number;
}

export function fail(message: string): never {
  process.stderr.write(`tgcerber-mcp: ${message}\n`);
  process.exit(1);
}

export function config(): Config {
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
  const idleSeconds = Number(process.env['TGCERBER_IDLE_SECONDS'] ?? '900');
  const idleMs = Number.isFinite(idleSeconds) && idleSeconds >= 0 ? idleSeconds * 1000 : 900_000;
  return { archiveUrl, token, password, refreshMs, idleMs };
}

export async function openVault({ archiveUrl, token, password, refreshMs }: Config): Promise<Vault> {
  const started = Date.now();
  const bundle = await fetchBundle(archiveUrl, token);
  const fetchMs = Date.now() - started;
  if (bundle.links === 'ondemand') linksUrl(archiveUrl);
  try {
    // The bundle is fetched again while serving, so an archive that grows after the bridge started
    // — the live tap seals messages every few seconds — is read as it is now, not as it was.
    return await Vault.open(bundle, password, {
      refetch: () => fetchBundle(archiveUrl, token),
      links: (employeeId, keys) => fetchLinks(archiveUrl, token, employeeId, keys),
      refreshMs,
      fetchMs,
    });
  } catch (error) {
    if (error instanceof WrongPasswordError) throw new Error('wrong archive password');
    throw error;
  }
}
