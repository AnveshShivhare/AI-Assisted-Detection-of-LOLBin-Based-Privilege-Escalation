import dns from 'node:dns/promises';
import net from 'node:net';
import type { SiemAlert, WebhookStatus } from '../core/types';

const TIMEOUT_MS = 4000;

const privateRanges = new net.BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
] as const) {
  privateRanges.addSubnet(address, prefix, 'ipv4');
}
for (const [address, prefix] of [
  ['::', 127],
  ['fc00::', 7],
  ['fe80::', 10],
] as const) {
  privateRanges.addSubnet(address, prefix, 'ipv6');
}

export function isPrivateAddress(address: string): boolean {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1];
  if (mapped) return privateRanges.check(mapped, 'ipv4');
  return privateRanges.check(address, net.isIPv6(address) ? 'ipv6' : 'ipv4');
}

/**
 * Checks a webhook target. The web console can set this URL, so by default it may not point into
 * the server's own network. A lab Wazuh or Shuffle on a private address needs the operator to set
 * SIEM_WEBHOOK_ALLOW_PRIVATE=true in the environment.
 */
export async function checkWebhookTarget(
  raw: string,
  allowPrivate = process.env.SIEM_WEBHOOK_ALLOW_PRIVATE === 'true'
): Promise<{ ok: true; url: URL } | { ok: false; reason: string }> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'Not a valid URL.' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, reason: 'Only http and https webhooks are supported.' };
  }
  if (allowPrivate) return { ok: true, url };
  const host = url.hostname.replace(/^\[|\]$/g, '');
  let addresses: string[];
  try {
    addresses = net.isIP(host)
      ? [host]
      : (await dns.lookup(host, { all: true })).map((a) => a.address);
  } catch {
    return { ok: false, reason: `Could not resolve ${host}.` };
  }
  if (addresses.some(isPrivateAddress)) {
    return {
      ok: false,
      reason:
        'That address is private. For a lab SIEM, start the server with SIEM_WEBHOOK_ALLOW_PRIVATE=true.',
    };
  }
  return { ok: true, url };
}

export async function deliverWebhook(
  url: string,
  alert: SiemAlert
): Promise<{ status: WebhookStatus; detail?: string }> {
  if (!url) return { status: 'disabled' };
  const target = await checkWebhookTarget(url);
  if (!target.ok) return { status: 'failed', detail: target.reason };
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  // Splunk HEC and most SOAR endpoints authenticate with a header; it stays on the server.
  if (process.env.SIEM_WEBHOOK_AUTH) headers.Authorization = process.env.SIEM_WEBHOOK_AUTH;
  try {
    const response = await fetch(target.url, {
      method: 'POST',
      headers,
      body: JSON.stringify(alert),
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return response.ok
      ? { status: 'sent', detail: `HTTP ${response.status}` }
      : { status: 'failed', detail: `HTTP ${response.status}` };
  } catch (error) {
    const cause = error instanceof Error ? ((error.cause as Error)?.message ?? error.message) : '';
    return { status: 'failed', detail: cause.slice(0, 120) || 'Network error' };
  }
}
