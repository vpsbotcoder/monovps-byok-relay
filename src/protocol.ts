export const version = '1.5.0';
export const windowMs = 60_000;
export const maxBody = 128 * 1024;
export const header = {
  key: 'x-monovps-key-id',
  timestamp: 'x-monovps-timestamp',
  nonce: 'x-monovps-nonce',
  signature: 'x-monovps-signature',
  relay: 'x-monovps-relay-id',
  error: 'x-monovps-relay-error',
} as const;
export const encoder = new TextEncoder();
export const keyIdPattern = /^[a-f0-9]{64}$/;
export const noncePattern = /^[a-f0-9]{32}$/;
export type Provider = 'hetzner' | 'digitalocean';
export const minimumRelayVersionForVolumes = '1.4.0';
export const minimumRelayLeaseVersions = {
  hetzner: '1.3.0',
  digitalocean: '1.4.0',
} as const satisfies Record<Provider, string>;
/** The first version whose `/v1/info` can advertise `leaseOnly: true`. */
export const minimumRelayVersionForLeaseOnly = '1.5.0';

export function relayVersionAtLeast(version: string, minimum: string) {
  const parts = version.split('.').map(Number);
  const required = minimum.split('.').map(Number);
  const difference = required.findIndex((part, index) => part !== parts[index]);
  return difference === -1 || parts[difference]! > required[difference]!;
}
export const native = {
  hetzner: 'https://api.hetzner.cloud',
  digitalocean: 'https://api.digitalocean.com',
} as const;
export type Guardrails = {
  plans: string[];
  regions: string[];
  maxServers: number;
  requiredLabel: string;
  recoveryPoints?: boolean;
  /** Advertised only when the operator set `LEASE_ONLY=true`. Absent means the relay is not lease-only. */
  leaseOnly?: boolean;
};

export function reject(status: number, code: string) {
  return Response.json(
    { error: code },
    { status, headers: { [header.error]: code, 'cache-control': 'no-store' } },
  );
}

export function base64(bytes: ArrayBuffer | Uint8Array): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

export function bytes(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[a-zA-Z0-9+/]+={0,2}$/.test(value)) throw new Error('Invalid base64');
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

export async function sha256(bytes: BufferSource): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

export async function requestMessage(
  method: string,
  url: URL,
  body: BufferSource,
  timestamp: string,
  nonce: string,
  relay: string,
  keyId: string,
) {
  return encoder.encode(
    JSON.stringify([
      'monovps-relay-request-v1',
      method,
      url.pathname,
      url.search.slice(1),
      await sha256(body),
      timestamp,
      nonce,
      relay,
      keyId,
    ]),
  );
}

export async function infoMessage(body: BufferSource, nonce: string, relay: string) {
  return encoder.encode(
    JSON.stringify(['monovps-relay-info-v1', await sha256(body), nonce, relay]),
  );
}
