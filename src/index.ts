import { DurableObject } from 'cloudflare:workers';
import { LeaseLedger, hasLeaseMarker, leaseIdPattern, leasePath } from './lease';
import {
  base64,
  bytes,
  encoder,
  header,
  infoMessage,
  keyIdPattern,
  maxBody,
  native,
  noncePattern,
  reject,
  requestMessage,
  sha256,
  version,
  windowMs,
  type Provider,
  type Guardrails,
} from './protocol';
import {
  acceptAction,
  acceptCreate,
  acceptVolumeAction,
  guardrails,
  hasLabel,
  keyPath,
  leaseOnly,
  policy,
  prepareVolumeCreate,
  record,
  rule,
  serverPath,
  validHetznerOwner,
  validVolumeId,
  volumePath,
} from './policy';
import {
  allowedDigitalOceanBackupPolicy,
  backupLabels,
  backupOwnerLabel,
  observedSnapshot,
  snapshotBinding,
} from './recovery';
import {
  digitalOceanPasswordSuppressionFingerprint,
  isPasswordSuppressionPublicKey,
  passwordSuppressionKeyName,
  passwordSuppressionPublicKey,
} from './password-suppression-key';

interface Env {
  PROVIDER: Provider;
  ALLOWED_PLANS: string;
  ALLOWED_REGIONS: string;
  MAX_SERVERS: string;
  LEASE_MIN_TTL_SECONDS?: string;
  LEASE_MAX_TTL_SECONDS?: string;
  ALLOW_RECOVERY_POINTS?: string;
  LEASE_ONLY?: string;
  REQUIRED_LABEL: string;
  HETZNER_SENTINEL_ID: string;
  CLOUD_API_TOKEN?: string;
  CLOUD_API_TOKEN_STORE?: { get(): Promise<string> };
  MONOVPS_PUBLIC_KEY: string;
  MONOVPS_CONNECTION_ID: string;
  RELAY_STATE: DurableObjectNamespace<RelayState>;
}

async function bodyBytes(request: Request) {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const buffer = new Uint8Array(maxBody);
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return buffer.subarray(0, length);
      if (length + value.byteLength > maxBody) throw new Error('Request too large');
      buffer.set(value, length);
      length += value.byteLength;
    }
  } finally {
    await reader.cancel();
  }
}

async function authenticate(request: Request, url: URL, body: Uint8Array<ArrayBuffer>, env: Env) {
  const keyId = request.headers.get(header.key) ?? '';
  const timestamp = request.headers.get(header.timestamp) ?? '';
  const nonce = request.headers.get(header.nonce) ?? '';
  const signature = request.headers.get(header.signature) ?? '';
  const relay = request.headers.get(header.relay);
  if (!keyIdPattern.test(env.MONOVPS_CONNECTION_ID)) return false;
  if (
    !keyIdPattern.test(keyId) ||
    !noncePattern.test(nonce) ||
    !/^\d{13}$/.test(timestamp) ||
    Math.abs(Date.now() - Number(timestamp)) > windowMs ||
    relay !== `${url.origin}#${env.MONOVPS_CONNECTION_ID}`
  )
    return false;
  for (const encoded of env.MONOVPS_PUBLIC_KEY.split(',').slice(0, 4)) {
    const raw = bytes(encoded.trim());
    if ((await sha256(raw)) !== keyId) continue;
    const publicKey = await crypto.subtle.importKey('raw', raw, 'Ed25519', false, ['verify']);
    return crypto.subtle.verify(
      'Ed25519',
      publicKey,
      bytes(signature),
      await requestMessage(request.method, url, body, timestamp, nonce, relay, keyId),
    );
  }
  return false;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const state = env.RELAY_STATE.getByName('relay');
    if (url.pathname === '/v1/info' && request.method === 'GET') {
      const nonce = url.searchParams.get('nonce') ?? '';
      if (!noncePattern.test(nonce) || [...url.searchParams.keys()].join() !== 'nonce')
        return reject(400, 'invalid_challenge');
      return state.info(nonce, url.origin).catch(() => reject(503, 'relay_unavailable'));
    }
    const body = await bodyBytes(request).catch(() => null);
    if (!body) return reject(413, 'request_too_large');
    if (!(await authenticate(request, url, body, env).catch(() => false)))
      return reject(401, 'invalid_signature');
    const nonce = request.headers.get(header.nonce)!;
    const expires = Number(request.headers.get(header.timestamp)) + windowMs + 1;
    return state
      .forward(nonce, expires, request.method, url.pathname + url.search, body)
      .catch(() => reject(503, 'relay_unavailable'));
  },
} satisfies ExportedHandler<Env>;

function providerResponse(response: Response) {
  if (response.status >= 300 && response.status < 400) return reject(502, 'provider_redirect');
  const headers = new Headers({ 'cache-control': 'no-store' });
  for (const name of [
    'content-type',
    'ratelimit-limit',
    'ratelimit-reset',
    'ratelimit-remaining',
    'retry-after',
  ]) {
    const value = response.headers.get(name);
    if (value) headers.set(name, value);
  }
  return new Response(response.body, { status: response.status, headers });
}

type Json = NonNullable<ReturnType<typeof record>>;

/**
 * The native operations a lease-only relay still permits. Leases own their server lifecycle, so
 * passthrough is limited to what identity verification, the ledger and recovery delivery need:
 * account identity, the fixed catalog, metadata for the exact image a lease creates from, the
 * identity sentinel, and reads of the fixed password-suppression public key. Every other mutation
 * and broad account read stays denied.
 */
function leaseOnlyAllowed(
  provider: Provider,
  method: string,
  url: URL,
  sentinelId: string,
): boolean {
  const path = url.pathname;
  if (method === 'POST') return path === keyPath(provider) && !url.search;
  if (provider === 'hetzner') {
    if (method !== 'GET') return false;
    if (
      [
        // Identity-proof metadata the existing handlers pin to the fixed IDs below.
        '/v1/pricing',
        '/v1/images',
        ...(/^[1-9][0-9]{0,15}$/.test(sentinelId) ? [`/v1/placement_groups/${sentinelId}`] : []),
      ].includes(path)
    )
      return !url.search;
    // The adapter's exact name lookup for the fixed suppression key, nothing else.
    return (
      path === keyPath(provider) &&
      url.search === '?name=' + encodeURIComponent(passwordSuppressionKeyName)
    );
  }
  if (method === 'GET') {
    if (
      [
        '/v1/relay/account',
        `${keyPath(provider)}/${digitalOceanPasswordSuppressionFingerprint}`,
        '/v2/regions',
        '/v2/sizes',
      ].includes(path)
    )
      return true;
    if (path === '/v2/images')
      return (
        url.searchParams.get('type') === 'distribution' &&
        url.searchParams.getAll('type').length === 1 &&
        !url.searchParams.has('private')
      );
    return /^\/v2\/images\/[1-9][0-9]{0,15}$/.test(path);
  }
  return false;
}

function isOnlyPasswordSuppressionKey(body: Json | null) {
  return (
    !!body &&
    Object.keys(body).length === 2 &&
    body.name === passwordSuppressionKeyName &&
    body.public_key === passwordSuppressionPublicKey
  );
}

export class RelayState extends DurableObject<Env> {
  private mutation = Promise.resolve();
  private readonly leases: LeaseLedger;
  private get provider() {
    if (this.env.PROVIDER !== 'hetzner' && this.env.PROVIDER !== 'digitalocean')
      throw new Error('Invalid provider');
    return this.env.PROVIDER;
  }
  private get sql() {
    return this.ctx.storage.sql;
  }

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)',
    );
    this.sql.exec('CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(expires)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS servers (name TEXT PRIMARY KEY, id TEXT)');
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS keys_owned (id TEXT PRIMARY KEY, public_key TEXT NOT NULL)',
    );
    this.sql.exec('CREATE TABLE IF NOT EXISTS actions_owned (id TEXT PRIMARY KEY)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS primary_ips_owned (id TEXT PRIMARY KEY)');
    this.sql.exec(`CREATE TABLE IF NOT EXISTS recovery_sources (
      kind TEXT NOT NULL, marker TEXT NOT NULL, server_id TEXT NOT NULL, PRIMARY KEY (kind, marker)
    )`);
    this.leases = new LeaseLedger(ctx.storage, env, this.provider, (path, method, body) =>
      this.upstream(this.url(path), method, body),
    );
  }

  async info(nonce: string, origin: string) {
    if (!keyIdPattern.test(this.env.MONOVPS_CONNECTION_ID))
      return reject(503, 'connection_id_required');
    const { privateKey, publicKey } = await this.ctx.blockConcurrencyWhile(async () => {
      const saved = await this.ctx.storage.get<{ privateKey: string; publicKey: string }>(
        'info-key',
      );
      if (saved) return saved;
      const keys = (await crypto.subtle.generateKey('Ed25519', true, [
        'sign',
        'verify',
      ])) as CryptoKeyPair;
      const value = {
        privateKey: base64(
          (await crypto.subtle.exportKey('pkcs8', keys.privateKey)) as ArrayBuffer,
        ),
        publicKey: base64((await crypto.subtle.exportKey('raw', keys.publicKey)) as ArrayBuffer),
      };
      await this.ctx.storage.put('info-key', value);
      return value;
    });
    const limits = guardrails(this.env);
    // Keep the hashed policy stable across an upgrade so release installs stay validator-compatible.
    const policyHash = await sha256(
      encoder.encode(JSON.stringify([version, policy[this.provider]])),
    );
    const body = encoder.encode(
      JSON.stringify({
        version,
        provider: this.provider,
        guardrails: limits,
        policyHash,
        relayId: `${origin}#${this.env.MONOVPS_CONNECTION_ID}`,
        publicKey,
        keyId: await sha256(bytes(publicKey)),
        ...(this.provider === 'hetzner' ? { sentinelId: this.env.HETZNER_SENTINEL_ID } : {}),
      }),
    );
    const key = await crypto.subtle.importKey('pkcs8', bytes(privateKey), 'Ed25519', false, [
      'sign',
    ]);
    const signature = base64(
      await crypto.subtle.sign('Ed25519', key, await infoMessage(body, nonce, origin)),
    );
    return new Response(body, {
      headers: {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        [header.signature]: signature,
      },
    });
  }

  private async upstream(url: URL, method = 'GET', body?: Json) {
    if (url.origin !== native[this.provider]) throw new Error('Invalid upstream');
    const token = this.env.CLOUD_API_TOKEN_STORE
      ? await this.env.CLOUD_API_TOKEN_STORE.get()
      : this.env.CLOUD_API_TOKEN;
    if (!token) throw new Error('Missing provider credentials');
    return fetch(url.href, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(12_000),
      headers: {
        authorization: `Bearer ${token}`,
        accept: 'application/json',
        ...(body ? { 'content-type': 'application/json' } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  }

  private url(path: string) {
    return new URL(path, native[this.provider]);
  }

  private async managedServer(id: string, limits: Guardrails) {
    const response = await this.upstream(this.url(`${serverPath(this.provider)}/${id}`));
    if (!response.ok) return { response: providerResponse(response), server: null };
    const body = await response.clone().json<Json>();
    const server = record(body.server ?? body.droplet);
    if (!server || String(server.id) !== id || !hasLabel(this.provider, server, limits))
      return { response: reject(403, 'server_label_required'), server: null };
    if (this.provider === 'hetzner') {
      for (const kind of ['ipv4', 'ipv6']) {
        const ip = server.public_net?.[kind]?.id;
        if (Number.isSafeInteger(ip) && ip > 0)
          this.sql.exec('INSERT OR IGNORE INTO primary_ips_owned VALUES (?)', String(ip));
      }
    }
    const slot = this.sql.exec('SELECT id FROM servers WHERE name = ?', server.name).toArray()[0];
    if (slot?.id === null)
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ? AND id IS NULL', id, server.name);
    return { response: providerResponse(response), server };
  }

  private async createdAction(response: Response) {
    if (!response.ok || response.status === 204) return;
    const result = await response.clone().json<Json>();
    for (const action of [
      result.action,
      ...(Array.isArray(result.links?.actions) ? result.links.actions : []),
      ...(Array.isArray(result.next_actions) ? result.next_actions : []),
    ]) {
      if (Number.isSafeInteger(action?.id) && action.id > 0)
        this.sql.exec('INSERT OR IGNORE INTO actions_owned VALUES (?)', String(action.id));
    }
  }

  private recoveryServer(kind: string, marker: string) {
    return this.sql
      .exec<{
        server_id: string;
      }>('SELECT server_id FROM recovery_sources WHERE kind = ? AND marker = ?', kind, marker)
      .toArray()[0]?.server_id;
  }

  private retainRecovery(kind: string, marker: string, serverId: string) {
    this.sql.exec(
      'INSERT OR IGNORE INTO recovery_sources VALUES (?, ?, ?)',
      kind,
      marker,
      serverId,
    );
  }

  private pointServer(row: Json, type: 'snapshot' | 'backup') {
    if (type === 'snapshot') {
      const observed = observedSnapshot(this.provider, row);
      if (!observed) return undefined;
      const source = this.recoveryServer('snapshot', observed.marker);
      return observed.source === null || observed.source === source ? source : undefined;
    }
    if (row.type !== 'backup') return undefined;
    if (this.provider === 'digitalocean') return this.recoveryServer('backup', String(row.id));
    const source = String(row.bound_to ?? row.created_from?.id ?? '');
    return this.recoveryServer('backup-policy', source);
  }

  private async allowedImage(
    value: unknown,
    limits: Guardrails,
    target?: string,
    recoveryOnly = false,
  ) {
    const id = typeof value === 'string' || typeof value === 'number' ? String(value) : '';
    if (!/^[1-9][0-9]{0,15}$/.test(id)) return false;
    const ht = this.provider === 'hetzner';
    const response = await this.upstream(this.url(`/v${ht ? 1 : 2}/images/${id}`));
    if (!response.ok) return false;
    const { image } = await response.json<Json>();
    if (!image || String(image.id) !== id) return false;
    if (ht ? ['system', 'app'].includes(image.type) : image.public === true) return !recoveryOnly;
    if (!limits.recoveryPoints) return false;
    let source = this.pointServer(image, image.type === 'backup' ? 'backup' : 'snapshot');
    if (!source && !ht && image.type === 'snapshot') {
      const snapshot = await this.upstream(this.url('/v2/snapshots/' + id));
      if (!snapshot.ok) return false;
      const data = await snapshot.json<Json>();
      const row = record(data.snapshot);
      if (row && String(row.id) === id) source = this.pointServer(row, 'snapshot');
    }
    return !!source && (target ? target === source : image.type === 'snapshot');
  }

  private async snapshotDelete(url: URL) {
    const response = await this.upstream(url);
    if (!response.ok) return providerResponse(response);
    const value = await response.json<Json>();
    const row = record(value.image ?? value.snapshot);
    if (
      !row ||
      String(row.id) !== url.pathname.split('/').at(-1) ||
      !this.pointServer(row, 'snapshot') ||
      row.protection?.delete
    )
      return reject(403, 'snapshot_not_managed');
    return providerResponse(await this.upstream(url, 'DELETE'));
  }

  private async unusedDigitalOceanBackupPolicy(serverId: string) {
    const path = `/v2/droplets/${serverId}/backups`;
    const [policyResponse, listResponse] = await Promise.all([
      this.upstream(this.url(path + '/policy')),
      this.upstream(this.url(path + '?per_page=1')),
    ]);
    if (!policyResponse.ok || !listResponse.ok) return false;
    const [{ policy }, { backups, meta }] = await Promise.all([
      policyResponse.json<Json>(),
      listResponse.json<Json>(),
    ]);
    return (
      String(policy?.droplet_id) === serverId &&
      policy.backup_enabled === false &&
      Array.isArray(backups) &&
      backups.length === 0 &&
      meta?.total === 0
    );
  }

  private async recoveryAction(
    command: string | undefined,
    serverId: string,
    server: Json,
    body: Json,
    limits: Guardrails,
  ) {
    if (command === 'create_image' || command === 'snapshot') {
      if (
        !limits.recoveryPoints ||
        (command === 'create_image' &&
          (body.type !== 'snapshot' ||
            typeof body.description !== 'string' ||
            !body.description.trim() ||
            body.description.length > 255))
      )
        return false;
      const binding = snapshotBinding(this.provider, body, server.labels);
      if (!binding || this.recoveryServer('snapshot', binding)) return false;
      // Preserve origin evidence even if the native create acknowledgement is lost.
      this.retainRecovery('snapshot', binding, serverId);
    } else if (command === 'enable_backup' || command === 'enable_backups') {
      if (
        !limits.recoveryPoints ||
        (this.provider === 'hetzner'
          ? !validHetznerOwner(server.labels?.[backupOwnerLabel])
          : !allowedDigitalOceanBackupPolicy(body.backup_policy))
      )
        return false;
      if (!this.recoveryServer('backup-policy', serverId)) {
        const unused =
          this.provider === 'hetzner'
            ? server.backup_window === null
            : await this.unusedDigitalOceanBackupPolicy(serverId);
        if (!unused) return false;
        // Cleanup stays authorized if the provider accepts the change but loses the response.
        this.retainRecovery('backup-policy', serverId, serverId);
      }
    } else if (command === 'disable_backup' || command === 'disable_backups') {
      return !!this.recoveryServer('backup-policy', serverId);
    } else if (command === 'rebuild' || command === 'restore') {
      return this.allowedImage(body.image, limits, serverId, command === 'restore');
    }
    return true;
  }

  private async reclaimSlots(limits: Guardrails) {
    if (
      Number(this.sql.exec('SELECT COUNT(*) AS count FROM servers').one().count) < limits.maxServers
    )
      return;
    const slots = this.sql
      .exec<{ name: string; id: string }>(
        `SELECT name, id FROM servers WHERE id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM leases WHERE serverName = servers.name AND pruneAt IS NULL
      ) LIMIT 20`,
      )
      .toArray();
    for (const slot of slots) {
      const check = await this.upstream(this.url(`${serverPath(this.provider)}/${slot.id}`));
      if (check.status === 404)
        this.sql.exec('DELETE FROM servers WHERE name = ? AND id = ?', slot.name, slot.id);
      await check.body?.cancel();
    }
  }

  private async create(url: URL, body: Json, limits: Guardrails) {
    if (hasLeaseMarker(this.provider, body)) return reject(403, 'lease_managed');
    if (
      !acceptCreate(this.provider, body, limits) ||
      !(await this.allowedImage(body.image, limits))
    )
      return reject(403, 'create_guardrails');
    await this.reclaimSlots(limits);
    if (this.sql.exec('SELECT name FROM servers WHERE name = ?', body.name).toArray().length)
      return reject(409, 'create_already_reserved');
    if (
      Number(this.sql.exec('SELECT COUNT(*) AS count FROM servers').one().count) >=
      limits.maxServers
    )
      return reject(403, 'server_limit');
    this.sql.exec('INSERT INTO servers (name) VALUES (?)', body.name);
    const response = await this.upstream(url, 'POST', body);
    if ([400, 401, 403, 404, 422, 429].includes(response.status))
      this.sql.exec('DELETE FROM servers WHERE name = ? AND id IS NULL', body.name);
    if (response.ok) {
      const value = await response.clone().json<Json>();
      const server = record(value.server ?? value.droplet);
      if (
        !server ||
        !Number.isSafeInteger(server.id) ||
        server.id <= 0 ||
        server.name !== body.name ||
        !hasLabel(this.provider, server, limits)
      )
        return reject(502, 'create_outcome_unknown');
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ?', String(server.id), body.name);
      await this.createdAction(response);
    }
    return providerResponse(response);
  }

  private async sshKey(url: URL, method: string, body: Json) {
    const keys = keyPath(this.provider);
    if (method === 'POST') {
      const suppressionKey =
        body.name === passwordSuppressionKeyName &&
        body.public_key === passwordSuppressionPublicKey;
      if (
        Object.keys(body).some((key) => key !== 'name' && key !== 'public_key') ||
        typeof body.name !== 'string' ||
        (!suppressionKey && !/^mcbp-[a-z0-9-]{1,58}$/.test(body.name)) ||
        typeof body.public_key !== 'string' ||
        body.public_key.length > 8192 ||
        !/^ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(body.public_key)
      )
        return reject(403, 'key_policy');
      const response = await this.upstream(url, method, body);
      // The fixed provider key can be shared with other connections to the account.
      if (response.ok && !suppressionKey) {
        const { ssh_key } = await response.clone().json<Json>();
        if (Number.isSafeInteger(ssh_key?.id) && ssh_key.public_key === body.public_key)
          this.sql.exec(
            'INSERT OR IGNORE INTO keys_owned VALUES (?, ?)',
            String(ssh_key.id),
            body.public_key,
          );
      }
      return providerResponse(response);
    }
    const read = await this.upstream(url);
    if (!read.ok) return providerResponse(read);
    const { ssh_key } = await read.json<Json>();
    const owned = this.sql
      .exec('SELECT public_key FROM keys_owned WHERE id = ?', String(ssh_key?.id))
      .toArray()[0];
    if (!owned || owned.public_key !== ssh_key.public_key) return reject(403, 'key_not_managed');
    const response = await this.upstream(this.url(`${keys}/${ssh_key.id}`), 'DELETE');
    if (response.ok || response.status === 404)
      this.sql.exec('DELETE FROM keys_owned WHERE id = ?', String(ssh_key.id));
    return providerResponse(response);
  }

  private async exclusive<T>(run: () => Promise<T>) {
    const prior = this.mutation;
    let release!: () => void;
    this.mutation = new Promise((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      return await run();
    } finally {
      release();
    }
  }

  override async alarm() {
    await this.exclusive(() => this.leases.alarm());
  }

  private async leaseRequest(url: URL, method: string, payload: Uint8Array<ArrayBuffer>) {
    const tail = url.pathname.slice(leasePath.length);
    if (method === 'GET' && !payload.byteLength) {
      if (!tail) return this.leases.list(url.searchParams);
      if (!url.search && tail === '/health') return this.leases.health();
      if (!url.search && leaseIdPattern.test(tail.slice(1)))
        return this.leases.detail(tail.slice(1));
    }
    if (
      method === 'DELETE' &&
      !payload.byteLength &&
      !url.search &&
      leaseIdPattern.test(tail.slice(1))
    )
      return this.exclusive(() => this.leases.requestDelete(tail.slice(1)));
    if (method !== 'POST' || tail || url.search) return reject(403, 'path_denied');
    let body: Json | null;
    try {
      body = record(JSON.parse(new TextDecoder().decode(payload)));
    } catch {
      return reject(400, 'invalid_body');
    }
    if (!body) return reject(400, 'invalid_body');
    return this.exclusive(() =>
      this.leases.create(
        body,
        async (create) => {
          const limits = guardrails(this.env);
          if (
            !acceptCreate(this.provider, create, limits) ||
            !(await this.allowedImage(create.image, { ...limits, recoveryPoints: false }))
          )
            return null;
          return limits;
        },
        (limits) => this.reclaimSlots(limits),
      ),
    );
  }

  async forward(
    nonce: string,
    expires: number,
    method: string,
    path: string,
    payload: Uint8Array<ArrayBuffer>,
  ) {
    const now = Date.now();
    if (expires <= now) return reject(401, 'invalid_signature');
    this.sql.exec('DELETE FROM nonces WHERE expires <= ?', now);
    if (
      !this.sql
        .exec('INSERT OR IGNORE INTO nonces VALUES (?, ?) RETURNING nonce', nonce, expires)
        .toArray().length
    )
      return reject(409, 'replay');
    const url = this.url(path);
    if (
      url.origin === native[this.provider] &&
      (url.pathname === leasePath || url.pathname.startsWith(leasePath + '/'))
    )
      return this.leaseRequest(url, method, payload);
    // Replaying an uncertain create may need an exact server read to recover its addresses.
    const leaseOnlyMode = leaseOnly(this.env);
    const leaseServerId =
      leaseOnlyMode && method === 'GET' && !url.search
        ? new RegExp(`^${serverPath(this.provider)}/([1-9][0-9]{0,15})$`).exec(url.pathname)?.[1]
        : undefined;
    if (
      leaseOnlyMode &&
      !leaseServerId &&
      !leaseOnlyAllowed(this.provider, method, url, this.env.HETZNER_SENTINEL_ID)
    )
      return reject(403, 'relay_lease_only');
    const allowed =
      url.origin === native[this.provider] && rule(this.provider, method, url.pathname);
    if (
      !allowed ||
      (method !== 'GET' && url.search) ||
      ((method === 'GET' || method === 'DELETE') && payload.byteLength > 0)
    )
      return reject(403, 'path_denied');
    const limits = guardrails(this.env);
    if (leaseServerId) {
      const leaseId = this.leases.activeIdForServer(leaseServerId);
      if (!leaseId) return reject(403, 'relay_lease_only');
      const current = await this.managedServer(leaseServerId, limits);
      if (current.server && !hasLeaseMarker(this.provider, current.server, leaseId)) {
        await current.response.body?.cancel();
        return reject(403, 'relay_lease_only');
      }
      return current.response;
    }
    if (allowed.kind === 'read') return this.read(url, limits);
    if (allowed.kind === 'volumeList') {
      const root = url.searchParams.get('relay_server_id');
      if (root !== null) return this.dependencies(url, 'volumes', undefined, root, limits);
      return this.filteredList(url, new URL(url), 'volumes', (row) =>
        hasLabel(this.provider, row, limits),
      );
    }
    if (allowed.kind === 'volumeRead')
      return (await this.managedVolume(allowed.id, limits)).response;
    let body: Json | null;
    try {
      body = payload.byteLength ? record(JSON.parse(new TextDecoder().decode(payload))) : {};
    } catch {
      return reject(400, 'invalid_body');
    }
    if (!body) return reject(400, 'invalid_body');
    return this.exclusive(async () => {
      // A lease-only relay's only native write registers the exact fixed suppression key.
      if (leaseOnlyMode && (allowed.kind !== 'addKey' || !isOnlyPasswordSuppressionKey(body)))
        return reject(403, 'relay_lease_only');
      if (allowed.kind === 'create') return this.create(url, body, limits);
      if (allowed.kind === 'volumeCreate') {
        const create = prepareVolumeCreate(this.provider, body, limits);
        if (!create) return reject(403, 'volume_create_guardrails');
        const response = await this.upstream(url, 'POST', create);
        await this.createdAction(response);
        return providerResponse(response);
      }
      if (allowed.kind === 'volumeDelete') {
        const current = await this.managedVolume(allowed.id, limits);
        if (!current.volume) return current.response;
        await current.response.body?.cancel();
        return providerResponse(await this.upstream(url, 'DELETE'));
      }
      if (allowed.kind === 'volumeAction')
        return this.volumeAction(allowed.id, allowed.action, body, limits);
      if (allowed.kind === 'deleteSnapshot') return this.snapshotDelete(url);
      if (allowed.kind === 'addKey' || allowed.kind === 'deleteKey')
        return this.sshKey(url, method, body);
      if (this.leases.holds(allowed.server)) return reject(403, 'lease_managed');
      if (allowed.kind === 'action' && !acceptAction(this.provider, allowed.action, body))
        return reject(403, 'action_denied');
      const current = await this.managedServer(allowed.server, limits);
      if (!current.server) return current.response;
      await current.response.body?.cancel();
      if (hasLeaseMarker(this.provider, current.server)) return reject(403, 'lease_managed');
      if (allowed.kind === 'backupLabels') {
        if (!limits.recoveryPoints || !backupLabels(body, current.server.labels))
          return reject(403, 'backup_label_denied');
        return providerResponse(await this.upstream(url, 'PUT', body));
      }
      const command = allowed.kind === 'action' ? (allowed.action ?? body.type) : undefined;
      if (!(await this.recoveryAction(command, allowed.server, current.server, body, limits)))
        return reject(403, 'recovery_guardrails');
      const response = await this.upstream(url, method, method === 'POST' ? body : undefined);
      await this.createdAction(response);
      return providerResponse(response);
    });
  }

  private async read(url: URL, limits: Guardrails): Promise<Response> {
    const path = url.pathname;
    const base = serverPath(this.provider);
    const server = new RegExp(`^${base}/([1-9][0-9]*)(/.*)?$`).exec(path);
    if (server) {
      const managed = await this.managedServer(server[1]!, limits);
      if (!server[2] || !managed.server) return managed.response;
      await managed.response.body?.cancel();
      if (server[2] === '/backups' && this.provider === 'digitalocean') {
        const response = await this.upstream(url);
        if (response.ok && this.recoveryServer('backup-policy', server[1]!)) {
          const { backups } = await response.clone().json<Json>();
          if (Array.isArray(backups)) {
            for (const backup of backups) {
              if (Number.isSafeInteger(backup?.id) && backup.id > 0)
                this.retainRecovery('backup', String(backup.id), server[1]!);
            }
          }
        }
        return providerResponse(response);
      }
    }
    const action = /^\/v[12]\/actions\/([1-9][0-9]*)$/.exec(path);
    if (
      action &&
      !this.sql.exec('SELECT id FROM actions_owned WHERE id = ?', action[1]!).toArray().length
    )
      return reject(403, 'action_not_managed');
    if (
      path.startsWith('/v1/placement_groups/') &&
      path.split('/').at(-1) !== this.env.HETZNER_SENTINEL_ID
    )
      return reject(403, 'identity_sentinel_denied');
    if (path === '/v1/relay/account') {
      const response = await this.upstream(this.url('/v2/account'));
      if (!response.ok) return providerResponse(response);
      const { account } = await response.json<Json>();
      const uuid = account?.team?.uuid;
      if (typeof uuid !== 'string') return reject(502, 'provider_identity_unavailable');
      return Response.json(
        { account: { uuid, team: { uuid } } },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    if (path === base) return this.inventory(url, limits);
    if (path === '/v2/monitoring/metrics/droplet/bandwidth') {
      const id = url.searchParams.get('host_id') ?? '';
      if (!/^[1-9][0-9]{0,15}$/.test(id) || url.searchParams.getAll('host_id').length !== 1)
        return reject(403, 'server_id_required');
      const current = await this.managedServer(id, limits);
      if (!current.server) return current.response;
      await current.response.body?.cancel();
    }
    const root = url.searchParams.get('relay_server_id');
    const exactPoint = /^\/v1\/images\/|^\/v2\/(?:images|snapshots)\//.test(path);
    if (exactPoint) {
      const response = await this.upstream(url);
      if (!response.ok) return providerResponse(response);
      const result = await response.clone().json<Json>();
      const row = record(result.image ?? result.snapshot);
      const publicImage =
        row &&
        (this.provider === 'hetzner'
          ? ['system', 'app'].includes(row.type)
          : row.public === true && !result.snapshot);
      const type = row?.type === 'backup' ? 'backup' : 'snapshot';
      if (!publicImage && (limits.leaseOnly || !row || !this.pointServer(row, type)))
        return reject(404, 'recovery_point_not_found');
      return providerResponse(response);
    }
    if (root === null && path === '/v2/snapshots')
      return this.filteredList(
        url,
        new URL(url),
        'snapshots',
        (row) => !!this.pointServer(row, 'snapshot'),
      );
    if (
      path === '/v2/images' &&
      url.searchParams.get('private') === 'true' &&
      url.searchParams.getAll('private').length === 1 &&
      !url.searchParams.has('type')
    )
      return this.filteredList(
        url,
        new URL(url),
        'images',
        (row) => !!this.pointServer(row, 'backup'),
      );
    const imageType = url.searchParams.get('type');
    if (
      root === null &&
      path === '/v1/images' &&
      (imageType === 'snapshot' || imageType === 'backup') &&
      url.searchParams.getAll('type').length === 1
    ) {
      const boundTo = url.searchParams.get('bound_to');
      if (boundTo !== null) {
        if (!/^[1-9][0-9]{0,15}$/.test(boundTo) || url.searchParams.getAll('bound_to').length !== 1)
          return reject(403, 'dependency_scope_required');
        const bound = await this.managedServer(boundTo, limits);
        if (
          !bound.server &&
          (bound.response.status !== 404 || !this.recoveryServer('backup-policy', boundTo))
        )
          return bound.response;
        await bound.response.body?.cancel();
        return this.filteredList(
          url,
          new URL(url),
          'images',
          (row) => row.type === imageType && String(row.bound_to) === boundTo,
        );
      }
      return this.filteredList(
        url,
        new URL(url),
        'images',
        (row) => !!this.pointServer(row, imageType),
      );
    }
    const dependency =
      /^\/v[12]\/(primary_ips|floating_ips|reserved_ips|reserved_ipv6|snapshots|load_balancers|images)(?:\/([1-9][0-9]*))?$/.exec(
        path,
      );
    if (dependency && (root !== null || !path.includes('/images')))
      return this.dependencies(url, dependency[1]!, dependency[2], root, limits);
    if (path.startsWith(keyPath(this.provider))) return this.readKeys(url);
    if (
      path === '/v2/images' &&
      (url.searchParams.get('type') !== 'distribution' ||
        url.searchParams.getAll('type').length !== 1 ||
        url.searchParams.has('private'))
    )
      return reject(403, 'image_catalog_only');
    if (path === '/v1/images' && !url.searchParams.has('type'))
      url.searchParams.set('type', 'system');
    if (
      path === '/v1/images' &&
      (url.searchParams.getAll('type').length !== 1 ||
        !['system', 'app'].includes(url.searchParams.get('type') ?? ''))
    )
      return reject(403, 'image_catalog_only');
    return providerResponse(await this.upstream(url));
  }

  private async readKeys(url: URL) {
    const response = await this.upstream(url);
    if (!response.ok) return providerResponse(response);
    const result = await response.json<Json>();
    const byFingerprint =
      this.provider === 'digitalocean' &&
      url.pathname === `${keyPath(this.provider)}/${digitalOceanPasswordSuppressionFingerprint}`;
    const valid = (row: Json) => {
      if (row?.name === passwordSuppressionKeyName || byFingerprint)
        return (
          typeof row?.public_key === 'string' && isPasswordSuppressionPublicKey(row.public_key)
        );
      return typeof row?.name === 'string' && row.name.startsWith('mcbp-');
    };
    if (result.ssh_key)
      return valid(result.ssh_key) ? Response.json(result) : reject(404, 'key_not_found');
    if (!Array.isArray(result.ssh_keys)) return reject(502, 'invalid_provider_response');
    result.ssh_keys = result.ssh_keys.filter(valid);
    return Response.json(result);
  }

  private async inventory(url: URL, limits: Guardrails) {
    if (this.provider === 'hetzner') {
      const selectors = url.searchParams.getAll('label_selector');
      if (
        selectors.length > 1 ||
        (selectors[0] &&
          !(selectors[0].startsWith('mcbp-owner=') && validHetznerOwner(selectors[0].slice(11))))
      )
        return reject(403, 'inventory_selector_denied');
      url.searchParams.set('label_selector', [...selectors, limits.requiredLabel].join(','));
      return providerResponse(await this.upstream(url));
    }
    const selectors = url.searchParams.getAll('tag_name');
    if (selectors.length > 1 || (selectors[0] && !/^mcbp:[a-f0-9]{64}$/.test(selectors[0])))
      return reject(403, 'inventory_selector_denied');
    const query = new URL(url);
    if (!query.searchParams.has('type') && !selectors.length)
      query.searchParams.set('tag_name', limits.requiredLabel.replace('=', ':'));
    return this.filteredList(url, query, 'droplets', (row) => hasLabel(this.provider, row, limits));
  }

  private async managedVolume(id: string, limits: Guardrails) {
    const response = await this.upstream(this.url(`${volumePath(this.provider)}/${id}`));
    if (!response.ok) return { response: providerResponse(response), volume: null };
    const data = await response.clone().json<Json>();
    const volume = record(data.volume);
    if (!volume || String(volume.id) !== id || !hasLabel(this.provider, volume, limits)) {
      await response.body?.cancel();
      return { response: reject(403, 'volume_label_required'), volume: null };
    }
    return { response: providerResponse(response), volume };
  }

  private async volumeAction(
    volumeId: string | undefined,
    action: string | undefined,
    body: Json,
    limits: Guardrails,
  ) {
    if (!acceptVolumeAction(this.provider, action, body, volumeId === undefined))
      return reject(403, 'volume_action_denied');
    const base = volumePath(this.provider);
    const { volume_name: name, ...fields } = body;
    if (volumeId === undefined) {
      // Resolve a by-name request to an exact ID before authorizing or issuing the mutation.
      const url = this.url(base + '?' + new URLSearchParams({ name, region: body.region }));
      const matches = await this.filteredList(
        url,
        new URL(url),
        'volumes',
        (row) => row.name === name && row.region?.slug === body.region,
      );
      if (!matches.ok) return matches;
      const { volumes, meta } = await matches.json<Json>();
      if (meta.total !== 1 || !validVolumeId(this.provider, String(volumes[0]?.id)))
        return reject(403, 'volume_identity_unverified');
      volumeId = String(volumes[0].id);
    }
    const current = await this.managedVolume(volumeId, limits);
    if (!current.volume) return current.response;
    await current.response.body?.cancel();
    if (
      this.provider === 'digitalocean' &&
      (current.volume.region?.slug !== body.region ||
        (name !== undefined && current.volume.name !== name))
    )
      return reject(403, 'volume_identity_unverified');

    const serverId =
      action === 'detach'
        ? (current.volume.assignee?.id ?? current.volume.server)
        : (body.server ?? body.droplet_id);
    if (serverId != null) {
      if (!/^[1-9][0-9]{0,15}$/.test(String(serverId))) return reject(403, 'volume_action_denied');
      const target = await this.managedServer(String(serverId), limits);
      if (!target.server) return target.response;
      await target.response.body?.cancel();
    }
    const suffix = action === undefined ? '/actions' : `/actions/${action}`;
    const response = await this.upstream(this.url(`${base}/${volumeId}${suffix}`), 'POST', fields);
    await this.createdAction(response);
    return providerResponse(response);
  }

  private async dependencies(
    url: URL,
    kind: string,
    id: string | undefined,
    root: string | null,
    limits: Guardrails,
  ) {
    if (
      id &&
      kind === 'primary_ips' &&
      this.sql.exec('SELECT id FROM primary_ips_owned WHERE id = ?', id).toArray().length
    )
      return providerResponse(await this.upstream(url));
    if (
      id ||
      !root ||
      !/^[1-9][0-9]{0,15}$/.test(root) ||
      url.searchParams.getAll('relay_server_id').length !== 1
    )
      return reject(403, 'dependency_scope_required');
    const current = await this.managedServer(root, limits);
    if (!current.server) return current.response;
    await current.response.body?.cancel();
    const server = current.server;
    const query = new URL(url);
    query.searchParams.delete('relay_server_id');
    const selected = (row: Json) => {
      if (kind === 'volumes' && !hasLabel(this.provider, row, limits)) return false;
      const sameServer = (value: unknown) => String(value) === root;
      if (this.provider === 'hetzner') {
        if (kind === 'primary_ips') return sameServer(row.assignee_id);
        if (kind === 'images')
          return (
            (row.type === 'backup' || row.type === 'snapshot') &&
            (sameServer(row.bound_to) ||
              sameServer(row.created_from?.id) ||
              (typeof server.labels?.['mcbp-owner'] === 'string' &&
                row.labels?.['mcbp-owner'] === server.labels['mcbp-owner']))
          );
        if (kind === 'load_balancers')
          return (
            Array.isArray(row.targets) &&
            row.targets.some(
              (target: Json) =>
                target.type === 'ip' ||
                target.type === 'label_selector' ||
                sameServer(target.server?.id),
            )
          );
        return (
          sameServer(row.server) ||
          (row.labels?.['mcbp-owner'] === server.labels?.['mcbp-owner'] &&
            typeof server.labels?.['mcbp-owner'] === 'string')
        );
      }
      if (kind === 'reserved_ips' || kind === 'reserved_ipv6') return sameServer(row.droplet?.id);
      if (kind === 'volumes')
        return Array.isArray(row.droplet_ids) && row.droplet_ids.some(sameServer);
      if (kind === 'snapshots')
        return row.resource_type === 'droplet' && sameServer(row.resource_id);
      return (
        (Array.isArray(row.droplet_ids) && row.droplet_ids.some(sameServer)) ||
        (typeof row.tag === 'string' && server.tags.includes(row.tag))
      );
    };
    return this.filteredList(
      url,
      query,
      kind === 'reserved_ipv6' ? 'reserved_ipv6s' : kind,
      selected,
    );
  }

  private async filteredList(
    original: URL,
    upstream: URL,
    key: string,
    include: (row: Json) => boolean,
  ) {
    const collection: Json[] = [];
    const size = Number(original.searchParams.get('per_page') ?? 50);
    const page = Number(original.searchParams.get('page') ?? 1);
    if (
      !Number.isSafeInteger(size) ||
      size < 1 ||
      size > 200 ||
      !Number.isSafeInteger(page) ||
      page < 1 ||
      page > 1000
    )
      return reject(400, 'invalid_page');
    upstream.searchParams.set('per_page', this.provider === 'hetzner' ? '50' : '200');
    let complete = false;
    let total: number | undefined;
    let count = 0;
    const seen = new Set<string>();
    for (let cursor = 1; cursor <= 20; cursor++) {
      upstream.searchParams.set('page', String(cursor));
      const response = await this.upstream(upstream);
      if (!response.ok) return providerResponse(response);
      const data = await response.json<Json>();
      const rows = data[key];
      const nativeTotal =
        this.provider === 'hetzner' ? data.meta?.pagination?.total_entries : data.meta?.total;
      if (
        !Array.isArray(rows) ||
        !Number.isSafeInteger(nativeTotal) ||
        (total !== undefined && nativeTotal !== total)
      )
        return reject(502, 'inventory_incomplete');
      total = nativeTotal;
      count += rows.length;
      for (const row of rows) {
        const identity = String(row.id ?? row.ip ?? '');
        if (!identity || seen.has(identity)) return reject(502, 'inventory_incomplete');
        seen.add(identity);
        if (include(row)) collection.push(row);
      }
      const next =
        this.provider === 'hetzner' ? data.meta?.pagination?.next_page : data.links?.pages?.next;
      if (!next) {
        complete = count === total;
        break;
      }
      if (!rows.length || count >= total!) break;
    }
    if (!complete) return reject(502, 'inventory_incomplete');
    const length = collection.length;
    const last = Math.max(1, Math.ceil(length / size));
    const next = page < last ? page + 1 : null;
    const result = { [key]: collection.slice((page - 1) * size, page * size) };
    if (this.provider === 'hetzner')
      return Response.json({
        ...result,
        meta: {
          pagination: {
            page,
            per_page: size,
            total_entries: length,
            last_page: last,
            next_page: next,
            previous_page: page > 1 ? page - 1 : null,
          },
        },
      });
    const pageLink = (n: number) => {
      const url = new URL(original);
      url.searchParams.set('page', String(n));
      return url.href;
    };
    return Response.json({
      ...result,
      meta: { total: length },
      links: {
        pages: next ? { next: pageLink(next), last: pageLink(last) } : {},
      },
    });
  }
}
