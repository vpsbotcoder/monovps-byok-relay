import { hasLabel, record, serverPath } from './policy';
import { reject, version, type Guardrails, type Provider } from './protocol';

export const leasePath = '/v1/monovps/leases';
export const leaseLabel = 'mcbp-lease';
export const leaseIdPattern = /^l[a-f0-9]{31}$/;
const requestIdPattern = /^r[a-f0-9]{62}$/;
const states = ['creating', 'active', 'deleting', 'deleted', 'failed'] as const;
const retryMs = [30_000, 60_000, 120_000, 300_000, 900_000];
const recoveryMs = retryMs[0]!;
const overdueMs = 300_000;
const retentionMs = 30 * 24 * 60 * 60 * 1000;
const definitiveRejections = [400, 401, 403, 404, 422];

type Json = NonNullable<ReturnType<typeof record>>;
type LeaseState = (typeof states)[number];
type Reserve = { currency: 'USD'; hourlyMicros: number; reservedMicros: number; maxMicros: number };
type LeaseRow = {
  leaseId: string;
  requestId: string;
  keyLineage: string;
  serverName: string;
  serverId: string | null;
  state: LeaseState;
  createdAt: number;
  expiresAt: number;
  deleteRequestedAt: number | null;
  deleteAttempts: number;
  nextAttemptAt: number | null;
  lastError: string | null;
  absenceConfirmedAt: number | null;
  reserve: string;
  createRejected: number;
  pruneAt: number | null;
  dueAt: number;
};

type LeaseEnv = { LEASE_MIN_TTL_SECONDS?: string; LEASE_MAX_TTL_SECONDS?: string };
type Upstream = (path: string, method?: string, body?: Json) => Promise<Response>;
type ReaperHealth = { lastReaperRunAt: number; lastReaperError: string | null };

function json(body: object, status = 200) {
  return Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
}

function leaseJson(provider: Provider, row: LeaseRow, now = Date.now()) {
  const { reserve, createRejected, pruneAt, dueAt, ...lease } = row;
  return {
    ...lease,
    provider,
    reserve: JSON.parse(reserve) as Reserve,
    overdue: pruneAt === null && now > lease.expiresAt + overdueMs,
  };
}

function readReserve(input: unknown): Reserve | null {
  const value = record(input);
  if (!value || value.currency !== 'USD') return null;
  const { hourlyMicros, reservedMicros, maxMicros } = value;
  if (![hourlyMicros, reservedMicros, maxMicros].every((n) => Number.isSafeInteger(n) && n >= 0))
    return null;
  return { currency: 'USD', hourlyMicros, reservedMicros, maxMicros };
}

export function hasLeaseMarker(provider: Provider, server: Json, leaseId?: string) {
  if (provider === 'hetzner') {
    const labels = record(server.labels) ?? {};
    return leaseId === undefined
      ? Object.hasOwn(labels, leaseLabel)
      : labels[leaseLabel] === leaseId;
  }
  if (!Array.isArray(server.tags)) return false;
  const tags = server.tags.filter(
    (tag) => typeof tag === 'string' && tag.startsWith(leaseLabel + ':'),
  );
  return leaseId === undefined
    ? tags.length > 0
    : tags.length === 1 && tags[0] === leaseLabel + ':' + leaseId;
}

function serverId(server: Json | null): string | null {
  return server && Number.isSafeInteger(server.id) && server.id > 0 ? String(server.id) : null;
}

class ProviderError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

function providerError(status: number) {
  return new ProviderError(
    status === 401 || status === 403 ? 'provider_unauthorized' : 'provider_unavailable',
  );
}

export class LeaseLedger {
  constructor(
    private readonly storage: DurableObjectStorage,
    private readonly env: LeaseEnv,
    private readonly provider: Provider,
    private readonly upstream: Upstream,
  ) {
    this.sql.exec(`CREATE TABLE IF NOT EXISTS leases (
      leaseId TEXT PRIMARY KEY,
      requestId TEXT NOT NULL,
      keyLineage TEXT NOT NULL,
      serverName TEXT NOT NULL UNIQUE,
      serverId TEXT,
      state TEXT NOT NULL,
      createdAt INTEGER NOT NULL,
      expiresAt INTEGER NOT NULL,
      deleteRequestedAt INTEGER,
      deleteAttempts INTEGER NOT NULL DEFAULT 0,
      nextAttemptAt INTEGER,
      lastError TEXT,
      absenceConfirmedAt INTEGER,
      reserve TEXT NOT NULL,
      createRejected INTEGER NOT NULL DEFAULT 0,
      pruneAt INTEGER,
      dueAt INTEGER GENERATED ALWAYS AS (
        CASE state
          WHEN 'creating' THEN min(expiresAt, nextAttemptAt)
          WHEN 'active' THEN expiresAt
          WHEN 'deleting' THEN nextAttemptAt
          ELSE pruneAt
        END
      ) VIRTUAL
    )`);
    this.sql.exec('CREATE INDEX IF NOT EXISTS leases_due ON leases (dueAt)');
    this.sql.exec('CREATE INDEX IF NOT EXISTS leases_server ON leases (serverId)');
    this.sql.exec('CREATE INDEX IF NOT EXISTS leases_state_id ON leases (state, leaseId)');
  }

  private get sql() {
    return this.storage.sql;
  }

  private get(id: string) {
    return this.sql.exec<LeaseRow>('SELECT * FROM leases WHERE leaseId = ?', id).toArray()[0];
  }

  holds(id: string) {
    return !!this.sql
      .exec('SELECT 1 FROM leases WHERE pruneAt IS NULL AND serverId = ? LIMIT 1', id)
      .toArray().length;
  }

  activeIdForServer(id: string) {
    return this.sql
      .exec<
        Pick<LeaseRow, 'leaseId'>
      >("SELECT leaseId FROM leases WHERE state = 'active' AND serverId = ? LIMIT 1", id)
      .toArray()[0]?.leaseId;
  }

  detail(id: string) {
    const row = this.get(id);
    return row ? json({ lease: leaseJson(this.provider, row) }) : reject(404, 'lease_not_found');
  }

  list(params: URLSearchParams) {
    const state = params.get('state');
    const cursor = params.get('cursor');
    const rawLimit = params.get('limit') ?? '100';
    const limit = Number(rawLimit);
    if (
      [...params.keys()].some(
        (key) => !['state', 'cursor', 'limit'].includes(key) || params.getAll(key).length !== 1,
      ) ||
      (state !== null && !states.some((value) => value === state)) ||
      (cursor !== null && !leaseIdPattern.test(cursor)) ||
      !/^[1-9][0-9]{0,2}$/.test(rawLimit) ||
      limit > 100
    )
      return reject(400, 'invalid_query');

    const rows = state
      ? this.sql
          .exec<LeaseRow>(
            'SELECT * FROM leases WHERE leaseId > ? AND state = ? ORDER BY leaseId LIMIT ?',
            cursor ?? '',
            state,
            limit + 1,
          )
          .toArray()
      : this.sql
          .exec<LeaseRow>(
            'SELECT * FROM leases WHERE leaseId > ? ORDER BY leaseId LIMIT ?',
            cursor ?? '',
            limit + 1,
          )
          .toArray();
    const now = Date.now();
    return json({
      leases: rows.slice(0, limit).map((row) => leaseJson(this.provider, row, now)),
      nextCursor: rows.length > limit ? rows[limit - 1]!.leaseId : null,
    });
  }

  async health() {
    const now = Date.now();
    const { active, deleting, overdue, oldestOverdueAt } = this.sql
      .exec(
        `SELECT COUNT(CASE WHEN state = 'active' THEN 1 END) AS active,
        COUNT(CASE WHEN state = 'deleting' THEN 1 END) AS deleting,
        COUNT(CASE WHEN expiresAt + ? < ? THEN 1 END) AS overdue,
        MIN(CASE WHEN expiresAt + ? < ? THEN expiresAt + ? END) AS oldestOverdueAt
        FROM leases WHERE state IN ('creating', 'active', 'deleting')`,
        overdueMs,
        now,
        overdueMs,
        now,
        overdueMs,
      )
      .one();
    const [alarmAt, health] = await Promise.all([
      this.storage.getAlarm(),
      this.storage.get<ReaperHealth>('lease-reaper'),
    ]);
    return json({
      protocol: version,
      alarmAt,
      active,
      deleting,
      overdue,
      oldestOverdueAt,
      lastReaperRunAt: health?.lastReaperRunAt ?? null,
      lastReaperError: health?.lastReaperError ?? null,
    });
  }

  async create(
    body: Json,
    prepare: (create: Json) => Promise<Guardrails | null>,
    reclaimSlots: (limits: Guardrails) => Promise<void>,
  ) {
    const { leaseId, requestId, keyLineage, ttlSeconds } = body;
    if (
      typeof leaseId !== 'string' ||
      !leaseIdPattern.test(leaseId) ||
      typeof requestId !== 'string' ||
      !requestIdPattern.test(requestId)
    )
      return reject(400, 'invalid_body');

    const existing = this.get(leaseId);
    if (existing)
      return existing.requestId === requestId
        ? json({ lease: leaseJson(this.provider, existing) })
        : reject(409, 'lease_conflict');

    const reserve = readReserve(body.reserve);
    if (!reserve || typeof keyLineage !== 'string' || !keyLineage.length || keyLineage.length > 64)
      return reject(400, 'invalid_body');
    const min = Number(this.env.LEASE_MIN_TTL_SECONDS ?? '300');
    const max = Number(this.env.LEASE_MAX_TTL_SECONDS ?? '86400');
    if (
      ![min, max, ttlSeconds].every((n) => Number.isSafeInteger(n) && n > 0) ||
      max > 86400 ||
      ttlSeconds < min ||
      ttlSeconds > max
    )
      return reject(403, 'lease_ttl');

    const create = record(body.create);
    const name = 'mcbp-lease-' + leaseId.slice(1);
    if (
      !create ||
      create.name !== name ||
      !hasLeaseMarker(this.provider, create, leaseId) ||
      // The DigitalOcean tag endpoint lists CPU Droplets only.
      (this.provider === 'digitalocean' && String(create.size).startsWith('gpu-'))
    )
      return reject(403, 'create_guardrails');
    const limits = await prepare(create);
    if (!limits) return reject(403, 'create_guardrails');
    await reclaimSlots(limits);
    if (
      this.sql.exec('SELECT 1 FROM servers WHERE name = ?', name).toArray().length ||
      Number(this.sql.exec('SELECT COUNT(*) AS count FROM servers').one().count) >=
        limits.maxServers
    )
      return reject(403, 'server_limit');

    const now = Date.now();
    try {
      await this.storage.transaction(async () => {
        this.sql.exec('INSERT INTO servers (name) VALUES (?)', name);
        this.sql.exec(
          `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, state, createdAt,
            expiresAt, nextAttemptAt, reserve) VALUES (?, ?, ?, ?, 'creating', ?, ?, ?, ?)`,
          leaseId,
          requestId,
          keyLineage,
          name,
          now,
          now + ttlSeconds * 1000,
          now + recoveryMs,
          JSON.stringify(reserve),
        );
        await this.schedule();
      });
    } catch {
      return reject(503, 'lease_alarm_unavailable');
    }

    let native: Json | null = null;
    let rejection = 0;
    try {
      const response = await this.upstream(serverPath(this.provider), 'POST', create);
      if (response.ok) native = record(await response.json());
      else {
        if (definitiveRejections.includes(response.status)) rejection = response.status;
        await response.body?.cancel();
      }
    } catch {
      // The provider may have created the server before the response was lost.
    }
    const server = record(this.provider === 'hetzner' ? native?.server : native?.droplet);
    const id = serverId(server);
    if (
      native &&
      id &&
      server?.name === name &&
      hasLeaseMarker(this.provider, server, leaseId) &&
      hasLabel(this.provider, server, limits)
    ) {
      this.setServer(leaseId, name, id, 'active');
      // The recovery alarm is already durable if rescheduling it fails.
      await this.schedule().catch(() => undefined);
      return json({ lease: leaseJson(this.provider, this.get(leaseId)!), native }, 201);
    }
    this.sql.exec(
      'UPDATE leases SET createRejected = ?, lastError = ? WHERE leaseId = ?',
      Number(rejection !== 0),
      rejection ? 'provider_create_rejected' : 'create_outcome_unknown',
      leaseId,
    );
    return reject(502, 'create_outcome_unknown');
  }

  async requestDelete(id: string) {
    const row = this.get(id);
    if (!row) return reject(404, 'lease_not_found');
    if (row.pruneAt !== null) return json({ lease: leaseJson(this.provider, row) });

    try {
      await this.storage.transaction(async () => {
        if (row.deleteRequestedAt === null) {
          const now = Date.now();
          this.sql.exec(
            `UPDATE leases SET state = 'deleting', deleteRequestedAt = ?, nextAttemptAt = ?
              WHERE leaseId = ?`,
            now,
            now,
            id,
          );
        }
        await this.schedule();
      });
    } catch {
      return reject(503, 'lease_alarm_unavailable');
    }
    return json({ lease: leaseJson(this.provider, this.get(id)!) }, 202);
  }

  private async schedule(floor = 0) {
    const next = this.sql
      .exec<{ dueAt: number }>('SELECT dueAt FROM leases ORDER BY dueAt LIMIT 1')
      .toArray()[0]?.dueAt;
    const current = await this.storage.getAlarm();
    if (next === undefined) {
      if (current !== null) await this.storage.deleteAlarm();
      return;
    }
    const at = Math.max(next, floor);
    if (current !== at) await this.storage.setAlarm(at);
  }

  private async providerRequest(path: string, method?: string) {
    try {
      return await this.upstream(path, method);
    } catch {
      throw new ProviderError('provider_unavailable');
    }
  }

  private async findByMarker(leaseId: string): Promise<string | null> {
    const hetzner = this.provider === 'hetzner';
    const selector = new URLSearchParams(
      hetzner
        ? { label_selector: leaseLabel + '=' + leaseId }
        : { tag_name: leaseLabel + ':' + leaseId },
    );
    const response = await this.providerRequest(serverPath(this.provider) + '?' + selector);
    if (!response.ok) {
      await response.body?.cancel();
      throw providerError(response.status);
    }
    const data = record(await response.json().catch(() => null));
    const servers = hetzner ? data?.servers : data?.droplets;
    if (!Array.isArray(servers)) throw providerError(response.status);
    for (const item of servers) {
      const server = record(item);
      const id = serverId(server);
      if (id && server && hasLeaseMarker(this.provider, server, leaseId)) return id;
    }
    if (
      servers.length ||
      (hetzner
        ? data?.meta?.pagination?.next_page != null
        : data?.links?.pages?.next != null || (data?.meta?.total ?? 0) !== 0)
    )
      throw providerError(response.status);
    return null;
  }

  private setServer(leaseId: string, name: string, id: string, state: 'active' | 'deleting') {
    this.storage.transactionSync(() => {
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ?', id, name);
      this.sql.exec(
        `UPDATE leases SET serverId = ?, state = ?, lastError = NULL,
          nextAttemptAt = CASE WHEN ? = 'active' THEN NULL ELSE nextAttemptAt END
          WHERE leaseId = ?`,
        id,
        state,
        state,
        leaseId,
      );
    });
  }

  private finish(row: LeaseRow, state: 'deleted' | 'failed') {
    const now = Date.now();
    this.storage.transactionSync(() => {
      this.sql.exec('DELETE FROM servers WHERE name = ?', row.serverName);
      this.sql.exec(
        `UPDATE leases SET state = ?, absenceConfirmedAt = ?, pruneAt = ?, nextAttemptAt = NULL,
          lastError = ? WHERE leaseId = ?`,
        state,
        state === 'deleted' ? now : null,
        now + retentionMs,
        state === 'failed' ? 'provider_create_rejected' : null,
        row.leaseId,
      );
    });
  }

  private async recover(row: LeaseRow) {
    const id = await this.findByMarker(row.leaseId);
    if (id) this.setServer(row.leaseId, row.serverName, id, 'active');
    else if (row.createRejected) this.finish(row, 'failed');
    else
      this.sql.exec(
        'UPDATE leases SET nextAttemptAt = ? WHERE leaseId = ?',
        Date.now() + recoveryMs,
        row.leaseId,
      );
  }

  private async remove(row: LeaseRow) {
    const id = row.serverId ?? (await this.findByMarker(row.leaseId));
    if (!id) {
      this.finish(row, row.createRejected && row.deleteRequestedAt === null ? 'failed' : 'deleted');
      return;
    }

    if (row.serverId === null) this.setServer(row.leaseId, row.serverName, id, 'deleting');
    const path = serverPath(this.provider) + '/' + id;
    const deletion = await this.providerRequest(path, 'DELETE');
    await deletion.body?.cancel();
    if (!deletion.ok && deletion.status !== 404) throw providerError(deletion.status);

    const exact = await this.providerRequest(path);
    await exact.body?.cancel();
    if (exact.status !== 404)
      throw exact.ok ? new ProviderError('provider_delete_pending') : providerError(exact.status);

    const marked = await this.findByMarker(row.leaseId);
    if (marked) {
      this.setServer(row.leaseId, row.serverName, marked, 'deleting');
      throw new ProviderError('provider_delete_pending');
    }
    this.finish(row, 'deleted');
  }

  private async reap(row: LeaseRow, now: number) {
    const recovering = row.state === 'creating' && row.expiresAt > now;
    const delay = recovering
      ? recoveryMs
      : retryMs[Math.min(row.deleteAttempts, retryMs.length - 1)]!;
    // A crash during provider I/O must leave this lease scheduled for another attempt.
    if (!recovering)
      this.sql.exec(
        `UPDATE leases SET state = 'deleting', deleteAttempts = deleteAttempts + 1,
          nextAttemptAt = ? WHERE leaseId = ?`,
        now + delay,
        row.leaseId,
      );
    try {
      if (recovering) await this.recover(row);
      else await this.remove(row);
      return null;
    } catch (error) {
      if (!(error instanceof ProviderError)) throw error;
      const code = error.code;
      this.sql.exec(
        'UPDATE leases SET nextAttemptAt = ?, lastError = ? WHERE leaseId = ?',
        Date.now() + delay,
        code,
        row.leaseId,
      );
      return code;
    }
  }

  async alarm() {
    const now = Date.now();
    let error: string | null = null;
    let retryFloor = 0;
    try {
      this.sql.exec('DELETE FROM leases WHERE dueAt <= ? AND pruneAt IS NOT NULL', now);
      // Yield to another alarm between batches so provider timeouts cannot exhaust an invocation.
      const due = this.sql
        .exec<LeaseRow>('SELECT * FROM leases WHERE dueAt <= ? ORDER BY dueAt LIMIT 4', now)
        .toArray();
      for (const row of due) {
        const result = await this.reap(row, Date.now());
        error ??= result;
      }
    } catch {
      error = 'reaper_failed';
      retryFloor = Date.now() + recoveryMs;
    } finally {
      try {
        await this.schedule(retryFloor);
      } catch (cause) {
        error = 'lease_alarm_unavailable';
        throw cause;
      } finally {
        await this.storage.put('lease-reaper', { lastReaperRunAt: now, lastReaperError: error });
      }
    }
  }
}
