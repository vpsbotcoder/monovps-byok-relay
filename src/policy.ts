import type { Guardrails, Provider } from './protocol';

const slug = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,62}$/;
const id = '[1-9][0-9]{0,15}';
const uuid = '[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}';
const snapshotId = `(?:${id}|${uuid})`;
const fingerprint = '(?:[a-fA-F0-9]{2}:){15}[a-fA-F0-9]{2}';
const only = (body: Record<string, unknown>, fields: string[]) =>
  Object.keys(body).every((key) => fields.includes(key));
const list = (value: string) => {
  const values = value.split(',').map((item) => item.trim());
  if (values.length > 100 || values.some((item) => !slug.test(item)))
    throw new Error('Invalid list');
  return [...new Set(values)].sort();
};

/** Strict opt-in switch: anything but the exact string `true` leaves lease-only off. */
export const leaseOnly = (env: { LEASE_ONLY?: string }) => env.LEASE_ONLY === 'true';

export function guardrails(env: {
  ALLOWED_PLANS: string;
  ALLOWED_REGIONS: string;
  MAX_SERVERS: string;
  REQUIRED_LABEL: string;
  ALLOW_RECOVERY_POINTS?: string;
  LEASE_ONLY?: string;
}): Guardrails {
  const maxServers = Number(env.MAX_SERVERS);
  if (
    !Number.isInteger(maxServers) ||
    maxServers < 1 ||
    maxServers > 100 ||
    !/^[a-z0-9-]{1,25}=[a-z0-9-]{1,25}$/.test(env.REQUIRED_LABEL) ||
    /^(?:mcbp-owner|mcbp-lease)=/.test(env.REQUIRED_LABEL)
  )
    throw new Error('Invalid guardrails');
  return {
    plans: list(env.ALLOWED_PLANS),
    regions: list(env.ALLOWED_REGIONS),
    maxServers,
    requiredLabel: env.REQUIRED_LABEL,
    // Lease-only relays never enable recovery points, which are ordinary resource mutations.
    recoveryPoints: !leaseOnly(env) && env.ALLOW_RECOVERY_POINTS === 'true',
    ...(leaseOnly(env) ? { leaseOnly: true } : {}),
  };
}

export const policy = {
  hetzner: {
    read: [
      `/v1/servers(?:/${id}(?:/metrics)?)?`,
      `/v1/(?:server_types|locations|datacenters|pricing)`,
      `/v1/images(?:/${id})?`,
      `/v1/actions/${id}`,
      `/v1/placement_groups/${id}`,
      `/v1/ssh_keys(?:/${id})?`,
      `/v1/(?:primary_ips|floating_ips)(?:/${id})?`,
      '/v1/load_balancers',
    ],
    volumeCreate: ['name', 'location', 'size', 'labels', 'automount', 'format'],
    serverAction: [
      'poweron',
      'poweroff',
      'shutdown',
      'reboot',
      'reset',
      'rebuild',
      'request_console',
      'create_image',
      'enable_backup',
      'disable_backup',
    ],
    create: [
      'name',
      'server_type',
      'location',
      'image',
      'start_after_create',
      'user_data',
      'labels',
      'ssh_keys',
      'public_net',
    ],
  },
  digitalocean: {
    read: [
      `/v2/droplets(?:/${id}(?:/backups(?:/policy)?|/firewalls|/destroy_with_associated_resources)?)?`,
      `/v2/(?:sizes|regions|images)`,
      `/v2/images/${id}`,
      `/v2/snapshots(?:/${snapshotId})?`,
      '/v2/droplets/backups/supported_policies',
      `/v2/actions/${id}`,
      `/v2/account/keys(?:/(?:${id}|${fingerprint}))?`,
      '/v2/monitoring/metrics/droplet/bandwidth',
      '/v2/(?:reserved_ips|reserved_ipv6|load_balancers)',
      '/v1/relay/account',
    ],
    volumeCreate: [
      'name',
      'region',
      'size_gigabytes',
      'description',
      'tags',
      'filesystem_type',
      'filesystem_label',
    ],
    serverAction: [
      'power_on',
      'power_off',
      'shutdown',
      'reboot',
      'power_cycle',
      'rebuild',
      'restore',
      'snapshot',
      'enable_backups',
      'disable_backups',
    ],
    create: [
      'name',
      'size',
      'region',
      'image',
      'ssh_keys',
      'backups',
      'ipv6',
      'monitoring',
      'tags',
      'user_data',
    ],
  },
} as const;

export const serverPath = (provider: Provider) =>
  provider === 'hetzner' ? '/v1/servers' : '/v2/droplets';
export const keyPath = (provider: Provider) =>
  provider === 'hetzner' ? '/v1/ssh_keys' : '/v2/account/keys';

export const volumePath = (provider: Provider) =>
  provider === 'hetzner' ? '/v1/volumes' : '/v2/volumes';

export function validVolumeId(provider: Provider, value: string) {
  return new RegExp(`^${provider === 'hetzner' ? id : uuid}$`).test(value);
}

export function rule(provider: Provider, method: string, path: string) {
  const base = serverPath(provider);
  const keys = keyPath(provider);
  const volumes = volumePath(provider);
  const volume = new RegExp(
    provider === 'hetzner'
      ? `^${volumes}/(${id})(?:/actions/(attach|detach|resize))?$`
      : `^${volumes}/(${uuid})(/actions)?$`,
  ).exec(path);
  if (path === volumes) {
    if (method === 'GET') return { kind: 'volumeList' } as const;
    if (method === 'POST') return { kind: 'volumeCreate' } as const;
  }
  if (volume && !volume[2]) {
    if (method === 'GET') return { kind: 'volumeRead', id: volume[1]! } as const;
    if (method === 'DELETE') return { kind: 'volumeDelete', id: volume[1]! } as const;
  }
  if (method === 'POST' && volume?.[2])
    return {
      kind: 'volumeAction',
      id: volume[1]!,
      action: provider === 'hetzner' ? volume[2] : undefined,
    } as const;
  if (method === 'POST' && provider === 'digitalocean' && path === volumes + '/actions')
    return { kind: 'volumeAction', id: undefined, action: undefined } as const;
  const server = new RegExp(`^${base}/(${id})(?:/actions(?:/([a-z_]+))?)?$`).exec(path);
  if (method === 'GET' && policy[provider].read.some((item) => new RegExp(`^${item}$`).test(path)))
    return { kind: 'read' } as const;
  if (method === 'POST' && path === base) return { kind: 'create' } as const;
  if (method === 'POST' && path === keys) return { kind: 'addKey' } as const;
  if (method === 'PUT' && provider === 'hetzner' && server && path === `${base}/${server[1]}`)
    return { kind: 'backupLabels', server: server[1]! } as const;
  if (
    method === 'DELETE' &&
    new RegExp(
      provider === 'hetzner' ? `^/v1/images/${id}$` : `^/v2/snapshots/${snapshotId}$`,
    ).test(path)
  )
    return { kind: 'deleteSnapshot' } as const;
  if (method === 'DELETE' && new RegExp(`^${keys}/(?:${id}|${fingerprint})$`).test(path))
    return { kind: 'deleteKey' } as const;
  if (method === 'DELETE' && server && path === `${base}/${server[1]}`)
    return { kind: 'delete', server: server[1]! } as const;
  if (method === 'POST' && server && path.includes('/actions/'))
    return provider === 'hetzner'
      ? ({ kind: 'action', server: server[1]!, action: server[2] } as const)
      : null;
  if (method === 'POST' && provider === 'digitalocean' && server && path.endsWith('/actions'))
    return { kind: 'action', server: server[1]!, action: undefined } as const;
  return null;
}

type Row = Record<string, any>;
export function record(value: unknown): Row | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Row) : null;
}

export function hasLabel(provider: Provider, body: Row, limits: Guardrails) {
  const [key, value] = limits.requiredLabel.split('=') as [string, string];
  return provider === 'hetzner'
    ? record(body.labels)?.[key] === value
    : Array.isArray(body.tags) && body.tags.includes(`${key}:${value}`);
}

export function validHetznerOwner(value: unknown): value is string {
  return typeof value === 'string' && /^m[a-f0-9]{62}$/.test(value);
}

export function acceptCreate(
  provider: Provider,
  body: Record<string, unknown>,
  limits: Guardrails,
) {
  const plan = provider === 'hetzner' ? body.server_type : body.size;
  const region = provider === 'hetzner' ? body.location : body.region;
  const network = record(body.public_net);
  return (
    only(body, [...policy[provider].create]) &&
    typeof body.name === 'string' &&
    /^[a-z0-9][a-z0-9-]{1,62}$/.test(body.name) &&
    typeof plan === 'string' &&
    limits.plans.includes(plan) &&
    typeof region === 'string' &&
    limits.regions.includes(region) &&
    (typeof body.image === 'string' ||
      (Number.isSafeInteger(body.image) && Number(body.image) > 0)) &&
    Array.isArray(body.ssh_keys) &&
    body.ssh_keys.length > 0 &&
    body.ssh_keys.every((key) => Number.isSafeInteger(key) && key > 0) &&
    hasLabel(provider, body, limits) &&
    (provider === 'hetzner'
      ? validHetznerOwner(record(body.labels)?.['mcbp-owner'])
      : Array.isArray(body.tags) &&
        body.tags.some((tag) => typeof tag === 'string' && /^mcbp:[a-f0-9]{64}$/.test(tag))) &&
    (provider === 'hetzner'
      ? body.public_net === undefined ||
        (network !== null &&
          only(network, ['enable_ipv4', 'enable_ipv6']) &&
          Object.values(network).every((v) => typeof v === 'boolean'))
      : body.backups === undefined || body.backups === false)
  );
}

export function acceptAction(
  provider: Provider,
  action: string | undefined,
  body: Record<string, unknown>,
) {
  const command = provider === 'hetzner' ? action : body.type;
  return (
    typeof command === 'string' &&
    (policy[provider].serverAction as readonly string[]).includes(command) &&
    only(body, [
      ...(provider === 'digitalocean' ? ['type'] : []),
      ...(command === 'rebuild' || command === 'restore' ? ['image'] : []),
      ...(command === 'create_image' ? ['type', 'description', 'labels'] : []),
      ...(command === 'snapshot' ? ['name'] : []),
      ...(command === 'enable_backups' ? ['backup_policy'] : []),
    ])
  );
}

function positiveInteger(value: unknown) {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

/** Stamp the customer fence onto native creates, including requests from existing adapters. */
export function prepareVolumeCreate(provider: Provider, body: Row, limits: Guardrails) {
  const hetzner = provider === 'hetzner';
  const region = hetzner ? body.location : body.region;
  const size = hetzner ? body.size : body.size_gigabytes;
  const [key, value] = limits.requiredLabel.split('=') as [string, string];
  if (
    !only(body, [...policy[provider].volumeCreate]) ||
    typeof body.name !== 'string' ||
    !/^[a-z0-9][a-z0-9-]{0,63}$/.test(body.name) ||
    typeof region !== 'string' ||
    !limits.regions.includes(region) ||
    !positiveInteger(size)
  )
    return null;
  if (hetzner) {
    const labels = body.labels === undefined ? {} : record(body.labels);
    if (
      !labels ||
      Object.values(labels).some((item) => typeof item !== 'string') ||
      (Object.hasOwn(labels, key) && labels[key] !== value) ||
      (body.automount !== undefined && typeof body.automount !== 'boolean')
    )
      return null;
    return { ...body, labels: { ...labels, [key]: value } };
  }
  const tags = body.tags === undefined ? [] : body.tags;
  const tag = `${key}:${value}`;
  if (
    !Array.isArray(tags) ||
    tags.some((item) => typeof item !== 'string' || (item.startsWith(key + ':') && item !== tag))
  )
    return null;
  return { ...body, tags: [...new Set([...tags, tag])] };
}

export function acceptVolumeAction(
  provider: Provider,
  action: string | undefined,
  body: Row,
  byName: boolean,
) {
  const hetzner = provider === 'hetzner';
  const command = hetzner ? action : body.type;
  if (
    !['attach', 'detach', 'resize'].includes(command) ||
    (!hetzner && (typeof body.region !== 'string' || !slug.test(body.region))) ||
    (byName &&
      (typeof body.volume_name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(body.volume_name)))
  )
    return false;
  const fields = hetzner ? [] : ['type', 'region', ...(byName ? ['volume_name'] : [])];
  if (command === 'resize') {
    const size = hetzner ? 'size' : 'size_gigabytes';
    return only(body, [...fields, size]) && positiveInteger(body[size]);
  }
  if (!hetzner) return only(body, [...fields, 'droplet_id']) && positiveInteger(body.droplet_id);
  if (command === 'detach') return only(body, fields);
  return (
    only(body, ['server', 'automount']) &&
    positiveInteger(body.server) &&
    (body.automount === undefined || typeof body.automount === 'boolean')
  );
}
