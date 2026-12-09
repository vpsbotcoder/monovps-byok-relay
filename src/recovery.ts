import { record, validHetznerOwner } from './policy';
import type { Provider } from './protocol';

const requestMarker = /^r[a-f0-9]{62}$/;
const snapshotName = /^mcbp-ps-[A-Za-z0-9._-]{1,247}$/;
export const backupOwnerLabel = 'mcbp-backup-owner';
export const snapshotRequestLabel = 'mcbp-protection-request';
const originOwnerLabel = 'mcbp-protection-source-owner';

export function backupLabels(body: Record<string, unknown>, current: unknown) {
  const prior = record(current);
  const next = record(body.labels);
  return (
    !!prior &&
    !!next &&
    Object.keys(body).length === 1 &&
    validHetznerOwner(next[backupOwnerLabel]) &&
    Object.keys(next).every((key) => key === backupOwnerLabel || next[key] === prior[key]) &&
    Object.keys(prior).every((key) => next[key] === prior[key])
  );
}

export function snapshotBinding(
  provider: Provider,
  body: Record<string, unknown>,
  serverLabels: unknown,
): string | null {
  if (provider === 'digitalocean')
    return typeof body.name === 'string' && snapshotName.test(body.name) ? body.name : null;
  const labels = record(body.labels);
  if (
    !labels ||
    !validHetznerOwner(labels['mcbp-owner']) ||
    labels[originOwnerLabel] !== record(serverLabels)?.['mcbp-owner'] ||
    !validHetznerOwner(labels[originOwnerLabel]) ||
    typeof labels[snapshotRequestLabel] !== 'string' ||
    !requestMarker.test(labels[snapshotRequestLabel])
  )
    return null;
  return labels[snapshotRequestLabel];
}

export function observedSnapshot(
  provider: Provider,
  value: NonNullable<ReturnType<typeof record>>,
): { marker: string; source: string | null } | null {
  if (provider === 'digitalocean')
    return value.resource_type === 'droplet' &&
      typeof value.name === 'string' &&
      snapshotName.test(value.name) &&
      /^[1-9]\d*$/.test(String(value.resource_id))
      ? { marker: value.name, source: String(value.resource_id) }
      : null;
  const marker = record(value.labels)?.[snapshotRequestLabel];
  return value.type === 'snapshot' && typeof marker === 'string' && requestMarker.test(marker)
    ? { marker, source: value.created_from?.id == null ? null : String(value.created_from.id) }
    : null;
}

export function allowedDigitalOceanBackupPolicy(value: unknown) {
  const options = record(value);
  return (
    !!options &&
    Object.keys(options).length === 4 &&
    options.plan === 'custom_daily' &&
    options.hour === 0 &&
    options.window_length_hours === 4 &&
    options.retention_period_days === 7
  );
}
