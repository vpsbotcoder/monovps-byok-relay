# Monovps BYOK relay

Run non-custodial keys for Hetzner Cloud or DigitalOcean in your Cloudflare account.
Your token never leaves your Cloudflare account for Monovps. The Worker uses it
only on requests to the fixed provider API. Monovps sees provider responses and
can make requests within your configured policy.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/vpsbotcoder/monovps-byok-relay)

## Set up the Worker

1. Open **Account → Non-custodial keys** in Monovps and copy the current signing
   public key and connection ID. From a terminal, use `monovps byok relay-key`.
2. Deploy one Worker per provider account or project. Select `PROVIDER` and set
   `ALLOWED_PLANS` (comma-separated native plan identifiers), `ALLOWED_REGIONS`
   (comma-separated native region identifiers), `MAX_SERVERS` (1–100), and
   `REQUIRED_LABEL` (defaults to `managed-by=monovps`). Hetzner plans use numeric
   IDs, such as `118`, and DigitalOcean uses slugs, such as `s-1vcpu-512mb-10gb`.
   DigitalOcean represents the label with a colon, for example `managed-by:monovps`.
3. Supply the provider token as the `CLOUD_API_TOKEN` Worker secret and the
   Monovps public key as `MONOVPS_PUBLIC_KEY`. Set `MONOVPS_CONNECTION_ID` to
   the connection ID displayed in Monovps. To use Cloudflare Secrets Store,
   bind your account's secret as `CLOUD_API_TOKEN_STORE` and remove
   `CLOUD_API_TOKEN` from `secrets.required` in your Wrangler configuration.
   Use [Cloudflare's Secrets Store binding configuration](https://developers.cloudflare.com/secrets-store/integrations/workers/).
4. Hetzner needs an empty spread placement group labeled `mcbp-identity=<UUID>`.
   Create it in the provider project, set `HETZNER_SENTINEL_ID` to its numeric
   ID and save the UUID for registration. Leave the group empty. The relay
   allows reading this one group to prove the provider project identity.
5. Call `GET https://<worker>.<account>.workers.dev/v1/info?nonce=<32 lowercase hex characters>`
   and copy `keyId` from the response. Submit the Worker URL and fingerprint to
   Monovps. Enter the Hetzner group UUID when prompted. Monovps verifies a fresh
   signature and checks that the provider credentials resolve to the expected account.

To deploy from a checkout, use Node.js 24 and pnpm. Run `pnpm install --frozen-lockfile`,
`pnpm typecheck` and `pnpm deploy`. Set deployment secrets in Cloudflare.

## Local runtime

The relay lockfile pins Wrangler 4.82.2 and workerd 1.20260410.1. The Worker compatibility date is 2026-03-13.

Use the relay checkout's lockfile and keep its Worker compatibility date pinned.
The local restart test verifies that a pending Durable Object alarm dispatches
after the local runtime restarts. The test passed with the relay's locked `workerd`
version. The older `workerd` 1.20260312.1 missed the pending alarm after a hard restart.

## Update an existing Worker

Hetzner leases require version 1.3.0 or later. DigitalOcean leases and native volumes
on either provider require version 1.4.0 or later. Regular server creates require
version 1.2.1 or later. Upgrade Hetzner relays to 1.4.0 to use multiple plans
and regions and the expanded TTL range. From an updated checkout, carry forward your
Worker configuration, run `pnpm install --frozen-lockfile`, then run `pnpm deploy`
against the same Worker. Preserve the `RELAY_STATE` Durable Object namespace,
connection ID, signing keys and provider token. The existing Monovps connection
and fingerprint can be reused. Check the version reported by `/v1/info` and
revalidate the connection before submitting a new order.

## Check lease readiness

Version 1.5.0 adds the optional `LEASE_ONLY=true` setting for a Worker used only
by lease workloads. A lease-only Worker allows signed leases, the autonomous
reaper, and the provider operations required to identify the account and start
a lease. It disables ordinary server and volume management, backups and snapshots.
Use a dedicated Worker for leases if you also manage persistent resources.
Enable it after Monovps supports the new signed guardrail in the relay info response.

After connecting your relay, choose **Check relay health** under **Account → Non-custodial keys** to verify
its identity and check the lease reaper. If the check reports overdue leases
or a reaper error, review the relay and check the affected servers directly in
your provider dashboard. Preserve the Worker and its Durable Object state when
updating the relay.

## Authority and failure behavior

Every provider request requires a Monovps Ed25519 signature. The signed message
binds the HTTP method, path, query, SHA-256 body digest, timestamp, nonce, relay
origin, Monovps connection ID and signing key ID. The Worker accepts at most 60 seconds of clock skew.
A SQLite-backed Durable Object records each authenticated nonce before provider
I/O. That storage backend is available on Workers Free. The same object keeps the
relay's info-signing key and serializes create reservations. Preserve its namespace
when changing the code or signing keys. To rotate the Monovps key, set
`MONOVPS_PUBLIC_KEY` to a comma-separated list containing both old and new public
keys. Remove the old key after Monovps has switched.

The relay enforces allowlisted operations, validates creates against the configured
plans and regions, and checks server ownership before writes. The server maximum
applies to allocations through this Worker, including stopped servers and uncertain
creates. A slot whose create response was lost remains reserved until the matching
server is observed and later confirmed absent. If the provider never created it,
check your provider inventory before replacing the relay namespace and pin.
The pilot includes managed server and billing-relevant dependency observations, SSH
key operations, power and rebuild, Hetzner browser console, telemetry and public catalog reads. Direct
account, DNS, billing, token, project and unrelated resource requests are denied.

When allocating a server, Monovps uses the fixed `monovps-no-password` public key
to suppress provider-generated password delivery. The private key was generated
as non-extractable and was never retained. The relay permits registration of that
exact public key under the fixed name and lets the adapter reuse it. The customer
chooses an SSH public key or an initial root password for guest access.

Set `ALLOW_RECOVERY_POINTS=true` to authorize snapshots, scheduled backups, and
restores when Monovps offers them for your provider. Cloud providers bill
separately for snapshots and backups. The relay records the origin of recovery
points it creates, checks the source before restore, and permits clones only from
snapshots it manages. Set the flag back to `false` to pause new snapshots, backup
enrollment, clones, and restores. You can still inspect existing recovery points
and disable backup policies the relay enabled.

If the relay becomes unreachable, servers keep billing on your provider account.
Monovps pauses new creates. Spending limits, traffic auto-stop and orphan cleanup
cannot act through the disconnected relay. Use the provider's dashboard to stop
or delete servers if needed. Restore the same Worker and key pin, then verify the
connection before resuming management.

## Lease expiry and recovery

The relay supports Hetzner servers and DigitalOcean CPU Droplets. Choose any plan
and region listed in `ALLOWED_PLANS` and `ALLOWED_REGIONS`. Monovps accepts leases
from 300 seconds to 86400 seconds (5 minutes to 24 hours). The relay defaults to
the same range. Set `LEASE_MIN_TTL_SECONDS` and `LEASE_MAX_TTL_SECONDS` to narrow
the range for your Worker.

The relay stores the deadline and arms a Durable Object alarm before it submits
the create to the provider. The alarm runs independently of Monovps and your CI
runner. It uses `mcbp-lease=<leaseId>` on Hetzner and `mcbp-lease:<leaseId>` on
DigitalOcean to recover a lost create response. It starts deletion at expiration
or when it receives a delete request. Leases count toward `MAX_SERVERS` until
the provider reports the exact ID absent and the marker search is empty.

A lease becomes overdue five minutes after its deadline if cleanup is still
pending. The relay retries with backoff and continues every 15 minutes after the
initial retries. A revoked token or disabled relay can leave the server running
or billing. Keep the Worker, its Durable Object namespace and provider token
available until cleanup is confirmed.

If you lose the relay or its provider token, find the server in Hetzner Cloud
Console by its lease label or in the DigitalOcean control panel by its lease tag.
Verify the server and its configured relay label or tag before deleting it, then
repeat the search to verify that the server is gone. Restoring the same Durable
Object namespace with a valid token lets the relay verify absence and release
the slot.

## Native volumes

Protocol 1.4.0 supports listing, creating, reading, attaching, detaching,
resizing and deleting native volumes. The relay stamps `REQUIRED_LABEL` on
Hetzner volumes and the corresponding `<key>:<value>` tag on DigitalOcean
volumes. It checks the marker before returning or mutating a volume and limits
creates to `ALLOWED_REGIONS`. Use the same relay connection for the volume and
its server. Volumes have an independent lifecycle and are billed by the
provider while detached.

MIT license.
