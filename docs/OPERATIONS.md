# Operations

## Adding a new node

Nodes → Add node → copy the install command and run it on a fresh Debian 12/13 or
Ubuntu 22.04/24.04 host:

```sh
curl -fsSL https://panel.example/install.sh | sudo sh -s -- --token TOKEN
```

The installer installs dnsdist 2.0 from repo.powerdns.com only when dnsdist is **not**
installed; an existing dnsdist is never upgraded. Add `--no-start` to review the first
config before the agent touches dnsdist (see `plan` below).

Add `--with-unbound` or `--with-recursor` (or pick one in the Add node dialog) to also
install a local recursive, DNSSEC-validating resolver on `127.0.0.1:5335`: Unbound (light,
distro package) or PowerDNS Recursor (same vendor and repo as dnsdist, finer ECS control).
dnsdist keeps filtering, policies and routing. In the node's profile or overrides, use policy
`firstAvailable` with `127.0.0.1:5335` at order 1 and a public resolver at order 2 as fallback
(other policies ignore `order`). Re-running the installer with the flag is safe.

For nodes far from their customers (another country), add `--with-ecs` and turn **ECS** on
for `127.0.0.1:5335` in the profile's upstreams: the resolver then passes each client's
subnet (/24, /56) to authoritative servers, so CDNs answer for the customer's location.
dnsdist never passes on private / CGNAT client subnets or ECS a client supplied itself.
`--ecs-zones "googlevideo.com,akamaiedge.net,…"` limits it to those zones' name servers.

The installer also tunes the kernel and NIC for DNS (`/etc/sysctl.d/91-dnsjos-tuning.conf`,
`dnsjos-nic-tuning.service`, `/etc/tmpfiles.d/dnsjos-tuning.conf`); it never lowers a value
an operator already raised. On a VM whose NIC has a single queue (`ethtool -l`), ask the
provider for multiqueue virtio (`queues=<vCPUs>`): software RPS works, the NIC does it cheaper.

## Adding a recursor

A recursor is a PowerDNS Recursor or Unbound host your nodes use as an upstream, on its
own server (SPEC §20). **Recursors → Add recursor**, pick the resolver, and run the command
as root on a fresh Debian 12/13 or Ubuntu 22.04/24.04 host. Within seconds it shows up as
online: DNSSEC on, ECS on, and only your nodes (plus the extra entries in its Settings)
may query it. Then, in a profile's upstreams, **Add recursor** points the nodes at it.

Re-running the installer on a host that already runs the same resolver by hand takes it
over: the agent replaces `/etc/powerdns/recursor.d/dnsjos.yml` (PowerDNS) or writes
`/etc/unbound/unbound.conf.d/dnsjos*.conf` (Unbound) and restarts the resolver once. Back
up a hand-written config first. A node that reaches a recursor over a private network,
or another trusted host, goes in Settings → extra addresses.

## Adopting a live dnsdist server (rolling, zero customer downtime)

Live servers run dnsdist with the dnsdist_ootb YAML wrapper. Adoption keeps the dnsdist
package, the webserver password/API key and console key (Prometheus/Grafana scrapes and
`dnsdist-offenders` keep working), the webserver listen address + ACL, the DoH/DoT
certificates and the Do53 listen addresses. ACL, upstreams, blocking, abuse and CGK come
from the profile — import your deployment's profile (client ACL, upstreams, blockpage)
before adopting. Two things to check in that profile first:

* **`abuse.trusted`**: add your infrastructure ranges (monitoring, resolvers you forward
  from, load balancers, office/NOC prefixes). The rate limits and dynamic blocks apply to
  everything else; the default only trusts loopback.
* **Response-IP blocking is opt-in** (`blocking.block_response_ips`, default off). When on,
  A answers containing a listed IP are rewritten to the blockpage — the legacy rules only
  matched those IPs and never changed answers, so turning it on changes behaviour for
  customers. Adoption sends `block_response_ips: false` as a node override; remove that
  override (node page) only when you want the new behaviour.

**One node at a time, least busy first.** Before each node confirm in the panel that every
other node is `online`.

1. Panel → Nodes → Add node → create a token **with the node name set** (and the
   profile). Adoption needs a node-scoped token: an unscoped token never re-keys an
   existing node (the enroll fails with "a node with this name already exists"), so
   re-running the adoption, e.g. after a failed first attempt, only works with a token
   scoped to that node name.
2. On the node:

   ```sh
   curl -fsSL https://panel.example/install.sh | sudo sh -s -- --token TOKEN --adopt --no-start
   ```

   `--adopt` skips the PowerDNS repo, any dnsdist install/upgrade and the
   systemd-resolved changes, backs up `/etc/dnsdist` to `/var/lib/dnsjos/pre-install-<ts>/`
   and runs `dnsjos-agent enroll --adopt`, which imports the secrets from
   `/etc/dnsdist/dnsdist.yml` into `/var/lib/dnsjos/secrets.json` and sends the
   node-specific settings as node overrides (visible on the node page).
3. Review what the agent would do — nothing is swapped or restarted:

   ```sh
   dnsjos-agent plan
   ```

   It prints the effective listeners, ACL size, upstreams + weights, blocking, abuse, CGK,
   webserver and blocklist, runs `dnsdist --check-config` on the rendered files in
   `/etc/dnsdist/.dnsjos-staging/` and shows a unified diff against `/etc/dnsdist/`. If the
   panel has no blocklist build yet, `plan` seeds the agent CDB from
   `/etc/dnsdist/db/blacklist.db` and reports it, so the panel hands out the config.
   Fix anything unexpected with node overrides (node page) and re-run `plan`.
4. Start the agent:

   ```sh
   systemctl enable --now dnsjos-agent
   journalctl -u dnsjos-agent -f
   ```

   On the first apply the agent archives the whole `/etc/dnsdist` (dnsdist_ootb, old CDB)
   to `/var/lib/dnsjos/pre-adopt-<ts>.tar.gz`, seeds the CDB (panel build, else the old
   `db/blacklist.db`), then checks, swaps, restarts dnsdist and waits for its console. If
   dnsdist does not come back, the tree is restored **exactly** from the archive and
   dnsdist restarted; the node shows the apply error. The dnsdist restart is the only
   interruption (a second or two for this node).
5. Verify before moving on (replace `NODE`):

   ```sh
   dig @NODE example.com +short                  # resolves
   dig @NODE <a blocked domain> +short           # your blockpage IPv4
   dig @NODE <a blocked domain> AAAA +short      # your blockpage IPv6
   dig @NODE <a blocked domain> HTTPS            # NOERROR, ANSWER: 0
   kdig @NODE +https example.com; kdig @NODE +tls example.com   # DoH / DoT, if enabled
   ```

   In the panel: the node is `online`, backends up, config and blocklist in sync; the
   blocked query shows up in Reports → Blocked within ~2 minutes (dnstap → agent → panel);
   Grafana still scrapes the node (same webserver address, password and API key).
6. Continue with the next node.

### Manual rollback

```sh
systemctl stop dnsjos-agent
tar -tzf /var/lib/dnsjos/pre-adopt-<ts>.tar.gz >/dev/null   # archive readable
rm -rf /etc/dnsdist && mkdir /etc/dnsdist
tar -C /etc/dnsdist -xpzf /var/lib/dnsjos/pre-adopt-<ts>.tar.gz
systemctl restart dnsdist
systemctl disable dnsjos-agent
```

Later config changes keep the last five managed-file backups in `/var/lib/dnsjos/backup/`.

## Publishing config changes

Profile → Version history → **Publish**. With more than one node on the profile the dialog
defaults to **One node at a time**: nodes get the new version least busy first, and the
next one only after the previous is `online`, reports the new version and its traffic is
back (the apply restarts dnsdist for a second or two). Follow it on the **Upgrades** page
(a `config rollout` run).

* A node that fails to apply it rolls back by itself, is returned to the previous version
  and the rollout pauses. Fix the profile and publish a new version, or **Resume** to retry
  that node.
* **Abort** keeps the nodes not reached yet on the previous version. Publishing the same
  version again without the switch sends it to every node at once.
* Switch it off for an urgent change that must reach every node within ~15 s.
* **Several blockpage IPs** (`blockpage_ipv4`/`blockpage_ipv6` as a comma-separated list)
  need every node on the profile to run an agent that supports them first: an older agent
  cannot render `"a, b"`, fails the apply and rolls back. Upgrade the agents (**Upgrades**
  page) before publishing a version with more than one address per field.

## RPZ master refuses the transfer

`last_error` with `REFUSED` (rcode 5) while the SOA query works means the master is
reachable but its transfer ACL does not allow the panel. Fix it on the master: allow
AXFR/IXFR of the zone from the panel's egress IP, or set a TSIG key there and on the
upstream. Then **Sync** and check serial, domain count and `last_error`. A failed transfer
keeps the previous zone file, so blocking stays on the last good list meanwhile.

## Emergency unblock (allowlist)

When the regulator's list contains something shared — a CDN hostname such as
`cdn.example.net` or an address like `192.0.2.10` — every site behind it breaks. Unblock it
without waiting for a new list:

1. Confirm the match: Blocklist → lookup the name (or IP). It shows which list entry matched
   (`match`, e.g. the parent `example.net`).
2. Blocklist → Allowlist → **Allow**: kind `domain` (the name and everything below it) or
   `ip` (address or CIDR), a reason (ticket/incident id) and, when the list is expected to be
   corrected, an expiry. Allow the narrowest name that fixes the outage — allowing
   `example.net` also unblocks every other `*.example.net` on the list. Or with the API:

   ```sh
   curl -b jar -H 'X-Requested-With: dnsjos' -H 'Content-Type: application/json' \
     -d '{"kind":"domain","value":"cdn.example.net","reason":"INC-123 shared CDN"}' \
     https://panel.example/api/v1/allowlist
   ```

3. Within ~15 s every online node has it (next heartbeat → allowlist fetch →
   `dnsjosAllowReload()`, cached blockpage answers are flushed; no dnsdist restart). Check:

   ```sh
   dig @NODE cdn.example.net +short          # the real address, not the blockpage
   journalctl -u dnsjos-agent | grep 'allowlist applied'
   ```

   The lookup now shows "allowed" (and still "blocked" until the next build drops the entry
   from the CDB — expected). Nodes whose agent predates the allowlist ignore it until
   upgraded; a node that is offline applies it when it reconnects.

4. Remove the entry (or let it expire) once the list is fixed. Nodes re-block names still in
   their CDB within ~15 s; names an earlier build already left out come back with the next
   build — run **Build now** to re-block immediately. Every add/remove is in the audit log.

`whitelist` blocklist sources still work for permanent, reviewed exceptions; they only take
effect with the next build.

## Grafana / read-only API

Dashboards and scripts read panel data with an API token instead of a user login:

1. Settings → API tokens → **New token** (admin): a name (e.g. `grafana`) and an expiry.
   The `djt_…` token is shown **once** — copy it into the tool's secret store.
2. Send it as a bearer token on any GET endpoint a viewer can read (SPEC §10):

   ```sh
   curl -H 'Authorization: Bearer djt_…' \
     'https://panel.example/api/v1/reports/blocked?from=2026-01-01&to=2026-01-31'
   ```

   In Grafana, use a JSON/Infinity data source with the panel URL and a custom header
   `Authorization: Bearer djt_…`.
3. A token is a viewer on GET routes only; admin routes, any change (POST/PUT/PATCH/DELETE)
   and agent routes return 401. An invalid, expired or revoked token is 401 too.
4. Rotate by creating a new token, switching the tool over, then revoking the old one (the
   list shows *Last used*, updated at most once a minute). Create and revoke are audited.

## Alerts (Telegram / webhook)

The panel checks nodes, recursors, builds, RPZ transfers and traffic every minute and lists
open alerts on the Overview (SPEC §21). To get messages:

1. **Telegram**: talk to @BotFather → `/newbot`, copy the token (`123456789:AA…`). Add the bot
   to the NOC group (or make it an admin of a channel). Send any message in the group,
   then open `https://api.telegram.org/bot<token>/getUpdates` and take `chat.id` (groups
   start with `-100`). A public channel can use `@channelname` instead.
2. **Webhook** (Slack, Mattermost, Discord, Google Chat, or your own receiver): create an
   incoming webhook and copy its URL. The body has `text` and `content`, so these work
   without a template.
3. Settings → **Alerts** (admin): paste the token and chat ID and/or the webhook URL, turn on
   **Send notifications**, **Save**, then **Send test**. Each channel reports *sent* or its
   error (a wrong chat ID shows Telegram's own message, e.g. `chat not found`).
4. Secrets are never shown again; type a new value to replace one or use *remove*. The
   panel must reach `api.telegram.org:443` / the webhook host (it honours `HTTPS_PROXY`).

A node that goes offline is announced after 2 minutes; most other rules wait 5–20 minutes so
an apply restart or a single failed transfer stays quiet. Every alert sends one message
when it starts and one when it clears.

## Finding the device behind an NXDOMAIN flood

An *NXDOMAIN high* alert links to **Analytics → Clients** for that node and today: client
addresses ranked by NXDOMAIN answers. An infected device (DGA malware) or a broken app sits
far above the rest. Click it for its trend per day and node, then check **Offenders**: the
abuse limiter may already have flagged it. Behind CGNAT the address is the subscriber's
NAT pool address, so match it with the time in the BNG/CGNAT logs.

Each node keeps its top 100 clients a day (IPv6 per /64) for 30 days. To stop collecting
client addresses, turn off **Settings → Client tracking**: nodes stop on their next poll
and the stored client data is deleted. Needs agents from this release; older agents send
no client data.

## Database backups (Cloudflare R2)

The panel can back up its database every day to an R2 bucket, encrypted (SPEC §22). The
database holds the nodes, profiles, users, audit log and the blocked-query history the
yearly report is built from.

**Set up**

1. Cloudflare dashboard → R2: create a private bucket (e.g. `dnsjos-backups`). Under the
   bucket's *Settings → Object lifecycle rules*, add a rule that deletes objects after, for
   example, 90 days. About 27 MB a day fits in R2's free 10 GB.
2. R2 → *Manage API tokens* → create a token with **Object Read & Write**, limited to that
   bucket. Copy the Access Key ID and the Secret Access Key (shown once) and note your
   account ID.
3. On the panel host, create a passphrase and add it to the panel environment:

   ```sh
   openssl rand -base64 32        # copy the output into your password manager first
   sudoedit /etc/dnsjos/dnsjos.env    # DNSJOS_BACKUP_PASSPHRASE=<that output>
   sudo systemctl restart dnsjos
   ```

   Without the passphrase the backups cannot be opened: keep it somewhere other than this
   server.
4. Settings → **Database backups** (admin): pick the time and timezone, fill in the account
   ID, bucket and keys, turn on **Back up every day** and **Save**. The first backup runs
   within a minute; **Back up now** starts one at any time. Each attempt is listed with its
   size or error, and a failure raises the `backup_failed` alert.

**Restore** (on a rebuilt host: install the panel and Postgres first, then):

```sh
sudo apt install age
# Download dnsjos/YYYY/MM/dnsjos-<time>-<version>.dump.age from the bucket
# (R2 dashboard → bucket → object → Download, or any S3 tool).
age -d -o dnsjos.dump dnsjos-<time>-<version>.dump.age     # asks for the passphrase
sudo systemctl stop dnsjos
sudo -u postgres dropdb --if-exists dnsjos
sudo -u postgres createdb -O dnsjos dnsjos
pg_restore --no-owner --exit-on-error --dbname="$DNSJOS_DATABASE_URL" dnsjos.dump
sudo systemctl start dnsjos
```

Use the same panel version or a newer one: the panel applies newer migrations at start.
Not in the backup: `/etc/dnsjos/dnsjos.env`, the branding directory, and blocklist
artifacts (the next build recreates them). Nodes keep their tokens and reconnect by
themselves.

## Files on a node

| Path | What |
|---|---|
| `/etc/dnsjos/agent.json` | panel URL, node id, node token (0600) |
| `/var/lib/dnsjos/secrets.json` | console key, webserver password + API key (0600) |
| `/var/lib/dnsjos/blocklist/current.cdb` | blocklist read by dnsdist |
| `/etc/dnsdist/dnsjos/allowlist-domains.txt`, `allowlist-ips.txt` | allowlist written by the agent (SPEC §7.5); reloaded with `dnsjosAllowReload()` |
| `/var/lib/dnsjos/blocked-spool/` | blocked-query batches not yet accepted by the panel |
| `/var/lib/dnsjos/pre-adopt-<ts>.tar.gz` | `/etc/dnsdist` before the first dnsjos apply |
| `/etc/dnsdist/dnsdist.conf`, `/etc/dnsdist/dnsjos/*.lua` | rendered by the agent — do not edit |
