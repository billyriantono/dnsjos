import { useState, type FormEvent } from 'react'
import { LuDatabaseBackup, LuPlay, LuSave, LuTriangleAlert } from 'react-icons/lu'
import { toast } from 'sonner'

import { DataTable, type Column } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { Field } from '@/components/ops/Field'
import { toastError } from '@/components/ops/toast'
import { TimeAgo } from '@/components/TimeAgo'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { useBackups, useBackupSettings, useRunBackup, useUpdateBackupSettings } from '@/lib/api/client'
import type { Backup, BackupSettings, BackupSettingsUpdate } from '@/lib/api/types'
import { fmtBytes } from '@/lib/format'

const ZONES = Intl.supportedValuesOf('timeZone')

/** Admin-only: daily encrypted database backups to Cloudflare R2 (SPEC §22). */
export function BackupsCard() {
  const { data, error } = useBackupSettings()
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <LuDatabaseBackup className="size-5" aria-hidden />
          Database backups
        </CardTitle>
        <CardDescription>
          Once a day the panel dumps its database (nodes, profiles, report history, audit log, users), encrypts it and uploads it to a
          Cloudflare R2 bucket. Restore steps are in OPERATIONS.md.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6">
        {data ? (
          // Remount when the saved settings change, so the form shows them.
          <BackupForm key={JSON.stringify(data)} saved={data} />
        ) : error ? (
          <p className="text-sm text-destructive">Could not load backup settings: {error.message}</p>
        ) : (
          <Skeleton className="h-64 w-full" />
        )}
        <History />
      </CardContent>
    </Card>
  )
}

function Passphrase({ state }: { state: BackupSettings['passphrase'] }) {
  if (state === 'ok')
    return (
      <p className="text-xs text-muted-foreground">
        Encrypted with <code className="font-mono">DNSJOS_BACKUP_PASSPHRASE</code> (age). Keep a copy of it outside this server: without it the
        backups cannot be opened.
      </p>
    )
  return (
    <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm">
      <LuTriangleAlert className="mt-0.5 shrink-0 text-warning" aria-hidden />
      <p>
        {state === 'missing' ? 'Backups are encrypted, but ' : ''}
        <code className="font-mono">DNSJOS_BACKUP_PASSPHRASE</code> {state === 'missing' ? 'is not set' : 'is shorter than 16 characters'}. Add it to{' '}
        <code className="font-mono">/etc/dnsjos/dnsjos.env</code> (for example the output of <code className="font-mono">openssl rand -base64 32</code>),
        restart the panel and keep a copy in your password manager.
      </p>
    </div>
  )
}

function BackupForm({ saved }: { saved: BackupSettings }) {
  const [s, setS] = useState({ ...saved, r2_secret_access_key: '' })
  const update = useUpdateBackupSettings()
  const run = useRunBackup()

  const patch: BackupSettingsUpdate = {}
  if (s.enabled !== saved.enabled) patch.enabled = s.enabled
  for (const k of ['time', 'timezone', 'r2_account_id', 'r2_bucket', 'r2_access_key_id'] as const) if (s[k].trim() !== saved[k]) patch[k] = s[k].trim()
  if (s.r2_secret_access_key.trim()) patch.r2_secret_access_key = s.r2_secret_access_key.trim()
  const dirty = Object.keys(patch).length > 0
  const ready = saved.passphrase === 'ok' && saved.has_r2_secret && !!saved.r2_account_id && !!saved.r2_bucket && !!saved.r2_access_key_id
  const set = (k: keyof typeof s) => (e: React.ChangeEvent<HTMLInputElement>) => setS({ ...s, [k]: e.target.value })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    update.mutate(patch, { onSuccess: () => toast.success('Backup settings saved'), onError: toastError })
  }
  const runNow = () => run.mutate(undefined, { onSuccess: () => toast.success('Backup started'), onError: toastError })
  const next =
    saved.next_run_at &&
    new Intl.DateTimeFormat('en-GB', { timeZone: saved.timezone, dateStyle: 'medium', timeStyle: 'short' }).format(new Date(saved.next_run_at))

  return (
    <form onSubmit={submit} className="grid gap-5">
      <Passphrase state={saved.passphrase} />
      <div className="flex flex-wrap items-center gap-3">
        <Switch id="backup-enabled" checked={s.enabled} onCheckedChange={(enabled) => setS({ ...s, enabled })} />
        <Label htmlFor="backup-enabled">Back up every day</Label>
        {next && <span className="text-xs text-muted-foreground">Next: {next} ({saved.timezone})</span>}
      </div>

      <fieldset className="grid min-w-0 gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-sm font-medium">Schedule</legend>
        <Field id="backup-time" label="Time" hint="When traffic is lowest. A failed backup is retried every hour.">
          <Input id="backup-time" type="time" required value={s.time} onChange={set('time')} />
        </Field>
        <Field id="backup-tz" label="Timezone" hint="Asia/Jakarta (WIB), Asia/Makassar (WITA), Asia/Jayapura (WIT), …">
          <Input id="backup-tz" list="backup-zones" required value={s.timezone} onChange={set('timezone')} />
          <datalist id="backup-zones">
            {ZONES.map((z) => (
              <option key={z} value={z} />
            ))}
          </datalist>
        </Field>
      </fieldset>

      <fieldset className="grid min-w-0 gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-sm font-medium">Cloudflare R2</legend>
        <Field id="backup-account" label="Account ID" hint="Cloudflare dashboard → R2 → Account details.">
          <Input id="backup-account" value={s.r2_account_id} onChange={set('r2_account_id')} placeholder="32 hex characters" autoComplete="off" />
        </Field>
        <Field id="backup-bucket" label="Bucket" hint="A private bucket; set a lifecycle rule to delete old backups.">
          <Input id="backup-bucket" value={s.r2_bucket} onChange={set('r2_bucket')} placeholder="dnsjos-backups" autoComplete="off" />
        </Field>
        <Field id="backup-key" label="Access key ID" hint="From an R2 API token with Object Read & Write on this bucket only.">
          <Input id="backup-key" value={s.r2_access_key_id} onChange={set('r2_access_key_id')} autoComplete="off" />
        </Field>
        <Field id="backup-secret" label="Secret access key" hint={saved.has_r2_secret ? 'Set. Type a new one to replace it.' : 'Shown once when the token is created.'}>
          <Input
            id="backup-secret"
            type="password"
            autoComplete="off"
            value={s.r2_secret_access_key}
            onChange={set('r2_secret_access_key')}
            placeholder={saved.has_r2_secret ? '•••••••• (saved)' : ''}
          />
        </Field>
      </fieldset>

      <div className="flex flex-wrap justify-end gap-2 border-t pt-4">
        <Button
          type="button"
          variant="outline"
          disabled={!ready || dirty || run.isPending}
          onClick={runNow}
          title={dirty ? 'Save first' : !ready ? 'Set the passphrase and R2 first' : undefined}
        >
          <LuPlay />
          Back up now
        </Button>
        <Button type="submit" disabled={!dirty || update.isPending}>
          <LuSave />
          {update.isPending ? 'Saving…' : 'Save'}
        </Button>
      </div>
    </form>
  )
}

const STATUS: Record<Backup['status'], { label: string; variant: 'default' | 'secondary' | 'destructive' }> = {
  ok: { label: 'ok', variant: 'default' },
  running: { label: 'running…', variant: 'secondary' },
  failed: { label: 'failed', variant: 'destructive' },
}

function History() {
  const { data, isPending, error } = useBackups()
  const columns: Column<Backup>[] = [
    { key: 'started', header: 'Started', sortValue: (b) => b.started_at, cell: (b) => <TimeAgo date={b.started_at} /> },
    { key: 'status', header: 'Status', cell: (b) => <Badge variant={STATUS[b.status].variant}>{STATUS[b.status].label}</Badge> },
    { key: 'trigger', header: 'Trigger', cell: (b) => <span className="text-muted-foreground">{b.trigger}</span> },
    { key: 'size', header: 'Size', align: 'right', cell: (b) => (b.size_bytes ? fmtBytes(b.size_bytes) : '—') },
    {
      key: 'object',
      header: 'Object / error',
      className: 'whitespace-normal',
      cell: (b) =>
        b.error ? (
          <span className="break-words text-destructive">{b.error}</span>
        ) : (
          <code className="font-mono text-xs break-all text-muted-foreground">{b.object_key || '—'}</code>
        ),
    },
  ]
  return (
    <div className="grid gap-2">
      <h3 className="text-sm font-medium">Recent backups</h3>
      <DataTable
        columns={columns}
        rows={data?.items}
        loading={isPending}
        error={error}
        rowKey={(b) => String(b.id)}
        defaultSort={{ key: 'started', desc: true }}
        empty={<EmptyState icon={LuDatabaseBackup} title="No backups yet" description="The first one runs within a minute of turning backups on." />}
      />
    </div>
  )
}
