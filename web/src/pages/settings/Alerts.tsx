import { useState, type FormEvent } from 'react'
import { LuBell, LuSave, LuSend } from 'react-icons/lu'
import { toast } from 'sonner'

import { Field } from '@/components/ops/Field'
import { toastError } from '@/components/ops/toast'
import { TimeAgo } from '@/components/TimeAgo'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { useAlertChannels, useTestAlerts, useUpdateAlertChannels } from '@/lib/api/client'
import type { AlertChannels, AlertChannelsUpdate, AlertTestResult } from '@/lib/api/types'

/** Admin-only: where alert notifications go (SPEC §21). Secrets are write-only. */
export function AlertChannelsCard() {
  const { data, error } = useAlertChannels()
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <LuBell className="size-5" aria-hidden />
          Alerts
        </CardTitle>
        <CardDescription>
          The panel checks nodes, recursors, blocklist builds, RPZ transfers and traffic every minute. Telegram and the webhook get a message when an alert
          starts and when it clears; open alerts are listed on the Overview.
        </CardDescription>
      </CardHeader>
      <CardContent>
        {data ? (
          // Remount when the saved config changes, not when only the delivery status does.
          <ChannelsForm key={[data.enabled, data.telegram_chat_id, data.has_telegram_token, data.has_webhook, data.webhook_host].join('|')} saved={data} />
        ) : error ? (
          <p className="text-sm text-destructive">Could not load alert channels: {error.message}</p>
        ) : (
          <Skeleton className="h-64 w-full" />
        )}
      </CardContent>
    </Card>
  )
}

function ChannelsForm({ saved }: { saved: AlertChannels }) {
  const [enabled, setEnabled] = useState(saved.enabled)
  const [token, setToken] = useState('')
  const [chat, setChat] = useState(saved.telegram_chat_id)
  const [webhook, setWebhook] = useState('')
  const [results, setResults] = useState<AlertTestResult[]>()
  const update = useUpdateAlertChannels()
  const test = useTestAlerts()

  const patch: AlertChannelsUpdate = {}
  if (enabled !== saved.enabled) patch.enabled = enabled
  if (token.trim()) patch.telegram_bot_token = token.trim()
  if (chat.trim() !== saved.telegram_chat_id) patch.telegram_chat_id = chat.trim()
  if (webhook.trim()) patch.webhook_url = webhook.trim()
  const dirty = Object.keys(patch).length > 0
  const configured = saved.has_telegram_token || saved.has_webhook

  const save = (p: AlertChannelsUpdate, done: string) =>
    update.mutate(p, { onSuccess: () => toast.success(done), onError: toastError })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    save(patch, 'Alert channels saved')
  }
  const sendTest = () =>
    test.mutate(undefined, {
      onSuccess: (r) => {
        setResults(r)
        if (r.every((x) => x.ok)) toast.success('Test message sent')
      },
      onError: toastError,
    })

  return (
    <form onSubmit={submit} className="grid gap-5">
      <div className="flex items-center gap-3">
        <Switch id="alerts-enabled" checked={enabled} onCheckedChange={setEnabled} />
        <Label htmlFor="alerts-enabled">Send notifications</Label>
        {!configured && <span className="text-xs text-muted-foreground">Set up Telegram or a webhook first.</span>}
      </div>

      <fieldset className="grid min-w-0 gap-4 sm:grid-cols-2">
        <legend className="mb-2 text-sm font-medium">Telegram</legend>
        <Field
          id="alerts-token"
          label="Bot token"
          hint={
            saved.has_telegram_token ? (
              <>
                Set. Type a new one to replace it, or{' '}
                <button type="button" className="underline hover:text-foreground" disabled={update.isPending} onClick={() => save({ telegram_bot_token: '', telegram_chat_id: '' }, 'Telegram removed')}>
                  remove Telegram
                </button>
                .
              </>
            ) : (
              <>From @BotFather; add the bot to the group or channel.</>
            )
          }
        >
          <Input
            id="alerts-token"
            type="password"
            autoComplete="off"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder={saved.has_telegram_token ? '•••••••• (saved)' : '123456789:AA…'}
          />
        </Field>
        <Field id="alerts-chat" label="Chat ID" hint="Numeric ID (groups start with -100) or @channelname.">
          <Input id="alerts-chat" value={chat} onChange={(e) => setChat(e.target.value)} placeholder="-1001234567890" />
        </Field>
      </fieldset>

      <fieldset className="grid min-w-0 gap-4">
        <legend className="mb-2 text-sm font-medium">Webhook</legend>
        <Field
          id="alerts-webhook"
          label="URL"
          hint={
            saved.has_webhook ? (
              <>
                Posting to {saved.webhook_host}. Type a new URL to replace it, or{' '}
                <button type="button" className="underline hover:text-foreground" disabled={update.isPending} onClick={() => save({ webhook_url: '' }, 'Webhook removed')}>
                  remove it
                </button>
                .
              </>
            ) : (
              <>
                Gets JSON with <code className="font-mono">text</code> (Slack, Mattermost, Google Chat), <code className="font-mono">content</code> (Discord),{' '}
                <code className="font-mono">status</code> and <code className="font-mono">alert</code>.
              </>
            )
          }
        >
          <Input
            id="alerts-webhook"
            type="url"
            autoComplete="off"
            value={webhook}
            onChange={(e) => setWebhook(e.target.value)}
            placeholder={saved.has_webhook ? `${saved.webhook_host}/… (saved)` : 'https://hooks.example.com/…'}
          />
        </Field>
      </fieldset>

      <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-4">
        <div className="text-xs text-muted-foreground">
          {saved.last_error ? (
            <span className="break-words text-destructive">Last alert delivery failed: {saved.last_error}</span>
          ) : saved.last_sent_at ? (
            <>
              Last alert sent <TimeAgo date={saved.last_sent_at} />
            </>
          ) : (
            'No alert sent since the panel started.'
          )}
        </div>
        <div className="flex gap-2">
          <Button type="button" variant="outline" disabled={!configured || dirty || test.isPending} onClick={sendTest} title={dirty ? 'Save first: the test uses the saved channels' : undefined}>
            <LuSend />
            {test.isPending ? 'Sending…' : 'Send test'}
          </Button>
          <Button type="submit" disabled={!dirty || update.isPending}>
            <LuSave />
            {update.isPending ? 'Saving…' : 'Save'}
          </Button>
        </div>
      </div>
      {results && (
        <ul className="grid gap-1 text-sm">
          {results.map((r) => (
            <li key={r.channel} className={`break-words ${r.ok ? 'text-success' : 'text-destructive'}`}>
              {r.channel === 'telegram' ? 'Telegram' : 'Webhook'}: {r.ok ? 'sent' : r.error}
            </li>
          ))}
        </ul>
      )}
    </form>
  )
}
