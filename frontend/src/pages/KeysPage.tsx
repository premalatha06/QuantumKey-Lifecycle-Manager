import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, RotateCw, Search, ShieldOff, Trash2 } from 'lucide-react'
import { useMemo, useState } from 'react'
import { KeyDialog } from '../components/key-dialog'
import { Empty, Loading, StatusBadge } from '../components/ui'
import { keyApi } from '../services/quantumkey'
import { useAuth } from '../store/auth'
import type { KeyStatus } from '../types'

const statuses: Array<KeyStatus | 'all'> = ['all', 'active', 'rotated', 'revoked', 'expired']

export function KeysPage() {
  const [search, setSearch] = useState('')
  const [status, setStatus] = useState<KeyStatus | 'all'>('all')
  const [dialog, setDialog] = useState(false)
  const { user } = useAuth()
  const client = useQueryClient()
  const canWrite = user?.role === 'admin' || user?.role === 'security_officer'
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['keys', search],
    queryFn: async () => (await keyApi.list(search)).data,
  })
  const refresh = () => {
    void client.invalidateQueries({ queryKey: ['keys'] })
    void client.invalidateQueries({ queryKey: ['dashboard'] })
  }
  const create = useMutation({ mutationFn: keyApi.create, onSuccess: refresh })
  const rotate = useMutation({ mutationFn: keyApi.rotate, onSuccess: refresh })
  const revoke = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => keyApi.revoke(id, reason), onSuccess: refresh })
  const remove = useMutation({ mutationFn: keyApi.remove, onSuccess: refresh })
  const visible = useMemo(() => (data ?? []).filter(item => {
    const expired = item.status === 'active' && item.expires_at !== null && new Date(item.expires_at).getTime() <= Date.now()
    return status === 'all' || item.status === status || (status === 'expired' && expired)
  }), [data, status])
  const mutationError = [create.error, rotate.error, revoke.error, remove.error].find(Boolean)
  const message = (value: unknown) => value instanceof Error ? value.message : 'The request could not be completed.'
  return <>
    <header className="mb-8 flex flex-wrap items-end justify-between gap-4"><div><p className="text-sm font-medium text-apple-blue">Secure inventory</p><h1 className="mt-1 text-3xl font-bold tracking-tight">Key management</h1><p className="mt-2 text-apple-muted">Generate, rotate, revoke, and monitor cryptographic keys.</p></div>{canWrite && <button className="btn-primary" onClick={() => setDialog(true)}><Plus size={18}/>Generate key</button>}</header>
    {mutationError && <p role="alert" className="mb-4 rounded-xl border border-red-200 bg-red-50 p-3 text-sm text-red-700">{message(mutationError)}</p>}
    {isError && <p role="alert" className="mb-4 rounded-xl border border-red-200 bg-red-50 p-3 text-sm text-red-700">Could not load keys: {message(error)}</p>}
    <div className="card overflow-hidden p-0"><div className="flex flex-wrap items-center justify-between gap-4 border-b border-apple-line p-5"><div className="relative w-full max-w-sm"><Search className="absolute left-3 top-2.5 text-apple-muted" size={18}/><input className="field pl-10" placeholder="Search by name or algorithm" value={search} onChange={e => setSearch(e.target.value)}/></div><div className="flex items-center gap-3"><label className="sr-only" htmlFor="key-status">Filter by status</label><select id="key-status" className="field w-auto" value={status} onChange={e => setStatus(e.target.value as KeyStatus | 'all')}>{statuses.map(item => <option key={item} value={item}>{item === 'all' ? 'All statuses' : item[0].toUpperCase() + item.slice(1)}</option>)}</select><p className="whitespace-nowrap text-sm text-apple-muted">{visible.length} keys</p></div></div>
    {isLoading ? <Loading/> : !visible.length ? <div className="p-6"><Empty title="No keys found" message="Adjust the search or status filter, or generate a key to start your inventory."/></div> : <div className="overflow-x-auto"><table className="w-full min-w-[850px] text-left text-sm"><thead className="bg-apple-canvas text-xs uppercase tracking-wide text-apple-muted"><tr><th className="px-5 py-3 font-medium">Key</th><th className="px-5 py-3 font-medium">Algorithm</th><th className="px-5 py-3 font-medium">Status</th><th className="px-5 py-3 font-medium">Expiry</th><th className="px-5 py-3 font-medium">Owner</th><th className="px-5 py-3 font-medium">Actions</th></tr></thead><tbody className="divide-y divide-apple-line">{visible.map(item => {
      const isExpired = item.status === 'active' && item.expires_at !== null && new Date(item.expires_at).getTime() <= Date.now()
      const effectiveStatus: KeyStatus = isExpired ? 'expired' : item.status
      return <tr key={item.id}><td className="px-5 py-4"><p className="font-semibold">{item.name}</p><p className="mt-1 font-mono text-xs text-apple-muted">{item.id.slice(0, 8)}…</p></td><td className="px-5 py-4"><p className="font-medium">{item.algorithm}</p><p className="text-xs text-apple-muted">{item.key_size}-bit</p></td><td className="px-5 py-4"><StatusBadge status={effectiveStatus}/></td><td className="px-5 py-4 text-apple-muted">{item.expires_at ? new Date(item.expires_at).toLocaleDateString() : 'No expiry'}</td><td className="px-5 py-4 font-mono text-xs text-apple-muted">{item.owner_id.slice(0, 8)}</td><td className="px-5 py-4"><div className="flex gap-2">{canWrite && item.status === 'active' && <><button title="Rotate" aria-label={`Rotate ${item.name}`} disabled={rotate.isPending} className="rounded-lg p-2 text-apple-blue hover:bg-blue-50 disabled:opacity-50" onClick={() => rotate.mutate(item.id)}><RotateCw size={17}/></button><button title="Revoke" aria-label={`Revoke ${item.name}`} disabled={revoke.isPending} className="rounded-lg p-2 text-amber-600 hover:bg-amber-50 disabled:opacity-50" onClick={() => { const reason = window.prompt('Revocation reason'); if (reason?.trim()) revoke.mutate({ id: item.id, reason: reason.trim() }) }}><ShieldOff size={17}/></button></>}{user?.role === 'admin' && <button title="Delete" aria-label={`Delete ${item.name}`} disabled={remove.isPending} className="rounded-lg p-2 text-red-600 hover:bg-red-50 disabled:opacity-50" onClick={() => window.confirm(`Delete ${item.name}? This cannot be undone.`) && remove.mutate(item.id)}><Trash2 size={17}/></button>}</div></td></tr>
    })}</tbody></table></div>}</div>
    {dialog && <KeyDialog onClose={() => setDialog(false)} onSubmit={async values => { await create.mutateAsync(values) }}/>}
  </>
}

