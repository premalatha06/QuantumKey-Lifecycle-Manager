import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, CircleAlert } from 'lucide-react'
import { dashboardApi } from '../services/quantumkey'
import { Loading, StatusBadge } from '../components/ui'

export function CompliancePage() {
  const { data, isLoading, isError } = useQuery({ queryKey: ['dashboard'], queryFn: async () => (await dashboardApi()).data })
  const standards = [
    { name: 'ISO 27001', clause: 'A.8.24 — Use of cryptography', needsAttention: (data?.expired_keys ?? 0) > 0, recommendation: 'Review expired keys and retain records for generation, rotation, revocation, and destruction.' },
    { name: 'PCI DSS', clause: 'Requirement 3.6 — Key management', needsAttention: (data?.expiring_soon ?? 0) > 0, recommendation: 'Review active keys expiring within 30 days and document rotation plans.' },
    { name: 'HIPAA', clause: 'Technical safeguards', needsAttention: false, recommendation: 'Key actions are restricted to authorized administrator and security officer roles.' },
    { name: 'GDPR', clause: 'Article 32 — Security of processing', needsAttention: false, recommendation: 'Retain audit events to support review of security measures and key lifecycle activity.' },
  ]
  if (isLoading) return <Loading />
  return <><header className="mb-8"><p className="text-sm font-medium text-apple-blue">Control assurance</p><h1 className="mt-1 text-3xl font-bold tracking-tight">Compliance monitoring</h1><p className="mt-2 text-apple-muted">Inventory based indicators for key expiry and lifecycle control review.</p></header>
    {isError && <p role="alert" className="mb-4 rounded-xl border border-red-200 bg-red-50 p-3 text-sm text-red-700">Unable to load current inventory metrics.</p>}
    {data && <div className="mb-6 grid gap-4 sm:grid-cols-3"><div className="card"><p className="text-sm text-apple-muted">Active keys</p><p className="mt-2 text-2xl font-bold">{data.active_keys}</p></div><div className="card"><p className="text-sm text-apple-muted">Expiring in 30 days</p><p className="mt-2 text-2xl font-bold">{data.expiring_soon}</p></div><div className="card"><p className="text-sm text-apple-muted">Expired keys</p><p className="mt-2 text-2xl font-bold">{data.expired_keys}</p></div></div>}
    <div className="grid gap-4 lg:grid-cols-2">{standards.map(item => <article className="card" key={item.name}><div className="flex items-start justify-between"><div><h2 className="font-bold">{item.name}</h2><p className="mt-1 text-sm text-apple-muted">{item.clause}</p></div><StatusBadge status={item.needsAttention ? 'attention' : 'passing'}/></div><div className="mt-6 rounded-xl bg-apple-canvas p-4"><div className="flex gap-2">{item.needsAttention ? <CircleAlert size={17} className="mt-0.5 shrink-0 text-amber-600"/> : <CheckCircle2 size={17} className="mt-0.5 shrink-0 text-emerald-600"/>}<p className="text-sm leading-6 text-apple-muted">{item.recommendation}</p></div></div></article>)}</div>
    <div className="card mt-6"><h2 className="font-semibold">About these indicators</h2><p className="mt-1 text-sm text-apple-muted">Status is derived from the current key inventory. These indicators help prioritize review and do not certify regulatory compliance.</p></div>
  </>
}
