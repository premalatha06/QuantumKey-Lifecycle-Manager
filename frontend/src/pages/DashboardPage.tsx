import { useQuery } from '@tanstack/react-query'
import { ArrowRight, CheckCircle2, CircleAlert, Clock3, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import { dashboardApi } from '../services/quantumkey'
import { Loading } from '../components/ui'
import { useAuth } from '../store/auth'
import type { InsightSeverity } from '../types'

const severityStyle: Record<InsightSeverity, { label: string; color: string; Icon: typeof CircleAlert }> = {
  high: { label: 'High priority', color: 'text-red-700 bg-red-50 border-red-100', Icon: ShieldAlert },
  medium: { label: 'Review soon', color: 'text-amber-800 bg-amber-50 border-amber-100', Icon: CircleAlert },
  low: { label: 'Review', color: 'text-slate-700 bg-slate-100 border-slate-200', Icon: Clock3 },
  info: { label: 'Planning', color: 'text-blue-800 bg-blue-50 border-blue-100', Icon: CheckCircle2 },
}

function greeting() {
  const hour = new Date().getHours()
  return hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening'
}

export function DashboardPage() {
  const { user } = useAuth()
  const { data, isLoading, isError } = useQuery({ queryKey: ['dashboard'], queryFn: async () => (await dashboardApi()).data })
  if (isLoading) return <Loading />
  if (isError || !data) return <div className="mx-auto max-w-5xl py-16"><p className="text-sm font-semibold text-red-700">We couldn’t load your security review.</p><p className="mt-2 text-sm text-apple-muted">Check your connection and refresh the page.</p></div>

  const findings = data.security_insights ?? []
  const urgentCount = new Set(findings.filter(item => item.severity === 'high' || item.severity === 'medium').flatMap(item => item.key_ids)).size
  const algorithms = Object.entries(data.algorithm_distribution).filter(([, count]) => count > 0).sort((a, b) => b[1] - a[1])
  const maxAlgorithm = Math.max(...algorithms.map(([, count]) => count), 1)
  const metrics = [
    { label: 'Keys in inventory', value: data.total_keys, note: 'All lifecycle states', Icon: KeyRound },
    { label: 'In service', value: data.active_keys, note: 'Active and not expired', Icon: ShieldCheck },
    { label: 'Expiring soon', value: data.expiring_soon, note: 'Within the next 30 days', Icon: Clock3 },
    { label: 'Past expiry', value: data.expired_keys, note: 'Check current usage', Icon: ShieldAlert },
  ]

  return <div className="mx-auto max-w-6xl pb-10">
    <header className="mb-8 border-b border-apple-line pb-7">
      <p className="text-xs font-semibold uppercase tracking-[0.16em] text-apple-muted">Workspace security</p>
      <div className="mt-3 flex flex-wrap items-end justify-between gap-4">
        <div><h1 className="text-3xl font-semibold tracking-tight text-apple-ink">{greeting()}, {user?.full_name?.split(' ')[0] ?? 'there'}.</h1><p className="mt-2 max-w-2xl text-[15px] leading-6 text-apple-muted">Here’s what’s happening with your keys, and what may need a closer look.</p></div>
        <p className="text-sm text-apple-muted">Review run {new Date().toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</p>
      </div>
    </header>

    <section aria-label="Key inventory summary" className="grid grid-cols-2 gap-px overflow-hidden rounded-2xl border border-apple-line bg-apple-line md:grid-cols-4">
      {metrics.map(({ label, value, note, Icon }) => <div key={label} className="bg-white p-5 sm:p-6"><div className="flex items-center gap-2 text-apple-muted"><Icon size={16}/><p className="text-sm font-medium">{label}</p></div><p className="mt-4 text-3xl font-semibold tracking-tight">{value}</p><p className="mt-1 text-xs text-apple-muted">{note}</p></div>)}
    </section>

    <section className="mt-8" aria-labelledby="review-heading">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-[0.14em] text-apple-muted">Your next steps</p><h2 id="review-heading" className="mt-1 text-xl font-semibold tracking-tight">Security review</h2></div><p className="text-sm text-apple-muted">{urgentCount ? `${urgentCount} key${urgentCount === 1 ? '' : 's'} to review soon` : 'Checks based on your current inventory'}</p></div>
      {findings.length ? <div className="divide-y divide-apple-line rounded-2xl border border-apple-line bg-white">{findings.map(finding => {
        const style = severityStyle[finding.severity] ?? severityStyle.info
        const Icon = style.Icon
        return <article key={finding.id} className="p-5 sm:p-6"><div className="flex flex-wrap items-start justify-between gap-3"><div className="flex min-w-0 items-start gap-3"><span className={`mt-0.5 grid h-9 w-9 shrink-0 place-items-center rounded-xl border ${style.color}`}><Icon size={17}/></span><div><div className="flex flex-wrap items-center gap-2"><h3 className="font-semibold">{finding.title}</h3><span className={`rounded-full px-2.5 py-1 text-xs font-medium ${style.color}`}>{style.label}</span></div><p className="mt-2 max-w-3xl text-sm leading-6 text-apple-muted">{finding.summary}</p></div></div><span className="shrink-0 text-sm font-medium text-apple-muted">{finding.affected_count} {finding.affected_count === 1 ? 'key' : 'keys'}</span></div>
          {finding.key_names.length > 0 && <p className="ml-12 mt-3 text-xs text-apple-muted">{finding.key_names.join(' · ')}{finding.affected_count > finding.key_names.length ? ` and ${finding.affected_count - finding.key_names.length} more` : ''}</p>}
          <div className="ml-12 mt-4 flex flex-wrap items-center justify-between gap-3"><p className="max-w-3xl text-sm"><span className="font-medium">Suggested next step:</span> <span className="text-apple-muted">{finding.recommendation}</span></p><Link to="/keys" className="inline-flex shrink-0 items-center gap-1 text-sm font-semibold text-apple-blue hover:underline">Review keys <ArrowRight size={15}/></Link></div>
        </article>
      })}</div> : <div className="flex items-start gap-4 rounded-2xl border border-emerald-200 bg-emerald-50/70 p-5 sm:p-6"><span className="grid h-10 w-10 shrink-0 place-items-center rounded-full bg-white text-emerald-700"><CheckCircle2 size={20}/></span><div><h3 className="font-semibold text-emerald-950">No issues found in these checks</h3><p className="mt-1 text-sm leading-6 text-emerald-900/75">Your inventory has no expiry or rotation items flagged by the current review. This check covers recorded key metadata; it does not scan systems for active attacks or replace a security assessment.</p></div></div>}
      <p className="mt-3 text-xs leading-5 text-apple-muted">These findings come from inventory rules, not an AI model or live threat feed. They help prioritize review and do not confirm that a key has been compromised.</p>
    </section>

    <div className="mt-8 grid gap-6 lg:grid-cols-2">
      <section className="rounded-2xl border border-apple-line bg-white p-5 sm:p-6" aria-labelledby="algorithms-heading"><div className="flex items-baseline justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-[0.14em] text-apple-muted">At a glance</p><h2 id="algorithms-heading" className="mt-1 text-lg font-semibold">Algorithms in use</h2></div><Link to="/keys" className="text-sm font-semibold text-apple-blue hover:underline">Inventory</Link></div>{algorithms.length ? <div className="mt-5 space-y-4">{algorithms.map(([name, count]) => <div key={name}><div className="mb-1.5 flex justify-between text-sm"><span className="font-medium">{name}</span><span className="text-apple-muted">{count}</span></div><div className="h-1.5 overflow-hidden rounded-full bg-apple-canvas"><div className="h-full rounded-full bg-apple-blue" style={{ width: `${(count / maxAlgorithm) * 100}%` }}/></div></div>)}</div> : <p className="mt-5 text-sm text-apple-muted">Generated keys will appear here.</p>}</section>
      <section className="rounded-2xl border border-apple-line bg-white p-5 sm:p-6" aria-labelledby="activity-heading"><div className="flex items-baseline justify-between gap-3"><div><p className="text-xs font-semibold uppercase tracking-[0.14em] text-apple-muted">Recent changes</p><h2 id="activity-heading" className="mt-1 text-lg font-semibold">Activity</h2></div>{(user?.role === 'admin' || user?.role === 'auditor') && <Link to="/audit" className="inline-flex items-center gap-1 text-sm font-semibold text-apple-blue hover:underline">Audit log <ArrowRight size={14}/></Link>}</div><div className="mt-4 divide-y divide-apple-line">{data.recent_activities.length ? data.recent_activities.slice(0, 5).map(item => <div key={item.id} className="flex items-start justify-between gap-4 py-3"><div className="min-w-0"><p className="truncate text-sm font-medium">{item.action.replaceAll('_', ' ').toLowerCase()}</p><p className="mt-1 truncate text-xs text-apple-muted">{item.details ?? item.resource_type}</p></div><time className="shrink-0 text-xs text-apple-muted">{new Date(item.created_at).toLocaleDateString()}</time></div>) : <p className="py-4 text-sm text-apple-muted">Key and account activity will appear here.</p>}</div></section>
    </div>
  </div>
}

