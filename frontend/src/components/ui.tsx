import { LoaderCircle } from 'lucide-react'
import type { KeyStatus } from '../types'

export const Loading = () => <div className="flex min-h-48 items-center justify-center"><LoaderCircle className="animate-spin text-apple-blue" /></div>
export const Empty = ({ title, message }: { title: string; message: string }) => <div className="card text-center"><h3 className="font-semibold">{title}</h3><p className="mt-1 text-sm text-apple-muted">{message}</p></div>
export const StatusBadge = ({ status }: { status: KeyStatus | 'passing' | 'attention' }) => { const tone = status === 'active' || status === 'passing' ? 'bg-emerald-50 text-emerald-700' : status === 'revoked' ? 'bg-red-50 text-red-700' : 'bg-amber-50 text-amber-700'; return <span className={`rounded-full px-2.5 py-1 text-xs font-semibold capitalize ${tone}`}>{status.replace('_', ' ')}</span> }
