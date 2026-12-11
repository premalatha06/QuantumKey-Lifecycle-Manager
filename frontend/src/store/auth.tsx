import { createContext, useContext, useEffect, useState } from 'react'
import type { User } from '../types'
import { authApi } from '../services/quantumkey'

type AuthContextType = { user: User | null; ready: boolean; login: (email: string, password: string) => Promise<void>; logout: () => Promise<void>; register: (name: string, email: string, password: string) => Promise<void> }
const AuthContext = createContext<AuthContextType | null>(null)
export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null); const [ready, setReady] = useState(false)
  useEffect(() => { const saved = localStorage.getItem('qk_user'); if (saved) setUser(JSON.parse(saved)); setReady(true) }, [])
  const setSession = (token: string, account: User) => { localStorage.setItem('qk_token', token); localStorage.setItem('qk_user', JSON.stringify(account)); setUser(account) }
  const login = async (email: string, password: string) => { const { data } = await authApi.login({ email, password }); setSession(data.access_token, data.user) }
  const register = async (full_name: string, email: string, password: string) => { await authApi.register({ full_name, email, password }); await login(email, password) }
  const logout = async () => { try { await authApi.logout() } finally { localStorage.removeItem('qk_token'); localStorage.removeItem('qk_user'); setUser(null) } }
  return <AuthContext.Provider value={{ user, ready, login, logout, register }}>{children}</AuthContext.Provider>
}
export const useAuth = () => { const context = useContext(AuthContext); if (!context) throw new Error('useAuth must be used inside AuthProvider'); return context }
