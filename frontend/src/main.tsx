import React from 'react'
import ReactDOM from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Navigate, Outlet, RouterProvider, createBrowserRouter } from 'react-router-dom'
import './index.css'
import { AuthProvider, useAuth } from './store/auth'
import { AppLayout } from './layouts/AppLayout'
import { AuthPage } from './pages/AuthPage'
import { DashboardPage } from './pages/DashboardPage'
import { KeysPage } from './pages/KeysPage'
import { AuditPage } from './pages/AuditPage'
import { CompliancePage } from './pages/CompliancePage'
import { UsersPage } from './pages/UsersPage'
import { SettingsPage } from './pages/SettingsPage'
import { AutomaticProtectedFilesPage } from './pages/AutomaticProtectedFilesPage'

const ProtectedFilesPage = AutomaticProtectedFilesPage

function Guard() { const { user, ready } = useAuth(); if (!ready) return null; return user ? <Outlet/> : <Navigate to="/login" replace/> }
function AdminGuard() { const { user } = useAuth(); return user?.role === 'admin' ? <Outlet/> : <Navigate to="/" replace/> }
const router = createBrowserRouter([{ path: '/login', element: <AuthPage mode="login"/> }, { path: '/register', element: <AuthPage mode="register"/> }, { element: <Guard/>, children: [{ element: <AppLayout/>, children: [{ index: true, element: <DashboardPage/> }, { path: 'keys', element: <KeysPage/> }, { path: 'protected-files', element: <ProtectedFilesPage/> }, { path: 'audit', element: <AuditPage/> }, { path: 'compliance', element: <CompliancePage/> }, { path: 'settings', element: <SettingsPage/> }, { element: <AdminGuard/>, children: [{ path: 'users', element: <UsersPage/> }] }] }] }, { path: '*', element: <Navigate to="/" replace/> }])
ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><QueryClientProvider client={new QueryClient()}><AuthProvider><RouterProvider router={router}/></AuthProvider></QueryClientProvider></React.StrictMode>)
