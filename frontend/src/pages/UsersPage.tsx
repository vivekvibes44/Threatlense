import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { Badge, Button, Card, Empty, ErrorBox, Field, Loading, PageHeader, formatTime, inputClass } from '../components/ui'
import { useCurrentUser } from '../hooks/useAuth'
import { usersApi } from '../services/extra'
import { ROLE_LABELS } from '../utils/roles'

export function UsersPage() {
  const { data: me } = useCurrentUser()
  const isAdmin = me?.role === 'administrator'
  const queryClient = useQueryClient()
  const users = useQuery({ queryKey: ['users'], queryFn: usersApi.list, enabled: isAdmin })

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('analyst')
  const create = useMutation({
    mutationFn: () => usersApi.create({ username: username.trim(), password, role }),
    onSuccess: () => {
      setUsername('')
      setPassword('')
      queryClient.invalidateQueries({ queryKey: ['users'] })
    },
  })

  if (!isAdmin) return <Empty>User management is for administrators only.</Empty>

  return (
    <section>
      <PageHeader title="Users" subtitle="Create analyst and administrator accounts. Creating a user is recorded in the audit log." />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="New user">
          <form className="space-y-3" onSubmit={(event: FormEvent) => { event.preventDefault(); create.mutate() }}>
            <Field label="Username">
              <input className={inputClass} value={username} onChange={(e) => setUsername(e.target.value)} minLength={3} maxLength={50} autoComplete="off" required />
            </Field>
            <Field label="Password (12 or more characters)">
              <input className={inputClass} type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} maxLength={128} autoComplete="new-password" required />
            </Field>
            <Field label="Role">
              <select className={inputClass} value={role} onChange={(e) => setRole(e.target.value)}>
                <option value="analyst">Security Analyst</option>
                <option value="administrator">Administrator</option>
              </select>
            </Field>
            <ErrorBox error={create.error} />
            {create.isSuccess && <p className="text-sm text-emerald-300">User created.</p>}
            <Button variant="primary" type="submit" disabled={create.isPending}>Create user</Button>
          </form>
        </Card>

        <Card title="Accounts" className="lg:col-span-2">
          {users.isPending && <Loading />}
          <ErrorBox error={users.error} />
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr><th className="py-2">Username</th><th>Role</th><th>Status</th><th>Created</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(users.data ?? []).map((user) => (
                <tr key={user.id}>
                  <td className="py-2">{user.username}</td>
                  <td>{ROLE_LABELS[user.role]}</td>
                  <td>{user.is_active ? <Badge tone="good">active</Badge> : <Badge>disabled</Badge>}</td>
                  <td className="text-slate-400">{formatTime(user.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
    </section>
  )
}