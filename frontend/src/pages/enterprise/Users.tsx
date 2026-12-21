import React, { useEffect, useState } from 'react';
import { UserPlus, Users as UsersIcon } from 'lucide-react';
import { api } from '../../services/api';
import { UserProfile } from '../../services/auth';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { Modal } from '../../components/UI/Modal';
import { Alert } from '../../components/UI/Alert';
import { MiniCategoryBars, MiniDonut } from '../../components/charts/MiniCharts';

export const Users: React.FC = () => {
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [openAdd, setOpenAdd] = useState(false);
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('SECURITY_ANALYST');
  const [error, setError] = useState('');

  const load = () => {
    api.get<UserProfile[]>('/api/users/').then(setUsers).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const addUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      await api.post('/api/users/', { full_name: fullName, email, password, role });
      setFullName('');
      setEmail('');
      setPassword('');
      setOpenAdd(false);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create user');
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <UsersIcon className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Tenant Users &amp; RBAC</h1>
            <p className="text-xs text-slate-400">Role-based access control scoped by organization tenant ({users.length})</p>
          </div>
        </div>
        <Button size="sm" onClick={() => setOpenAdd(true)}>
          <UserPlus className="h-4 w-4" />
          <span>Add User</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <MiniDonut
          title="Active Accounts"
          value={users.filter((u) => u.is_active).length}
          total={users.length}
          subtitle="Verified tenant identities"
          color="#10b981"
        />
        <MiniCategoryBars
          title="RBAC Role Distribution"
          items={['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST', 'EMPLOYEE'].map((r) => ({
            label: r.replace('_', ' '),
            count: users.filter((u) => u.role === r).length,
          }))}
        />
      </div>

      <Card interactive3D={false}>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="py-2.5 pr-4">Name</th>
                <th className="py-2.5 pr-4">Email</th>
                <th className="py-2.5 pr-4">Role</th>
                <th className="py-2.5">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/10">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-white/5">
                  <td className="py-3 pr-4 font-medium text-slate-100">{u.full_name}</td>
                  <td className="py-3 pr-4 font-mono text-slate-300">{u.email}</td>
                  <td className="py-3 pr-4"><Badge label={u.role} /></td>
                  <td className="py-3"><Badge label={u.is_active ? 'SAFE' : 'HIGH'} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Modal open={openAdd} onClose={() => setOpenAdd(false)} title="Provision Tenant User">
        <form onSubmit={addUser} className="space-y-3">
          {error && <Alert variant="error" message={error} />}
          <input
            required
            placeholder="Full Name"
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <input
            type="email"
            required
            placeholder="Email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <input
            type="password"
            minLength={6}
            required
            placeholder="Password (min 6 chars)"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <select
            value={role}
            onChange={(e) => setRole(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          >
            <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
            <option value="ORGANIZATION_ADMIN">ORGANIZATION_ADMIN</option>
            <option value="EMPLOYEE">EMPLOYEE</option>
          </select>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="secondary" onClick={() => setOpenAdd(false)}>Cancel</Button>
            <Button type="submit">Create User</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
