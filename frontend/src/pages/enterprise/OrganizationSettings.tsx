import React, { useEffect, useState } from 'react';
import { Building2, ShieldCheck } from 'lucide-react';
import { api } from '../../services/api';
import { Card } from '../../components/UI/Card';
import { Badge } from '../../components/UI/Badge';
import { MiniCategoryBars, MiniDonut } from '../../components/charts/MiniCharts';

interface Org {
  id: number;
  name: string;
  slug: string;
  plan_tier: string;
  security_policy: Record<string, unknown>;
}

export const OrganizationSettings: React.FC = () => {
  const [orgs, setOrgs] = useState<Org[]>([]);

  useEffect(() => {
    api.get<Org[]>('/api/organizations/').then(setOrgs).catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div className="soc-surface flex items-center gap-3 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
          <Building2 className="soc-accent-text h-5 w-5" />
        </div>
        <div>
          <h1 className="text-xl font-bold text-white">Organization &amp; Tenant Settings</h1>
          <p className="text-xs text-slate-400">Multi-tenant isolation boundaries &amp; automated security policy configuration</p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <MiniDonut
          title="Policy Controls Enabled"
          value={orgs.reduce((acc, o) => acc + Object.keys(o.security_policy || {}).length, 0)}
          total={Math.max(1, orgs.length * 3)}
          subtitle="Tenant baseline coverage"
        />
        <MiniCategoryBars
          title="Active Tenants by Tier"
          items={[
            { label: 'Enterprise', count: orgs.filter((o) => o.plan_tier === 'enterprise').length },
            { label: 'Standard', count: orgs.filter((o) => o.plan_tier !== 'enterprise').length, color: '#2dd4bf' },
          ]}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {orgs.map((org) => (
          <Card key={org.id} title={org.name} subtitle={`Tenant slug: ${org.slug}`} action={<Badge label={org.plan_tier} />}>
            <div className="space-y-2">
              {Object.entries(org.security_policy || {}).map(([k, v]) => (
                <div key={k} className="flex items-center justify-between rounded-xl border border-white/10 bg-black/40 px-3 py-2 text-xs">
                  <span className="flex items-center gap-2 font-mono text-slate-300">
                    <ShieldCheck className="soc-accent-text h-3.5 w-3.5" />
                    {k}
                  </span>
                  <span className="font-mono font-semibold text-white">{String(v)}</span>
                </div>
              ))}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
};
