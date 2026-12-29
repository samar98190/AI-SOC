import React, { useEffect, useState } from 'react';
import { Plus, RotateCcw, Server, ShieldOff } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { Modal } from '../../components/UI/Modal';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';

interface DeviceRow {
  id: number;
  hostname: string;
  ip_address: string;
  os_type: string;
  status: string;
  risk_score: number;
}

export const Devices: React.FC = () => {
  const [devices, setDevices] = useState<DeviceRow[]>([]);
  const [openAdd, setOpenAdd] = useState(false);
  const [hostname, setHostname] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [osType, setOsType] = useState('Ubuntu 24.04');

  const load = () => {
    api.get<DeviceRow[]>('/api/devices/').then(setDevices).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const addDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    await api.post('/api/devices/', {
      hostname: hostname.trim(),
      ip_address: ipAddress.trim(),
      os_type: osType.trim(),
      status: 'protected',
      risk_score: 8,
    });
    setHostname('');
    setIpAddress('');
    setOpenAdd(false);
    load();
  };

  const toggleQuarantine = async (d: DeviceRow) => {
    const endpoint = d.status === 'quarantined' ? `/api/soar/devices/${d.id}/restore` : `/api/soar/devices/${d.id}/quarantine`;
    await api.post(endpoint, {});
    load();
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Server className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Monitored Devices &amp; Servers</h1>
            <p className="text-xs text-slate-400">Protected enterprise endpoints &amp; infrastructure telemetry ({devices.length})</p>
          </div>
        </div>
        <Button size="sm" onClick={() => setOpenAdd(true)}>
          <Plus className="h-4 w-4" />
          <span>Register Device</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniSparkBars
          title="Host Risk Profile"
          values={devices.map((d) => d.risk_score)}
          suffix="/100"
        />
        <MiniDonut
          title="Protected Hosts"
          value={devices.filter((d) => d.status !== 'at_risk').length}
          total={devices.length}
          subtitle="Healthy posture"
          color="#10b981"
        />
        <MiniCategoryBars
          title="OS Distribution"
          items={Array.from(new Set(devices.map((d) => d.os_type.split(' ')[0]))).map((os) => ({
            label: os,
            count: devices.filter((d) => d.os_type.startsWith(os)).length,
          }))}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {devices.map((d) => (
          <Card
            key={d.id}
            title={d.hostname}
            subtitle={d.os_type}
            action={<Badge label={d.status === 'quarantined' ? 'CRITICAL' : d.status === 'at_risk' ? 'HIGH' : 'SAFE'} />}
          >
            <div className="space-y-3 text-xs text-slate-300">
              <div className="flex items-center justify-between rounded-xl bg-black/40 px-3 py-2">
                <span className="text-slate-400">IP Address</span>
                <span className="soc-accent-text font-mono font-semibold">{d.ip_address}</span>
              </div>
              <div>
                <div className="mb-1 flex justify-between text-[11px] text-slate-400">
                  <span>Host Risk Score ({d.status})</span>
                  <span className="font-mono text-white">{d.risk_score}/100</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${Math.max(5, d.risk_score)}%`,
                      backgroundColor: d.risk_score >= 60 ? '#f43f5e' : '#10b981',
                    }}
                  />
                </div>
              </div>
              <Button
                size="sm"
                variant={d.status === 'quarantined' ? 'secondary' : 'primary'}
                onClick={() => toggleQuarantine(d)}
              >
                {d.status === 'quarantined' ? (
                  <>
                    <RotateCcw className="h-3.5 w-3.5" />
                    <span>Restore Host</span>
                  </>
                ) : (
                  <>
                    <ShieldOff className="h-3.5 w-3.5" />
                    <span>Quarantine Host</span>
                  </>
                )}
              </Button>
            </div>
          </Card>
        ))}
      </div>

      <Modal open={openAdd} onClose={() => setOpenAdd(false)} title="Register Monitored Device">
        <form onSubmit={addDevice} className="space-y-3">
          <input
            required
            placeholder="Hostname (e.g. prod-api-02)"
            value={hostname}
            onChange={(e) => setHostname(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <input
            required
            placeholder="IP Address (e.g. 10.0.1.44)"
            value={ipAddress}
            onChange={(e) => setIpAddress(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <input
            required
            placeholder="OS Type (e.g. Ubuntu 24.04)"
            value={osType}
            onChange={(e) => setOsType(e.target.value)}
            className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white"
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="secondary" onClick={() => setOpenAdd(false)}>Cancel</Button>
            <Button type="submit">Add Device</Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
