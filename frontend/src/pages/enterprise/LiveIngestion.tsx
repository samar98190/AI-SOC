import React, { useEffect, useState } from 'react';
import { Flame, Play, Radio, Terminal } from 'lucide-react';
import { api } from '../../services/api';
import { Alert } from '../../components/UI/Alert';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

interface ScenarioInfo {
  id: string;
  name: string;
  description: string;
  event_count: number;
}

interface IngestedAlertSummary {
  id: number;
  title: string;
  severity: string;
  category: string;
  risk_score_100: number;
  source_ip?: string | null;
  mitre_attck?: { technique_id?: string; technique?: string };
}

interface CorrelatedIncidentSummary {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
  risk_score_100: number;
}

interface IngestionResult {
  name?: string;
  ingested_count?: number;
  events_ingested?: number;
  alerts: IngestedAlertSummary[];
  correlated_incidents: CorrelatedIncidentSummary[];
}

const SAMPLE_LOGS_BY_SOURCE: Record<string, string> = {
  linux_auth:
    'Dec 28 22:10:01 prod-auth-01 sshd[4412]: Failed password for invalid user admin from 185.220.101.45 port 22 ssh2\nDec 28 22:11:12 prod-auth-01 sshd[4488]: Accepted password for elena from 185.220.101.45 port 22 ssh2',
  web_server:
    '91.132.147.22 - - [28/Dec/2026:22:14:00 +0000] "GET /wp-login.php?id=1+UNION+SELECT HTTP/1.1" 403 1840\n91.132.147.22 - - [28/Dec/2026:22:14:18 +0000] "GET /.env HTTP/1.1" 403 512',
  syslog:
    'Dec 28 22:15:02 db-prod-01 sudo[1209]: Failed authentication burst from 45.155.205.91 for user postgres',
  firewall:
    '{"source_ip": "185.220.101.45", "destination_port": 22, "action": "DENY", "bytes_transferred": 4200, "message": "Blocked SSH port scan sweep"}',
  cloud:
    '{"eventName": "AttachUserPolicy", "sourceIPAddress": "45.155.205.91", "userName": "maya.admin", "message": "AttachUserPolicy AdministratorAccess outside business hours"}',
};

export const LiveIngestion: React.FC = () => {
  const [scenarios, setScenarios] = useState<ScenarioInfo[]>([]);
  const [sourceType, setSourceType] = useState('linux_auth');
  const [rawText, setRawText] = useState(SAMPLE_LOGS_BY_SOURCE.linux_auth);
  const [correlate, setCorrelate] = useState(true);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<IngestionResult | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.get<ScenarioInfo[]>('/api/ingestion/scenarios').then(setScenarios).catch(() => {});
  }, []);

  const handleSourceChange = (next: string) => {
    setSourceType(next);
    setRawText(SAMPLE_LOGS_BY_SOURCE[next] || '');
  };

  const runSimulation = async (scenarioId: string) => {
    setError('');
    setRunning(true);
    try {
      const res = await api.post<IngestionResult>(`/api/ingestion/simulate/${scenarioId}`, {});
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setRunning(false);
    }
  };

  const handleIngestBatch = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setRunning(true);
    try {
      const lines = rawText.split('\n').map((l) => l.trim()).filter(Boolean);
      const res = await api.post<IngestionResult>('/api/ingestion/parse-and-ingest', {
        source_type: sourceType,
        raw_lines: lines,
        correlate,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ingestion failed');
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Radio className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Live Log Ingestion &amp; Attack Simulator</h1>
            <p className="text-xs text-slate-400">
              Parse Linux auth.log, Syslog, Firewall, Web Server &amp; CloudTrail logs or launch multi-stage kill chains
            </p>
          </div>
        </div>
      </div>

      {error && <Alert variant="error" message={error} />}

      <Card title="1-Click Live Attack Simulations" subtitle="Generates realistic multi-stage telemetry -> Anomaly AI -> Risk Engine -> Correlated Incidents">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          {scenarios.map((sc) => (
            <div
              key={sc.id}
              className="flex flex-col justify-between rounded-xl border border-white/10 bg-black/35 p-4"
            >
              <div>
                <div className="flex items-center gap-2 text-sm font-bold text-white">
                  <Flame className="h-4 w-4 text-amber-400" />
                  <span>{sc.name}</span>
                </div>
                <p className="mt-1.5 text-xs text-slate-400">{sc.description}</p>
              </div>
              <div className="mt-4 flex items-center justify-between">
                <span className="font-mono text-[11px] text-slate-400">{sc.event_count} stages</span>
                <Button size="sm" disabled={running} onClick={() => runSimulation(sc.id)}>
                  <Play className="h-3.5 w-3.5" />
                  <span>Simulate</span>
                </Button>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <Card title="Multi-Source Log Stream Parser" subtitle="Uses backend ingestion/ parsers to normalize and score raw logs">
            <form onSubmit={handleIngestBatch} className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <select
                  value={sourceType}
                  onChange={(e) => handleSourceChange(e.target.value)}
                  className="rounded-xl border border-white/15 bg-black/50 px-3 py-2 text-xs text-white"
                >
                  <option value="linux_auth">Linux /var/log/auth.log</option>
                  <option value="web_server">Apache / Nginx Access Log</option>
                  <option value="syslog">RFC Syslog</option>
                  <option value="firewall">Firewall JSON Event</option>
                  <option value="cloud">AWS CloudTrail JSON</option>
                </select>
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={correlate}
                    onChange={(e) => setCorrelate(e.target.checked)}
                  />
                  Auto-correlate into Incidents
                </label>
              </div>

              <textarea
                rows={6}
                value={rawText}
                onChange={(e) => setRawText(e.target.value)}
                placeholder="Paste raw log lines (one per line)..."
                className="w-full rounded-xl border border-white/15 bg-black/50 p-3 font-mono text-xs text-slate-100 focus:outline-none"
              />

              <Button type="submit" disabled={running}>
                <Terminal className="h-4 w-4" />
                <span>{running ? 'Processing Pipeline...' : 'Parse, Detect & Ingest'}</span>
              </Button>
            </form>
          </Card>
        </div>

        <div className="lg:col-span-6">
          <Card title="Pipeline Execution Output" subtitle="Live detections, MITRE ATT&CK mappings & correlated incidents">
            {!result ? (
              <p className="text-xs text-slate-400">
                Launch a simulation or ingest raw logs on the left to watch AI-SOC score and correlate events in real time.
              </p>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <span className="rounded-lg border border-white/15 bg-white/5 px-2.5 py-1 font-semibold text-white">
                    Events Scored: {result.events_ingested ?? result.ingested_count ?? 0}
                  </span>
                  <span className="rounded-lg border border-cyan-500/30 bg-cyan-500/15 px-2.5 py-1 font-semibold text-cyan-200">
                    Correlated Incidents: {result.correlated_incidents.length}
                  </span>
                </div>

                {result.correlated_incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-white">{inc.incident_code}</span>
                      <Badge label={inc.severity} />
                    </div>
                    <p className="mt-1 text-slate-200">{inc.title}</p>
                  </div>
                ))}

                <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                  {result.alerts.map((al) => (
                    <div
                      key={al.id}
                      className="rounded-xl border border-white/10 bg-black/35 px-3 py-2 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-white">{al.title}</span>
                        <Badge label={al.severity} />
                      </div>
                      <div className="mt-1 flex flex-wrap gap-3 text-[11px] text-slate-400">
                        <span>Risk {al.risk_score_100}/100</span>
                        {al.source_ip && <span className="font-mono">IP: {al.source_ip}</span>}
                        {al.mitre_attck?.technique_id && (
                          <span className="soc-accent-text font-mono">
                            MITRE: {al.mitre_attck.technique_id} ({al.mitre_attck.technique})
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
};
