import { useState, type ReactNode } from 'react';
import type { AlertView, AnalysisReport } from '../types';
import { formatBytes, formatCount, formatOffset, formatSeconds, plural } from '../format';
import { protocolColor } from '../protocols';
import { ProtocolChart, TimelineChart } from './Charts';

export function Results({ report }: { report: AnalysisReport }) {
  const { summary } = report;

  return (
    <div className="results">
      <header className="results-head">
        <h2>{report.fileName}</h2>
        <p>
          {plural(summary.totalPackets, 'packet')} over {formatSeconds(summary.durationSeconds)},
          analyzed in {formatCount(report.processingMillis)} ms
          {summary.captureStartEpochMillis !== null && (
            <> (captured {new Date(summary.captureStartEpochMillis).toLocaleString()})</>
          )}
        </p>
      </header>

      {report.warnings.map((w) => (
        <p key={w} className="notice notice-warning" role="status">{w}</p>
      ))}

      <StatTiles report={report} />

      <section className="panel" aria-labelledby="alerts-title">
        <h3 id="alerts-title">Security alerts</h3>
        <Alerts alerts={report.alerts} rules={report.rules} />
      </section>

      <div className="chart-grid">
        <section className="panel">
          <TimelineChart timeline={report.timeline} />
        </section>
        <section className="panel">
          <ProtocolChart
            protocols={report.protocols}
            totalPackets={summary.totalPackets}
            totalBytes={summary.totalBytes}
          />
        </section>
      </div>

      <section className="panel">
        <DetailTabs report={report} />
      </section>
    </div>
  );
}

function StatTiles({ report }: { report: AnalysisReport }) {
  const { summary, alerts } = report;
  const alertPackets = alerts.reduce((n, a) => n + a.packetCount, 0);
  const high = alerts.filter((a) => a.severity === 'HIGH' || a.severity === 'CRITICAL').length;

  return (
    <dl className="tiles">
      <div className="tile">
        <dt>Packets</dt>
        <dd className="tile-value">{formatCount(summary.totalPackets)}</dd>
        <dd className="tile-note">
          {formatCount(summary.tcpPackets)} TCP, {formatCount(summary.udpPackets)} UDP
          {summary.unsupportedPackets > 0 && `, ${formatCount(summary.unsupportedPackets)} other`}
        </dd>
      </div>
      <div className="tile">
        <dt>Data</dt>
        <dd className="tile-value">{formatBytes(summary.totalBytes)}</dd>
        <dd className="tile-note">over {formatSeconds(summary.durationSeconds)}</dd>
      </div>
      <div className="tile">
        <dt>TCP flows</dt>
        <dd className="tile-value">{formatCount(summary.tcpFlows)}</dd>
        <dd className="tile-note">
          {plural(report.http.length, 'HTTP message')}, {plural(report.tls.filter((t) => t.serverName).length, 'TLS server name')}
        </dd>
      </div>
      <div className="tile" data-alert={alerts.length > 0 || undefined}>
        <dt>Alerts</dt>
        <dd className="tile-value">{formatCount(alerts.length)}</dd>
        <dd className="tile-note">
          {alerts.length === 0
            ? 'No rule matched'
            : high > 0
              ? `${high} high severity, across ${plural(alertPackets, 'packet')}`
              : `Across ${plural(alertPackets, 'packet')}`}
        </dd>
      </div>
    </dl>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const label = severity.charAt(0) + severity.slice(1).toLowerCase();
  return (
    <span className="severity-badge" data-severity={severity}>
      {label}
    </span>
  );
}

function Alerts({ alerts, rules }: { alerts: AlertView[]; rules: AnalysisReport['rules'] }) {
  return (
    <>
      {alerts.length === 0 ? (
        <p className="empty">Nothing in this capture matched the rules below.</p>
      ) : (
        <ul className="alert-list">
          {alerts.map((a) => (
            <li key={`${a.rule}|${a.message}|${a.flow}`} className="alert-item">
              <SeverityBadge severity={a.severity} />
              <div className="alert-body">
                <p className="alert-message">{a.message}</p>
                <p className="alert-meta">
                  {a.rule}
                  {a.flow && <>, flow <span className="mono">{a.flow}</span></>}
                </p>
              </div>
              <p className="alert-where">
                {plural(a.packetCount, 'packet')}
                <span>first at #{a.firstPacketIndex}, {formatSeconds(a.firstTime)}</span>
              </p>
            </li>
          ))}
        </ul>
      )}

      <details className="rules">
        <summary>Rules used for this analysis</summary>
        <dl>
          <div>
            <dt>Domains, and their subdomains, in HTTP Host, TLS SNI or DNS queries</dt>
            <dd>{rules.domains.map((d) => <code key={d}>{d}</code>)}</dd>
          </div>
          <div>
            <dt>TCP destination ports</dt>
            <dd>{rules.ports.map((p) => <code key={p}>{p}</code>)}</dd>
          </div>
          <div>
            <dt>HTTP request paths</dt>
            <dd>{rules.httpPaths.map((p) => <code key={p}>{p}</code>)}</dd>
          </div>
        </dl>
      </details>
    </>
  );
}

type TabId = 'packets' | 'http' | 'tls' | 'dns' | 'flows';

function DetailTabs({ report }: { report: AnalysisReport }) {
  const [tab, setTab] = useState<TabId>('packets');

  const tabs: { id: TabId; label: string; count: number }[] = [
    { id: 'packets', label: 'Packets', count: report.summary.totalPackets },
    { id: 'http', label: 'HTTP', count: report.http.length },
    { id: 'tls', label: 'TLS', count: report.tls.length },
    { id: 'dns', label: 'DNS', count: report.dns.length },
    { id: 'flows', label: 'Flows', count: report.flows.length },
  ];

  const select = (index: number) => {
    const next = tabs[(index + tabs.length) % tabs.length];
    setTab(next.id);
    document.getElementById(`tab-${next.id}`)?.focus();
  };

  return (
    <>
      <div className="tabs" role="tablist" aria-label="Capture details">
        {tabs.map((t, i) => (
          <button
            key={t.id}
            id={`tab-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls="tab-panel"
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => setTab(t.id)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowRight') select(i + 1);
              if (e.key === 'ArrowLeft') select(i - 1);
            }}
          >
            {t.label}
            <span className="tab-count">{formatCount(t.count)}</span>
          </button>
        ))}
      </div>

      <div id="tab-panel" role="tabpanel" aria-labelledby={`tab-${tab}`} className="tab-panel">
        {tab === 'packets' && <PacketTable report={report} />}
        {tab === 'http' && <HttpTable report={report} />}
        {tab === 'tls' && <TlsTable report={report} />}
        {tab === 'dns' && <DnsTable report={report} />}
        {tab === 'flows' && <FlowTable report={report} />}
      </div>
    </>
  );
}

function Table({ head, children, empty, note }: {
  head: ReactNode;
  children: ReactNode[];
  empty: string;
  note?: string;
}) {
  if (children.length === 0) return <p className="empty">{empty}</p>;
  return (
    <>
      {note && <p className="table-note">{note}</p>}
      <div className="table-wrap">
        <table>
          <thead>{head}</thead>
          <tbody>{children}</tbody>
        </table>
      </div>
    </>
  );
}

const Endpoint = ({ value }: { value: string | null }) => <span className="mono">{value ?? ''}</span>;

function PacketTable({ report }: { report: AnalysisReport }) {
  const { packets, summary } = report;
  return (
    <Table
      empty="This capture has no packets."
      note={summary.packetListTruncated
        ? `Showing the first ${formatCount(packets.length)} of ${formatCount(summary.totalPackets)} packets. The charts and other tabs cover all of them.`
        : undefined}
      head={
        <tr>
          <th className="num">#</th><th className="num">Time (s)</th><th>Source</th><th>Destination</th>
          <th>Protocol</th><th className="num">Length</th><th>Info</th>
        </tr>
      }
    >
      {packets.map((p) => (
        <tr key={p.index} data-alert={p.alert || undefined}>
          <td className="num">
            {p.alert && <span className="alert-dot" title="Raised an alert"><span className="sr-only">Alert: </span></span>}
            {p.index}
          </td>
          <td className="num">{formatOffset(p.time)}</td>
          <td><Endpoint value={p.source} /></td>
          <td><Endpoint value={p.destination} /></td>
          <td>
            <span className="protocol-tag">
              <span className="legend-key" style={{ background: protocolColor(p.protocol) }} />
              {p.protocol}
            </span>
          </td>
          <td className="num">{formatCount(p.length)}</td>
          <td className="info">{p.info}</td>
        </tr>
      ))}
    </Table>
  );
}

function HttpTable({ report }: { report: AnalysisReport }) {
  return (
    <Table
      empty="No HTTP messages in this capture. HTTPS traffic is encrypted, so it shows up under TLS."
      note="Messages are rebuilt from the TCP stream, so requests split across segments, reordered or pipelined appear once each."
      head={
        <tr>
          <th className="num">#</th><th className="num">Time (s)</th><th>From</th><th>To</th>
          <th>Message</th><th>Host</th><th>Body</th>
        </tr>
      }
    >
      {report.http.map((h, i) => (
        <tr key={i}>
          <td className="num">{h.packetIndex}</td>
          <td className="num">{formatOffset(h.time)}</td>
          <td><Endpoint value={h.source} /></td>
          <td><Endpoint value={h.destination} /></td>
          <td className="mono strong">
            {h.request ? `${h.method} ${h.path}` : `${h.statusCode} response`}
          </td>
          <td>{h.host ?? ''}</td>
          <td className="info body-preview">{h.bodyPreview ?? ''}</td>
        </tr>
      ))}
    </Table>
  );
}

function TlsTable({ report }: { report: AnalysisReport }) {
  return (
    <Table
      empty="No TLS handshakes in this capture."
      note="Payloads stay encrypted; the server name (SNI) is read from the unencrypted ClientHello."
      head={
        <tr>
          <th className="num">#</th><th className="num">Time (s)</th><th>From</th><th>To</th>
          <th>Handshake</th><th>Server name (SNI)</th><th>Record version</th>
        </tr>
      }
    >
      {report.tls.map((t, i) => (
        <tr key={i}>
          <td className="num">{t.packetIndex}</td>
          <td className="num">{formatOffset(t.time)}</td>
          <td><Endpoint value={t.source} /></td>
          <td><Endpoint value={t.destination} /></td>
          <td>{t.handshake}</td>
          <td className="strong">{t.serverName ?? ''}</td>
          <td>{t.recordVersion}</td>
        </tr>
      ))}
    </Table>
  );
}

function DnsTable({ report }: { report: AnalysisReport }) {
  return (
    <Table
      empty="No DNS messages in this capture."
      head={
        <tr>
          <th className="num">#</th><th className="num">Time (s)</th><th>Type</th><th>Name</th>
          <th>Record</th><th className="num">Answers</th><th>Result</th><th className="num">ID</th>
        </tr>
      }
    >
      {report.dns.map((d, i) => (
        <tr key={i}>
          <td className="num">{d.packetIndex}</td>
          <td className="num">{formatOffset(d.time)}</td>
          <td>{d.response ? 'Response' : 'Query'}</td>
          <td className="strong">{d.queryName ?? ''}</td>
          <td>{d.recordType ?? ''}</td>
          <td className="num">{d.response ? d.answers : ''}</td>
          <td>{d.response ? d.responseCode : ''}</td>
          <td className="num">{d.transactionId}</td>
        </tr>
      ))}
    </Table>
  );
}

function FlowTable({ report }: { report: AnalysisReport }) {
  return (
    <Table
      empty="No TCP or UDP conversations in this capture."
      note="Both directions of a conversation count as one flow. Largest first."
      head={
        <tr>
          <th>Endpoint</th><th>Endpoint</th><th>Application</th>
          <th className="num">Packets</th><th className="num">Bytes</th>
          <th className="num">Start</th><th className="num">Duration</th>
        </tr>
      }
    >
      {report.flows.map((f) => (
        <tr key={`${f.endpointA}-${f.endpointB}-${f.application}`}>
          <td><Endpoint value={f.endpointA} /></td>
          <td><Endpoint value={f.endpointB} /></td>
          <td>{f.application}</td>
          <td className="num">{formatCount(f.packets)}</td>
          <td className="num">{formatBytes(f.bytes)}</td>
          <td className="num">{formatSeconds(f.start)}</td>
          <td className="num">{formatSeconds(f.durationSeconds)}</td>
        </tr>
      ))}
    </Table>
  );
}
