import { useLayoutEffect, useRef, useState } from 'react';
import type { ProtocolShare, Timeline } from '../types';
import { formatBytes, formatCount, formatSeconds } from '../format';
import { protocolColor } from '../protocols';

function useElementWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);

  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(element);
    setWidth(element.getBoundingClientRect().width);
    return () => observer.disconnect();
  }, []);

  return [ref, width] as const;
}

function niceMax(value: number): { max: number; step: number } {
  if (value <= 0) return { max: 1, step: 1 };
  const rough = value / 4;
  const magnitude = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * magnitude).find((s) => s >= rough)!;
  const roundedStep = step < 1 ? 1 : step;
  return { max: Math.ceil(value / roundedStep) * roundedStep, step: roundedStep };
}

/** A rect with a 4px rounded top (the data end) and a square base. */
function topRoundedPath(x: number, y: number, w: number, h: number) {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

const HEIGHT = 220;
const MARGIN = { top: 12, right: 8, bottom: 28, left: 40 };

export function TimelineChart({ timeline }: { timeline: Timeline }) {
  const [ref, width] = useElementWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);

  const { buckets, bucketSeconds } = timeline;
  const peak = Math.max(0, ...buckets.map((b) => b.packets));
  const { max, step } = niceMax(peak);
  const hasAlerts = buckets.some((b) => b.alerts > 0);

  const plotW = Math.max(0, width - MARGIN.left - MARGIN.right);
  const plotH = HEIGHT - MARGIN.top - MARGIN.bottom;
  const band = buckets.length ? plotW / buckets.length : 0;
  const barW = Math.max(1, Math.min(24, band - 2));
  const y = (v: number) => MARGIN.top + plotH - (v / max) * plotH;

  const ticks: number[] = [];
  for (let v = 0; v <= max + 1e-9; v += step) ticks.push(v);

  const labelEvery = Math.max(1, Math.ceil(buckets.length / Math.max(1, Math.floor(plotW / 72))));
  const hovered = hover !== null ? buckets[hover] : null;

  return (
    <div className="chart">
      <div className="chart-head">
        <div>
          <h3>Traffic over time</h3>
          <p className="chart-sub">Packets per {formatSeconds(bucketSeconds)}, from the first packet</p>
        </div>
        <button type="button" className="text-button" onClick={() => setShowTable((s) => !s)}>
          {showTable ? 'Show chart' : 'Show as table'}
        </button>
      </div>

      {hasAlerts && !showTable && (
        <ul className="legend">
          <li><span className="legend-key" style={{ background: 'var(--series-1)' }} />Packets</li>
          <li><span className="legend-key" style={{ background: 'var(--status-critical)' }} />Packets that raised an alert</li>
        </ul>
      )}

      {showTable ? (
        <div className="table-wrap chart-table">
          <table>
            <thead>
              <tr><th>From</th><th className="num">Packets</th><th className="num">With alerts</th><th className="num">Bytes</th></tr>
            </thead>
            <tbody>
              {buckets.map((b) => (
                <tr key={b.start}>
                  <td>{formatSeconds(b.start)}</td>
                  <td className="num">{formatCount(b.packets)}</td>
                  <td className="num">{formatCount(b.alerts)}</td>
                  <td className="num">{formatBytes(b.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="chart-plot" ref={ref}>
          {width > 0 && (
            <svg
              width={width}
              height={HEIGHT}
              role="img"
              aria-label={`Column chart of packets over ${formatSeconds(buckets.length * bucketSeconds)}; peak ${peak} packets per ${formatSeconds(bucketSeconds)}. Use "Show as table" for values.`}
              onPointerLeave={() => setHover(null)}
            >
              {ticks.map((t) => (
                <g key={t}>
                  <line className={t === 0 ? 'axis-line' : 'grid-line'} x1={MARGIN.left} x2={width - MARGIN.right} y1={y(t)} y2={y(t)} />
                  <text className="tick" x={MARGIN.left - 8} y={y(t)} dy="0.32em" textAnchor="end">
                    {formatCount(t)}
                  </text>
                </g>
              ))}

              {buckets.map((b, i) => {
                const x = MARGIN.left + i * band + (band - barW) / 2;
                const normal = b.packets - b.alerts;
                const normalTop = y(normal);
                const alertTop = y(b.packets);
                const dim = hover !== null && hover !== i;
                return (
                  <g key={i} opacity={dim ? 0.45 : 1}>
                    {normal > 0 && (
                      b.alerts > 0
                        ? <rect x={x} y={normalTop} width={barW} height={y(0) - normalTop} fill="var(--series-1)" />
                        : <path d={topRoundedPath(x, normalTop, barW, y(0) - normalTop)} fill="var(--series-1)" />
                    )}
                    {b.alerts > 0 && (
                      <path
                        d={topRoundedPath(x, alertTop, barW, Math.max(0.5, normalTop - alertTop - (normal > 0 ? 2 : 0)))}
                        fill="var(--status-critical)"
                      />
                    )}
                    <rect
                      x={MARGIN.left + i * band}
                      y={MARGIN.top}
                      width={band}
                      height={plotH}
                      fill="transparent"
                      onPointerEnter={() => setHover(i)}
                    />
                  </g>
                );
              })}

              {buckets.map((b, i) =>
                i % labelEvery === 0 ? (
                  <text key={i} className="tick" x={MARGIN.left + i * band + band / 2} y={HEIGHT - 8} textAnchor="middle">
                    {formatSeconds(b.start)}
                  </text>
                ) : null,
              )}
            </svg>
          )}

          {hovered && hover !== null && (
            <div
              className="tooltip"
              style={{
                left: Math.min(MARGIN.left + hover * band + band / 2, width - 90),
                top: Math.max(0, y(hovered.packets) - 8),
              }}
            >
              <div className="tooltip-title">
                {formatSeconds(hovered.start)} to {formatSeconds(hovered.start + bucketSeconds)}
              </div>
              <div className="tooltip-row">
                <span className="tooltip-key" style={{ background: 'var(--series-1)' }} />
                <strong>{formatCount(hovered.packets)}</strong> packets
              </div>
              {hovered.alerts > 0 && (
                <div className="tooltip-row">
                  <span className="tooltip-key" style={{ background: 'var(--status-critical)' }} />
                  <strong>{formatCount(hovered.alerts)}</strong> with alerts
                </div>
              )}
              <div className="tooltip-row muted">{formatBytes(hovered.bytes)}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function ProtocolChart({ protocols, totalPackets, totalBytes }: {
  protocols: ProtocolShare[];
  totalPackets: number;
  totalBytes: number;
}) {
  const [measure, setMeasure] = useState<'packets' | 'bytes'>('packets');

  const sorted = [...protocols].sort((a, b) => b[measure] - a[measure]);
  const max = Math.max(1, ...sorted.map((p) => p[measure]));
  const total = measure === 'packets' ? totalPackets : totalBytes;
  const format = measure === 'packets' ? formatCount : formatBytes;

  return (
    <div className="chart">
      <div className="chart-head">
        <div>
          <h3>Protocol mix</h3>
          <p className="chart-sub">By application, from ports and payload inspection</p>
        </div>
        <div className="segmented" role="radiogroup" aria-label="Measure">
          {(['packets', 'bytes'] as const).map((m) => (
            <button
              key={m}
              type="button"
              role="radio"
              aria-checked={measure === m}
              onClick={() => setMeasure(m)}
            >
              {m === 'packets' ? 'Packets' : 'Bytes'}
            </button>
          ))}
        </div>
      </div>

      <ul className="bars">
        {sorted.map((p) => {
          const share = total > 0 ? (p[measure] / total) * 100 : 0;
          return (
            <li key={p.protocol} className="bar-row" title={`${p.protocol}: ${formatCount(p.packets)} packets, ${formatBytes(p.bytes)} (${share.toFixed(1)}%)`}>
              <span className="bar-label">
                <span className="legend-key" style={{ background: protocolColor(p.protocol) }} />
                {p.protocol}
              </span>
              <span className="bar-track">
                <span className="bar-area">
                  <span
                    className="bar-fill"
                    style={{ width: `${(p[measure] / max) * 100}%`, background: protocolColor(p.protocol) }}
                  />
                  <span className="bar-value" style={{ left: `calc(${(p[measure] / max) * 100}% + 6px)` }}>
                    {format(p[measure])}
                  </span>
                </span>
              </span>
              <span className="bar-share">{share < 1 && share > 0 ? '<1' : Math.round(share)}%</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
