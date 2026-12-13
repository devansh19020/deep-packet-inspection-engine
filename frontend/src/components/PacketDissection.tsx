import { useState } from 'react';

// Packet 18 of samples/suspicious-activity.pcap, byte for byte.
const PACKET_HEX =
  '02005e00000102000000003708004500008103fa400040064a2cc0a80125c6336450' +
  'c73a00507a4563bf3d96fe245018faf0c4d60000474554202f77702d61646d696e20' +
  '485454502f312e310d0a486f73743a20626c6f672e6578616d706c652e6e65740d0a' +
  '557365722d4167656e743a206470692d64656d6f2f312e300d0a4163636570743a20' +
  '2a2f2a0d0a0d0a';

const bytes = Uint8Array.from(PACKET_HEX.match(/../g)!.map((h) => parseInt(h, 16)));

const u16 = (at: number) => (bytes[at] << 8) | bytes[at + 1];
const mac = (at: number) =>
  Array.from(bytes.slice(at, at + 6), (b) => b.toString(16).padStart(2, '0')).join(':');
const ip = (at: number) => Array.from(bytes.slice(at, at + 4)).join('.');

type LayerId = 'eth' | 'ip' | 'tcp' | 'http';

interface Layer {
  id: LayerId;
  name: string;
  start: number;
  end: number;
  fields: [string, string][];
}

// Decoded here from the bytes above, the same way the engine does it.
const ihl = (bytes[14] & 0x0f) * 4;
const tcpStart = 14 + ihl;
const tcpHeader = (bytes[tcpStart + 12] >> 4) * 4;
const httpStart = tcpStart + tcpHeader;
const httpText = new TextDecoder('latin1').decode(bytes.slice(httpStart));
const [requestLine, ...headerLines] = httpText.split('\r\n');
const host = headerLines.find((l) => l.toLowerCase().startsWith('host:'))?.slice(5).trim() ?? '';
const flags = bytes[tcpStart + 13];
const flagNames = (['FIN', 'SYN', 'RST', 'PSH', 'ACK'] as const).filter((_, i) => flags & (1 << i));

const LAYERS: Layer[] = [
  {
    id: 'eth',
    name: 'Ethernet',
    start: 0,
    end: 14,
    fields: [
      ['Source', mac(6)],
      ['Destination', mac(0)],
      ['Type', `IPv4 (0x${u16(12).toString(16).padStart(4, '0')})`],
    ],
  },
  {
    id: 'ip',
    name: 'IPv4',
    start: 14,
    end: tcpStart,
    fields: [
      ['Source', ip(26)],
      ['Destination', ip(30)],
      ['TTL', String(bytes[22])],
    ],
  },
  {
    id: 'tcp',
    name: 'TCP',
    start: tcpStart,
    end: httpStart,
    fields: [
      ['Ports', `${u16(tcpStart)} to ${u16(tcpStart + 2)}`],
      ['Flags', flagNames.join(', ')],
      ['Window', String(u16(tcpStart + 14))],
    ],
  },
  {
    id: 'http',
    name: 'HTTP',
    start: httpStart,
    end: bytes.length,
    fields: [
      ['Request', requestLine.replace(/ HTTP\/.*$/, '')],
      ['Host', host],
    ],
  },
];

const layerOf = (offset: number) => LAYERS.find((l) => offset >= l.start && offset < l.end)!;

const ROW = 16;

export function PacketDissection() {
  const [active, setActive] = useState<LayerId | null>(null);

  const rows: number[] = [];
  for (let i = 0; i < bytes.length; i += ROW) rows.push(i);

  return (
    <figure className="dissection" aria-label="A captured HTTP request decoded layer by layer">
      <div className="dissection-dump" aria-hidden="true" data-active={active ?? undefined}>
        {rows.map((rowStart) => (
          <div className="dump-row" key={rowStart}>
            <span className="dump-offset">{rowStart.toString(16).padStart(4, '0')}</span>
            <span className="dump-bytes">
              {Array.from(bytes.slice(rowStart, rowStart + ROW), (b, i) => {
                const layer = layerOf(rowStart + i).id;
                return (
                  <span key={i} className={`byte layer-${layer}`} data-layer={layer}>
                    {b.toString(16).padStart(2, '0')}
                  </span>
                );
              })}
            </span>
          </div>
        ))}
      </div>

      <ol className="dissection-layers">
        {LAYERS.map((layer) => (
          <li
            key={layer.id}
            className={`layer-card layer-${layer.id}`}
            data-active={active === layer.id || undefined}
            tabIndex={0}
            onPointerEnter={() => setActive(layer.id)}
            onPointerLeave={() => setActive(null)}
            onFocus={() => setActive(layer.id)}
            onBlur={() => setActive(null)}
          >
            <div className="layer-head">
              <span className="layer-swatch" />
              <span className="layer-name">{layer.name}</span>
              <span className="layer-size">{layer.end - layer.start} bytes</span>
            </div>
            <dl className="layer-fields">
              {layer.fields.map(([label, value]) => (
                <div key={label}>
                  <dt>{label}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
            </dl>
          </li>
        ))}
      </ol>

      <figcaption className="dissection-verdict">
        <span className="severity-badge" data-severity="MEDIUM">Medium</span>
        <span>
          Flagged by the suspicious HTTP path rule: <code>/wp-admin</code> is on the watch list.
        </span>
      </figcaption>
    </figure>
  );
}
