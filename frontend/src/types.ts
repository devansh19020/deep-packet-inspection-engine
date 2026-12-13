// Mirrors com.devansh.dpi.web.report.AnalysisReport.

export interface Sample {
  id: string;
  title: string;
  description: string;
  highlights: string[];
  sizeBytes: number;
}

export interface Summary {
  totalPackets: number;
  ipv4Packets: number;
  tcpPackets: number;
  udpPackets: number;
  unsupportedPackets: number;
  malformedPackets: number;
  totalBytes: number;
  tcpFlows: number;
  captureStartEpochMillis: number | null;
  durationSeconds: number;
  tlsRecords: number;
  captureTruncated: boolean;
  packetListTruncated: boolean;
}

export interface ProtocolShare {
  protocol: string;
  packets: number;
  bytes: number;
}

export interface TimelineBucket {
  start: number;
  packets: number;
  bytes: number;
  alerts: number;
}

export interface Timeline {
  bucketSeconds: number;
  buckets: TimelineBucket[];
}

export interface FlowView {
  endpointA: string;
  endpointB: string;
  application: string;
  packets: number;
  bytes: number;
  start: number;
  durationSeconds: number;
}

export interface HttpView {
  packetIndex: number;
  time: number;
  source: string;
  destination: string;
  request: boolean;
  method: string | null;
  path: string | null;
  host: string | null;
  version: string | null;
  statusCode: number | null;
  contentLength: number | null;
  bodyPreview: string | null;
}

export interface TlsView {
  packetIndex: number;
  time: number;
  source: string;
  destination: string;
  recordVersion: string;
  recordLength: number;
  handshake: string;
  serverName: string | null;
}

export interface DnsView {
  packetIndex: number;
  time: number;
  source: string;
  destination: string;
  transactionId: number;
  response: boolean;
  queryName: string | null;
  recordType: string | null;
  answers: number;
  responseCode: string;
}

export interface AlertView {
  rule: string;
  severity: string;
  message: string;
  flow: string | null;
  packetCount: number;
  firstPacketIndex: number;
  firstTime: number;
}

export interface PacketView {
  index: number;
  time: number;
  length: number;
  source: string | null;
  destination: string | null;
  protocol: string;
  info: string;
  alert: boolean;
}

export interface AnalysisReport {
  fileName: string;
  processingMillis: number;
  summary: Summary;
  protocols: ProtocolShare[];
  timeline: Timeline;
  flows: FlowView[];
  http: HttpView[];
  tls: TlsView[];
  dns: DnsView[];
  alerts: AlertView[];
  packets: PacketView[];
  rules: { domains: string[]; ports: number[]; httpPaths: string[] };
  warnings: string[];
}
