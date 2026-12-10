package com.devansh.dpi.web;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.devansh.dpi.classifier.ProtocolClassifier;
import com.devansh.dpi.config.DpiConfig;
import com.devansh.dpi.engine.AnalysisListener;
import com.devansh.dpi.enums.ApplicationProtocol;
import com.devansh.dpi.enums.EtherType;
import com.devansh.dpi.enums.TlsContentType;
import com.devansh.dpi.inspection.InspectionResult;
import com.devansh.dpi.model.DNSInfo;
import com.devansh.dpi.model.HttpInfo;
import com.devansh.dpi.model.PcapPacketHeader;
import com.devansh.dpi.model.RawPacket;
import com.devansh.dpi.model.TlsInfo;
import com.devansh.dpi.parser.ParsedPacket;
import com.devansh.dpi.rule.SecurityAlert;
import com.devansh.dpi.statistics.TrafficStatistics;
import com.devansh.dpi.tracker.FlowKey;
import com.devansh.dpi.tracker.FlowTracker;
import com.devansh.dpi.web.report.AnalysisReport;
import com.devansh.dpi.web.report.AnalysisReport.AlertView;
import com.devansh.dpi.web.report.AnalysisReport.DnsView;
import com.devansh.dpi.web.report.AnalysisReport.FlowView;
import com.devansh.dpi.web.report.AnalysisReport.HttpView;
import com.devansh.dpi.web.report.AnalysisReport.PacketView;
import com.devansh.dpi.web.report.AnalysisReport.ProtocolShare;
import com.devansh.dpi.web.report.AnalysisReport.RulesView;
import com.devansh.dpi.web.report.AnalysisReport.Summary;
import com.devansh.dpi.web.report.AnalysisReport.Timeline;
import com.devansh.dpi.web.report.AnalysisReport.TimelineBucket;
import com.devansh.dpi.web.report.AnalysisReport.TlsView;

/**
 * Collects one engine run into an {@link AnalysisReport}.
 *
 * <p>HTTP messages are taken only from stream reassembly, which also
 * sees messages that fit in one segment, so none is listed twice.
 * Alerts are grouped by rule, message and flow, and counted once per
 * packet, so a rule that fires on both inspection paths for the same
 * packet, or on every packet of a flow, makes a single row.
 */
public class ReportBuilder implements AnalysisListener {

    private static final int MAX_LIST_ITEMS = 1000;
    private static final int MAX_FLOWS = 100;
    private static final int MAX_TIMELINE_BUCKETS = 60;
    private static final int BODY_PREVIEW_CHARS = 200;

    private static final double[] BUCKET_SIZES = {
            0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5,
            1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600,
            7200, 21600, 43200, 86400
    };

    private final String fileName;
    private final DpiConfig config;
    private final int packetListLimit;

    private final ProtocolClassifier classifier = new ProtocolClassifier();

    private Long firstMicros;

    // Per-packet values for the timeline, indexed by packet index - 1.
    private long[] packetMicros = new long[1024];
    private int[] packetBytes = new int[1024];
    private boolean[] packetAlert = new boolean[1024];
    private int packetCount;

    private long lastReassembledAlertIndex = -1;

    private final Map<String, long[]> protocolTotals = new LinkedHashMap<>();
    private final Map<FlowKey, FlowAccumulator> flows = new HashMap<>();
    private final Map<String, AlertAccumulator> alerts = new LinkedHashMap<>();

    private final List<HttpView> http = new ArrayList<>();
    private final List<TlsView> tls = new ArrayList<>();
    private final List<DnsView> dns = new ArrayList<>();
    private final List<PacketView> packets = new ArrayList<>();

    private final List<String> warnings = new ArrayList<>();

    private long tlsRecords;
    private boolean packetListTruncated;

    private AnalysisReport report;

    public ReportBuilder(String fileName, DpiConfig config, int packetListLimit) {
        this.fileName = fileName;
        this.config = config;
        this.packetListLimit = packetListLimit;
    }

    @Override
    public void onReassembledHttp(
            long index,
            InspectionResult result,
            List<SecurityAlert> alertList) {

        ParsedPacket packet = result.getPacket();
        double time = relativeSeconds(packet.getRawPacket().getHeader());

        addLimited(http, toHttpView(index, time, packet, result.getHttpInfo()));

        if (!alertList.isEmpty()) {
            lastReassembledAlertIndex = index;
            recordAlerts(index, time, packet, alertList);
        }
    }

    @Override
    public void onPacket(
            long index,
            ParsedPacket packet,
            InspectionResult result,
            List<SecurityAlert> alertList) {

        PcapPacketHeader header = packet.getRawPacket().getHeader();
        double time = recordTiming(header);
        int length = header.getCapturedLength();

        String protocol = protocolLabel(packet, result);
        addProtocol(protocol, length);
        trackFlow(packet, header, length);

        if (result.hasTls()) {
            tlsRecords++;
            TlsInfo info = result.getTlsInfo();

            if (info.getContentType() == TlsContentType.HANDSHAKE) {
                addLimited(tls, new TlsView(
                        index, time,
                        source(packet), destination(packet),
                        info.getVersion(),
                        info.getRecordLength(),
                        handshakeName(packet),
                        info.getServerName()));
            }
        }

        if (result.hasDns()) {
            DNSInfo info = result.getDnsInfo();

            addLimited(dns, new DnsView(
                    index, time,
                    source(packet), destination(packet),
                    info.getTransactionId(),
                    info.isResponse(),
                    info.getQueryName(),
                    info.getRecordType(),
                    info.getAnswerCount(),
                    responseCodeName(info.getResponseCode())));
        }

        recordAlerts(index, time, packet, alertList);

        boolean hasAlert = !alertList.isEmpty()
                || lastReassembledAlertIndex == index;

        packetAlert[packetCount - 1] = hasAlert;

        addPacketView(new PacketView(
                index, time, length,
                source(packet), destination(packet),
                protocol, info(packet, result), hasAlert));
    }

    @Override
    public void onMalformedPacket(
            long index,
            RawPacket packet,
            RuntimeException error) {

        PcapPacketHeader header = packet.getHeader();
        double time = recordTiming(header);

        addProtocol("Malformed", header.getCapturedLength());

        addPacketView(new PacketView(
                index, time, header.getCapturedLength(),
                null, null, "Malformed",
                "Could not decode: " + error.getMessage(), false));
    }

    @Override
    public void onWarning(String message) {
        warnings.add(message);
    }

    @Override
    public void onComplete(
            TrafficStatistics statistics,
            FlowTracker flowTracker,
            boolean truncated) {

        double duration = 0;
        long minMicros = 0;

        if (packetCount > 0) {
            long[] times = Arrays.copyOf(packetMicros, packetCount);
            minMicros = Arrays.stream(times).min().orElse(0);
            long maxMicros = Arrays.stream(times).max().orElse(0);
            duration = (maxMicros - minMicros) / 1_000_000.0;
        }

        Summary summary = new Summary(
                statistics.getTotalPackets(),
                statistics.getIpv4Packets(),
                statistics.getTcpPackets(),
                statistics.getUdpPackets(),
                statistics.getUnsupportedPackets(),
                statistics.getMalformedPackets(),
                statistics.getTotalCapturedBytes(),
                flowTracker.getFlowCount(),
                firstMicros == null ? null : firstMicros / 1000,
                duration,
                tlsRecords,
                truncated,
                packetListTruncated);

        List<ProtocolShare> protocols = protocolTotals.entrySet().stream()
                .map(e -> new ProtocolShare(e.getKey(), e.getValue()[0], e.getValue()[1]))
                .sorted(Comparator.comparingLong(ProtocolShare::packets).reversed())
                .toList();

        List<FlowView> flowViews = flows.entrySet().stream()
                .sorted(Comparator.comparingLong(
                        (Map.Entry<FlowKey, FlowAccumulator> e) -> e.getValue().bytes).reversed())
                .limit(MAX_FLOWS)
                .map(e -> toFlowView(e.getKey(), e.getValue()))
                .toList();

        List<AlertView> alertViews = alerts.values().stream()
                .map(AlertAccumulator::toView)
                .sorted(Comparator
                        .comparingInt((AlertView a) -> severityRank(a.severity()))
                        .thenComparingLong(AlertView::firstPacketIndex))
                .toList();

        report = new AnalysisReport(
                fileName,
                0,
                summary,
                protocols,
                buildTimeline(minMicros, duration),
                flowViews,
                List.copyOf(http),
                List.copyOf(tls),
                List.copyOf(dns),
                alertViews,
                List.copyOf(packets),
                new RulesView(
                        List.copyOf(config.getSuspiciousDomains()),
                        List.copyOf(config.getSuspiciousPorts()),
                        List.copyOf(config.getSuspiciousHttpPaths())),
                List.copyOf(warnings));
    }

    /** The finished report, with the given processing time. */
    public AnalysisReport build(long processingMillis) {

        if (report == null) {
            throw new IllegalStateException("Analysis has not completed.");
        }

        return new AnalysisReport(
                report.fileName(), processingMillis, report.summary(),
                report.protocols(), report.timeline(), report.flows(),
                report.http(), report.tls(), report.dns(), report.alerts(),
                report.packets(), report.rules(), report.warnings());
    }

    // ------------------------------------------------------------------
    // Timing and timeline
    // ------------------------------------------------------------------

    private static long micros(PcapPacketHeader header) {
        return header.getTimestampSeconds() * 1_000_000L
                + header.getTimestampMicros();
    }

    private double relativeSeconds(PcapPacketHeader header) {
        long base = firstMicros == null ? micros(header) : firstMicros;
        return (micros(header) - base) / 1_000_000.0;
    }

    /** Stores the packet's time and size; returns its relative time. */
    private double recordTiming(PcapPacketHeader header) {

        long micros = micros(header);

        if (firstMicros == null) {
            firstMicros = micros;
        }

        if (packetCount == packetMicros.length) {
            int size = packetCount * 2;
            packetMicros = Arrays.copyOf(packetMicros, size);
            packetBytes = Arrays.copyOf(packetBytes, size);
            packetAlert = Arrays.copyOf(packetAlert, size);
        }

        packetMicros[packetCount] = micros;
        packetBytes[packetCount] = header.getCapturedLength();
        packetCount++;

        return (micros - firstMicros) / 1_000_000.0;
    }

    private Timeline buildTimeline(long minMicros, double duration) {

        double bucketSeconds = BUCKET_SIZES[BUCKET_SIZES.length - 1];

        for (double size : BUCKET_SIZES) {
            if (duration / size < MAX_TIMELINE_BUCKETS) {
                bucketSeconds = size;
                break;
            }
        }

        if (packetCount == 0) {
            return new Timeline(bucketSeconds, List.of());
        }

        int bucketCount = Math.max(1,
                (int) Math.floor(duration / bucketSeconds) + 1);

        long[] counts = new long[bucketCount];
        long[] bytes = new long[bucketCount];
        long[] alertCounts = new long[bucketCount];

        for (int i = 0; i < packetCount; i++) {
            double offset = (packetMicros[i] - minMicros) / 1_000_000.0;
            int bucket = Math.min(bucketCount - 1,
                    (int) Math.floor(offset / bucketSeconds));

            counts[bucket]++;
            bytes[bucket] += packetBytes[i];

            if (packetAlert[i]) {
                alertCounts[bucket]++;
            }
        }

        // Bucket starts are relative to the first packet, like every
        // other time in the report.
        double shift = (minMicros - firstMicros) / 1_000_000.0;

        List<TimelineBucket> buckets = new ArrayList<>(bucketCount);

        for (int i = 0; i < bucketCount; i++) {
            buckets.add(new TimelineBucket(
                    shift + i * bucketSeconds,
                    counts[i], bytes[i], alertCounts[i]));
        }

        return new Timeline(bucketSeconds, buckets);
    }

    // ------------------------------------------------------------------
    // Protocols and flows
    // ------------------------------------------------------------------

    private void addProtocol(String protocol, int length) {
        long[] totals = protocolTotals.computeIfAbsent(protocol, k -> new long[2]);
        totals[0]++;
        totals[1] += length;
    }

    private String protocolLabel(ParsedPacket packet, InspectionResult result) {

        if (!packet.hasIPv4()) {
            EtherType type = packet.getEthernetFrame().getEtherType();

            return switch (type) {
                case ARP -> "ARP";
                case IPV6 -> "IPv6";
                default -> "Other L2";
            };
        }

        if (packet.hasTCP()) {
            ApplicationProtocol byPort = classifier.classify(
                    packet.getSourcePort(), packet.getDestinationPort());

            if (byPort == ApplicationProtocol.UNKNOWN) {
                if (result.hasHttp()) {
                    return "HTTP";
                }
                if (result.hasTls()) {
                    return "TLS";
                }
                return "Other TCP";
            }

            return byPort == ApplicationProtocol.HTTPS ? "TLS" : byPort.name();
        }

        if (packet.hasUDP()) {
            if (result.hasDns()) {
                return "DNS";
            }

            ApplicationProtocol byPort = classifier.classify(
                    packet.getUdpSourcePort(), packet.getUdpDestinationPort());

            return byPort == ApplicationProtocol.DNS ? "DNS" : "Other UDP";
        }

        return switch (packet.getProtocol()) {
            case ICMP -> "ICMP";
            default -> "Other IPv4";
        };
    }

    private void trackFlow(ParsedPacket packet, PcapPacketHeader header, int length) {

        FlowKey key = flowKey(packet);

        if (key == null) {
            return;
        }

        long micros = micros(header);
        FlowAccumulator flow = flows.computeIfAbsent(key, k -> new FlowAccumulator(micros));

        flow.packets++;
        flow.bytes += length;
        flow.firstMicros = Math.min(flow.firstMicros, micros);
        flow.lastMicros = Math.max(flow.lastMicros, micros);
    }

    private FlowView toFlowView(FlowKey key, FlowAccumulator flow) {

        ApplicationProtocol application = classifier.classify(
                key.getSourcePort(), key.getDestinationPort());

        return new FlowView(
                key.getSourceIp() + ":" + key.getSourcePort(),
                key.getDestinationIp() + ":" + key.getDestinationPort(),
                key.getProtocol() + " / " + application,
                flow.packets,
                flow.bytes,
                (flow.firstMicros - firstMicros) / 1_000_000.0,
                (flow.lastMicros - flow.firstMicros) / 1_000_000.0);
    }

    private static FlowKey flowKey(ParsedPacket packet) {

        if (packet.hasTCP()) {
            return FlowKey.fromPacket(
                    packet.getSourceIp(), packet.getDestinationIp(),
                    packet.getSourcePort(), packet.getDestinationPort(),
                    packet.getProtocol());
        }

        if (packet.hasUDP()) {
            return FlowKey.fromPacket(
                    packet.getSourceIp(), packet.getDestinationIp(),
                    packet.getUdpSourcePort(), packet.getUdpDestinationPort(),
                    packet.getProtocol());
        }

        return null;
    }

    // ------------------------------------------------------------------
    // Alerts
    // ------------------------------------------------------------------

    private void recordAlerts(
            long index,
            double time,
            ParsedPacket packet,
            List<SecurityAlert> alertList) {

        FlowKey key = flowKey(packet);
        String flow = key != null ? key.toString()
                : packet.hasIPv4() ? source(packet) + " <-> " + destination(packet)
                : null;

        for (SecurityAlert alert : alertList) {

            String groupKey = alert.getRuleName() + '\u0000'
                    + alert.getMessage() + '\u0000' + flow;

            AlertAccumulator group = alerts.get(groupKey);

            if (group == null) {
                if (alerts.size() >= MAX_LIST_ITEMS) {
                    continue;
                }
                group = new AlertAccumulator(alert, flow, index, time);
                alerts.put(groupKey, group);
            }

            if (group.lastPacketIndex != index) {
                group.packetCount++;
                group.lastPacketIndex = index;
            }
        }
    }

    private static int severityRank(String severity) {
        return switch (severity == null ? "" : severity) {
            case "CRITICAL" -> 0;
            case "HIGH" -> 1;
            case "MEDIUM" -> 2;
            case "LOW" -> 3;
            default -> 4;
        };
    }

    // ------------------------------------------------------------------
    // Packet descriptions
    // ------------------------------------------------------------------

    private void addPacketView(PacketView view) {
        if (packets.size() < packetListLimit) {
            packets.add(view);
        } else {
            packetListTruncated = true;
        }
    }

    private static <T> void addLimited(List<T> list, T item) {
        if (list.size() < MAX_LIST_ITEMS) {
            list.add(item);
        }
    }

    private static String source(ParsedPacket packet) {
        if (packet.hasTCP()) {
            return packet.getSourceIp() + ":" + packet.getSourcePort();
        }
        if (packet.hasUDP()) {
            return packet.getSourceIp() + ":" + packet.getUdpSourcePort();
        }
        if (packet.hasIPv4()) {
            return packet.getSourceIp();
        }
        return packet.getSourceMac();
    }

    private static String destination(ParsedPacket packet) {
        if (packet.hasTCP()) {
            return packet.getDestinationIp() + ":" + packet.getDestinationPort();
        }
        if (packet.hasUDP()) {
            return packet.getDestinationIp() + ":" + packet.getUdpDestinationPort();
        }
        if (packet.hasIPv4()) {
            return packet.getDestinationIp();
        }
        return packet.getDestinationMac();
    }

    private String info(ParsedPacket packet, InspectionResult result) {

        if (!packet.hasIPv4()) {
            return packet.getEthernetFrame().getEtherType() == EtherType.ARP
                    ? "ARP"
                    : "EtherType " + packet.getEthernetFrame().getEtherType();
        }

        if (result.hasHttp()) {
            HttpInfo h = result.getHttpInfo();
            return h.isRequest()
                    ? h.getMethod() + " " + h.getPath()
                    : h.getVersion() + " " + h.getStatusCode();
        }

        if (result.hasTls()) {
            TlsInfo t = result.getTlsInfo();
            String name = t.getContentType() == TlsContentType.HANDSHAKE
                    ? handshakeName(packet)
                    : readable(t.getContentType().name());
            return "TLS " + name
                    + (t.hasServerName() ? " (SNI " + t.getServerName() + ")" : "");
        }

        if (result.hasDns()) {
            DNSInfo d = result.getDnsInfo();
            String text = "DNS " + (d.isResponse() ? "response " : "query ")
                    + d.getRecordType() + " " + d.getQueryName();
            if (d.isResponse()) {
                text += d.getResponseCode() == 0
                        ? " (" + d.getAnswerCount()
                                + (d.getAnswerCount() == 1 ? " answer)" : " answers)")
                        : " (" + responseCodeName(d.getResponseCode()) + ")";
            }
            return text;
        }

        if (packet.hasTCP()) {
            return packet.getSourcePort() + " → " + packet.getDestinationPort()
                    + " [" + tcpFlags(packet.getTcpPacket().getFlags()) + "]"
                    + " seq=" + packet.getSequenceNumber()
                    + " len=" + packet.getTcpPayload().length;
        }

        if (packet.hasUDP()) {
            return packet.getUdpSourcePort() + " → " + packet.getUdpDestinationPort()
                    + " len=" + packet.getUdpPayload().length;
        }

        return String.valueOf(packet.getProtocol());
    }

    private static String tcpFlags(int flags) {
        String[] names = {"FIN", "SYN", "RST", "PSH", "ACK", "URG"};
        List<String> set = new ArrayList<>();
        for (int bit = 0; bit < names.length; bit++) {
            if ((flags & (1 << bit)) != 0) {
                set.add(names[bit]);
            }
        }
        return String.join(", ", set);
    }

    private static String handshakeName(ParsedPacket packet) {

        byte[] payload = packet.getTcpPayload();

        if (payload.length < 6) {
            return "Handshake";
        }

        return switch (payload[5] & 0xFF) {
            case 1 -> "ClientHello";
            case 2 -> "ServerHello";
            case 4 -> "NewSessionTicket";
            case 11 -> "Certificate";
            case 12 -> "ServerKeyExchange";
            case 14 -> "ServerHelloDone";
            case 16 -> "ClientKeyExchange";
            case 20 -> "Finished";
            default -> "Handshake";
        };
    }

    private static String readable(String enumName) {
        String lower = enumName.toLowerCase().replace('_', ' ');
        return Character.toUpperCase(lower.charAt(0)) + lower.substring(1);
    }

    private static String responseCodeName(int code) {
        return switch (code) {
            case 0 -> "NOERROR";
            case 1 -> "FORMERR";
            case 2 -> "SERVFAIL";
            case 3 -> "NXDOMAIN";
            case 4 -> "NOTIMP";
            case 5 -> "REFUSED";
            default -> "RCODE " + code;
        };
    }

    private static HttpView toHttpView(
            long index, double time, ParsedPacket packet, HttpInfo h) {

        return new HttpView(
                index, time,
                source(packet), destination(packet),
                h.isRequest(),
                h.getMethod(), h.getPath(), h.getHost(), h.getVersion(),
                h.getStatusCode(), h.getContentLength(),
                bodyPreview(h.getBody()));
    }

    /** Printable preview of a body; non-printable bytes become dots. */
    private static String bodyPreview(String body) {

        if (body == null || body.isEmpty()) {
            return null;
        }

        int length = Math.min(body.length(), BODY_PREVIEW_CHARS);
        int unprintable = 0;

        for (int i = 0; i < length; i++) {
            char c = body.charAt(i);
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c > 0x7E) {
                unprintable++;
            }
        }

        if (unprintable * 10 > length) {
            return "[binary data, " + body.length() + " bytes]";
        }

        StringBuilder preview = new StringBuilder(length + 1);

        for (int i = 0; i < length; i++) {
            char c = body.charAt(i);
            if (c == '\n' || c == '\r' || c == '\t') {
                preview.append(' ');
            } else if (c < 0x20 || c > 0x7E) {
                preview.append('.');
            } else {
                preview.append(c);
            }
        }

        if (body.length() > length) {
            preview.append('…');
        }

        return preview.toString();
    }

    // ------------------------------------------------------------------

    private static final class FlowAccumulator {
        long packets;
        long bytes;
        long firstMicros;
        long lastMicros;

        FlowAccumulator(long micros) {
            this.firstMicros = micros;
            this.lastMicros = micros;
        }
    }

    private static final class AlertAccumulator {
        final SecurityAlert alert;
        final String flow;
        final long firstPacketIndex;
        final double firstTime;
        int packetCount;
        long lastPacketIndex = -1;

        AlertAccumulator(SecurityAlert alert, String flow, long index, double time) {
            this.alert = alert;
            this.flow = flow;
            this.firstPacketIndex = index;
            this.firstTime = time;
        }

        AlertView toView() {
            return new AlertView(
                    alert.getRuleName(), alert.getSeverity(), alert.getMessage(),
                    flow, packetCount, firstPacketIndex, firstTime);
        }
    }
}
