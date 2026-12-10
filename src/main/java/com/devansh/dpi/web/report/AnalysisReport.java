package com.devansh.dpi.web.report;

import java.util.List;

/**
 * JSON response for one analyzed capture. Times are seconds relative
 * to the first packet; {@code captureStartEpochMillis} anchors them.
 */
public record AnalysisReport(
        String fileName,
        long processingMillis,
        Summary summary,
        List<ProtocolShare> protocols,
        Timeline timeline,
        List<FlowView> flows,
        List<HttpView> http,
        List<TlsView> tls,
        List<DnsView> dns,
        List<AlertView> alerts,
        List<PacketView> packets,
        RulesView rules,
        List<String> warnings) {

    public record Summary(
            long totalPackets,
            long ipv4Packets,
            long tcpPackets,
            long udpPackets,
            long unsupportedPackets,
            long malformedPackets,
            long totalBytes,
            int tcpFlows,
            Long captureStartEpochMillis,
            double durationSeconds,
            long tlsRecords,
            boolean captureTruncated,
            boolean packetListTruncated) {
    }

    public record ProtocolShare(String protocol, long packets, long bytes) {
    }

    public record Timeline(double bucketSeconds, List<TimelineBucket> buckets) {
    }

    public record TimelineBucket(double start, long packets, long bytes, long alerts) {
    }

    public record FlowView(
            String endpointA,
            String endpointB,
            String application,
            long packets,
            long bytes,
            double start,
            double durationSeconds) {
    }

    public record HttpView(
            long packetIndex,
            double time,
            String source,
            String destination,
            boolean request,
            String method,
            String path,
            String host,
            String version,
            Integer statusCode,
            Integer contentLength,
            String bodyPreview) {
    }

    public record TlsView(
            long packetIndex,
            double time,
            String source,
            String destination,
            String recordVersion,
            int recordLength,
            String handshake,
            String serverName) {
    }

    public record DnsView(
            long packetIndex,
            double time,
            String source,
            String destination,
            int transactionId,
            boolean response,
            String queryName,
            String recordType,
            int answers,
            String responseCode) {
    }

    public record AlertView(
            String rule,
            String severity,
            String message,
            String flow,
            int packetCount,
            long firstPacketIndex,
            double firstTime) {
    }

    public record PacketView(
            long index,
            double time,
            int length,
            String source,
            String destination,
            String protocol,
            String info,
            boolean alert) {
    }

    public record RulesView(
            List<String> domains,
            List<Integer> ports,
            List<String> httpPaths) {
    }
}
