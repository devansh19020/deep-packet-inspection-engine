package com.devansh.dpi.engine;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;

import com.devansh.dpi.config.DpiConfig;
import com.devansh.dpi.inspection.InspectionResult;
import com.devansh.dpi.inspection.PacketInspector;
import com.devansh.dpi.model.HttpInfo;
import com.devansh.dpi.model.RawPacket;
import com.devansh.dpi.model.TCPStreamData;
import com.devansh.dpi.parser.PacketParser;
import com.devansh.dpi.parser.ParsedPacket;
import com.devansh.dpi.reader.PcapReader;
import com.devansh.dpi.rule.RuleEngine;
import com.devansh.dpi.rule.SecurityAlert;
import com.devansh.dpi.rule.SuspiciousDomainRule;
import com.devansh.dpi.rule.SuspiciousHttpPathRule;
import com.devansh.dpi.rule.SuspiciousPortRule;
import com.devansh.dpi.statistics.TrafficStatistics;
import com.devansh.dpi.tracker.FlowKey;
import com.devansh.dpi.tracker.FlowTracker;
import com.devansh.dpi.tracker.TCPApplicationBuffer;
import com.devansh.dpi.tracker.TCPStreamReassembler;

/**
 * Runs the full DPI pipeline over one PCAP file. Every call to
 * {@link #analyze} builds its own stateful components, so one engine
 * can serve concurrent analyses.
 */
public class DpiEngine {

    /** PCAP link type for Ethernet (LINKTYPE_ETHERNET). */
    public static final int LINKTYPE_ETHERNET = 1;

    private final DpiConfig config;

    public DpiEngine(DpiConfig config) {
        this.config = config;
    }

    public DpiConfig getConfig() {
        return config;
    }

    public static RuleEngine ruleEngineFromConfig(DpiConfig config) {

        RuleEngine ruleEngine = new RuleEngine();

        ruleEngine.addRule(new SuspiciousDomainRule(
                new HashSet<>(config.getSuspiciousDomains())));

        ruleEngine.addRule(new SuspiciousPortRule(
                new HashSet<>(config.getSuspiciousPorts())));

        ruleEngine.addRule(new SuspiciousHttpPathRule(
                new HashSet<>(config.getSuspiciousHttpPaths())));

        return ruleEngine;
    }

    public void analyze(
            Path pcap,
            AnalysisListener listener,
            AnalysisLimits limits) throws IOException {

        PacketParser parser = new PacketParser();
        PacketInspector inspector = new PacketInspector();
        RuleEngine ruleEngine = ruleEngineFromConfig(config);
        TCPStreamReassembler streamReassembler = new TCPStreamReassembler();
        TCPApplicationBuffer applicationBuffer = new TCPApplicationBuffer();
        FlowTracker flowTracker = new FlowTracker();
        TrafficStatistics statistics = new TrafficStatistics();

        boolean truncated = false;

        try (PcapReader reader = new PcapReader()) {

            reader.open(pcap);

            int linkType = reader.getGlobalHeader().getNetwork();

            if (linkType != LINKTYPE_ETHERNET) {
                throw new UnsupportedCaptureException(
                        "Unsupported link type " + linkType
                                + ": only Ethernet captures (link type 1) "
                                + "are supported.");
            }

            long index = 0;

            while (true) {

                RawPacket rawPacket;

                try {
                    rawPacket = reader.readNextPacket();
                } catch (UnsupportedCaptureException e) {
                    if (index == 0) {
                        throw e;
                    }
                    // Keep what was read before the damaged record.
                    truncated = true;
                    listener.onWarning(e.getMessage() + " Analyzed the first "
                            + index + " packets.");
                    break;
                }

                if (rawPacket == null) {
                    break;
                }

                index++;

                if (index > limits.maxPackets()) {
                    truncated = true;
                    listener.onWarning("Stopped after " + limits.maxPackets()
                            + " packets; the rest of the capture was not analyzed.");
                    break;
                }

                processPacket(index, rawPacket, parser, inspector,
                        ruleEngine, streamReassembler, applicationBuffer,
                        flowTracker, statistics, listener);
            }
        }

        listener.onComplete(statistics, flowTracker, truncated);
    }

    private void processPacket(
            long index,
            RawPacket rawPacket,
            PacketParser parser,
            PacketInspector inspector,
            RuleEngine ruleEngine,
            TCPStreamReassembler streamReassembler,
            TCPApplicationBuffer applicationBuffer,
            FlowTracker flowTracker,
            TrafficStatistics statistics,
            AnalysisListener listener) {

        ParsedPacket packet;

        try {
            packet = parser.parse(rawPacket);
        } catch (RuntimeException e) {
            statistics.processMalformed(rawPacket);
            listener.onMalformedPacket(index, rawPacket, e);
            return;
        }

        // Counting does not print anything, so it can happen before
        // inspection; a packet that fails later is still counted.
        statistics.process(packet);
        flowTracker.process(packet);

        InspectionResult result;
        List<SecurityAlert> alerts;

        try {
            result = inspector.inspect(packet);

            List<TCPStreamData> streamChunks =
                    streamReassembler.process(packet);

            for (TCPStreamData chunk : streamChunks) {
                for (HttpInfo streamHttp : applicationBuffer.process(chunk)) {

                    InspectionResult streamResult = new InspectionResult(
                            packet, streamHttp, null, null);

                    listener.onReassembledHttp(index, streamResult,
                            ruleEngine.evaluate(streamResult));
                }
            }

            for (FlowKey closedFlow : streamReassembler.drainClosedFlows()) {
                applicationBuffer.removeFlow(closedFlow);
            }

            alerts = ruleEngine.evaluate(result);

        } catch (RuntimeException e) {
            statistics.markMalformed();
            listener.onMalformedPacket(index, rawPacket, e);
            return;
        }

        listener.onPacket(index, packet, result, alerts);
    }
}
