package com.devansh.dpi.engine;

import java.util.List;

import com.devansh.dpi.inspection.InspectionResult;
import com.devansh.dpi.model.RawPacket;
import com.devansh.dpi.parser.ParsedPacket;
import com.devansh.dpi.rule.SecurityAlert;
import com.devansh.dpi.statistics.TrafficStatistics;
import com.devansh.dpi.tracker.FlowTracker;
import com.devansh.dpi.util.ApplicationLayerPrinter;
import com.devansh.dpi.util.PacketPrinter;
import com.devansh.dpi.util.ReportPrinter;

/** Prints a run to standard output, as the CLI always has. */
public class ConsolePrintingListener implements AnalysisListener {

    private final PacketPrinter packetPrinter = new PacketPrinter();

    private final ApplicationLayerPrinter applicationLayerPrinter =
            new ApplicationLayerPrinter();

    private final ReportPrinter reportPrinter = new ReportPrinter();

    @Override
    public void onReassembledHttp(
            long index,
            InspectionResult result,
            List<SecurityAlert> alerts) {

        applicationLayerPrinter.printReassembledHttp(result, alerts);
    }

    @Override
    public void onPacket(
            long index,
            ParsedPacket packet,
            InspectionResult result,
            List<SecurityAlert> alerts) {

        packetPrinter.print(packet);
        applicationLayerPrinter.printInspection(result, alerts);
    }

    @Override
    public void onMalformedPacket(
            long index,
            RawPacket packet,
            RuntimeException error) {

        System.out.println("Skipped malformed packet #" + index
                + ": " + error.getMessage());
    }

    @Override
    public void onWarning(String message) {
        System.out.println("WARNING: " + message);
    }

    @Override
    public void onComplete(
            TrafficStatistics statistics,
            FlowTracker flowTracker,
            boolean truncated) {

        reportPrinter.printReport(statistics, flowTracker);
    }
}
