package com.devansh.dpi.engine;

import java.util.List;

import com.devansh.dpi.inspection.InspectionResult;
import com.devansh.dpi.model.RawPacket;
import com.devansh.dpi.parser.ParsedPacket;
import com.devansh.dpi.rule.SecurityAlert;
import com.devansh.dpi.statistics.TrafficStatistics;
import com.devansh.dpi.tracker.FlowTracker;

/**
 * Receives the results of a {@link DpiEngine} run as they are produced.
 * Packet indexes start at 1, in capture order.
 */
public interface AnalysisListener {

    /**
     * An HTTP message completed by TCP stream reassembly while
     * processing packet {@code index}. Called before
     * {@link #onPacket} for the same packet.
     */
    void onReassembledHttp(
            long index,
            InspectionResult result,
            List<SecurityAlert> alerts);

    /** Single-packet inspection result and its alerts. */
    void onPacket(
            long index,
            ParsedPacket packet,
            InspectionResult result,
            List<SecurityAlert> alerts);

    /** A packet whose bytes could not be decoded; it was skipped. */
    void onMalformedPacket(
            long index,
            RawPacket packet,
            RuntimeException error);

    /** Something the user should know about the run, such as a cut-off capture. */
    default void onWarning(String message) {
    }

    /** Called once after the last packet. */
    void onComplete(
            TrafficStatistics statistics,
            FlowTracker flowTracker,
            boolean truncated);
}
