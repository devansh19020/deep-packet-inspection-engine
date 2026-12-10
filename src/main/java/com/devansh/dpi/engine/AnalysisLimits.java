package com.devansh.dpi.engine;

/**
 * Bounds on one analysis run.
 *
 * @param maxPackets packets read before the run stops and is marked truncated
 */
public record AnalysisLimits(long maxPackets) {

    public static AnalysisLimits unlimited() {
        return new AnalysisLimits(Long.MAX_VALUE);
    }
}
