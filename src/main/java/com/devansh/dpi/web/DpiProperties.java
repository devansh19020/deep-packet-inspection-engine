package com.devansh.dpi.web;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Settings under {@code dpi.*}.
 *
 * @param rulesPath             rules file, relative to the working directory
 * @param samplesDir            directory holding samples.json and the sample captures
 * @param maxPackets            packets analyzed per capture before stopping
 * @param packetListLimit       packets listed individually in a report
 * @param maxConcurrentAnalyses analyses allowed at once; more are refused with 429
 */
@ConfigurationProperties("dpi")
public record DpiProperties(
        @DefaultValue("rules.json") String rulesPath,
        @DefaultValue("samples") String samplesDir,
        @DefaultValue("200000") long maxPackets,
        @DefaultValue("500") int packetListLimit,
        @DefaultValue("2") int maxConcurrentAnalyses) {
}
