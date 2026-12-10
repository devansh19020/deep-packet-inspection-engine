package com.devansh.dpi;

import java.io.IOException;
import java.nio.file.Path;

import com.devansh.dpi.config.DpiConfig;
import com.devansh.dpi.config.RuleConfigLoader;
import com.devansh.dpi.engine.AnalysisLimits;
import com.devansh.dpi.engine.ConsolePrintingListener;
import com.devansh.dpi.engine.DpiEngine;
import com.devansh.dpi.util.ConsoleFileTee;

/**
 * Command-line entry point. Usage: {@code Main [capture.pcap]}; the
 * capture defaults to {@code captures/sample.pcap}.
 */
public class Main {

    private static final String DEFAULT_CAPTURE = "captures/sample.pcap";

    public static void main(String[] args) {

        try (ConsoleFileTee output = new ConsoleFileTee(
                Path.of("reports", "dpi-report.log"))) {

            System.out.println("DPI ENGINE RUN REPORT");
            System.out.println("=====================");
            System.out.println();

            runDpi(args);

        } catch (IOException e) {
            System.err.println(
                    "Could not create or write the DPI report: "
                            + e.getMessage());
        }
    }

    public static void runDpi(String[] args) {

        DpiConfig config;

        try {
            config = new RuleConfigLoader().load("rules.json");
        } catch (IOException e) {
            System.err.println("Failed to load rules: " + e.getMessage());
            return;
        }

        System.out.println("Security rules loaded successfully.");
        System.out.println("Suspicious domains: "
                + config.getSuspiciousDomains().size());
        System.out.println("Suspicious ports: "
                + config.getSuspiciousPorts().size());
        System.out.println("Suspicious HTTP paths: "
                + config.getSuspiciousHttpPaths().size());

        String capture = args.length > 0 ? args[0] : DEFAULT_CAPTURE;

        try {
            new DpiEngine(config).analyze(
                    Path.of(capture),
                    new ConsolePrintingListener(),
                    AnalysisLimits.unlimited());
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
