package com.devansh.dpi.web;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Semaphore;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import com.devansh.dpi.config.DpiConfig;
import com.devansh.dpi.config.RuleConfigLoader;
import com.devansh.dpi.engine.AnalysisLimits;
import com.devansh.dpi.engine.DpiEngine;
import com.devansh.dpi.web.report.AnalysisReport;

/**
 * Runs the engine for API requests. Uploads go to a temporary file that
 * is deleted as soon as the analysis ends; nothing is kept.
 */
@Service
public class AnalysisService {

    private final DpiProperties properties;
    private final DpiConfig config;
    private final DpiEngine engine;
    private final Semaphore slots;

    public AnalysisService(DpiProperties properties) throws IOException {
        this.properties = properties;
        this.config = new RuleConfigLoader().load(properties.rulesPath());
        this.engine = new DpiEngine(config);
        this.slots = new Semaphore(properties.maxConcurrentAnalyses());
    }

    public AnalysisReport analyzeUpload(MultipartFile file) throws IOException {

        if (file == null || file.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "The uploaded file is empty.");
        }

        acquireSlot();

        Path temp = null;

        try {
            temp = Files.createTempFile("dpi-upload-", ".pcap");
            file.transferTo(temp);
            return run(temp, displayName(file.getOriginalFilename()));
        } finally {
            if (temp != null) {
                Files.deleteIfExists(temp);
            }
            slots.release();
        }
    }

    public AnalysisReport analyzeFile(Path capture, String name) throws IOException {

        acquireSlot();

        try {
            return run(capture, name);
        } finally {
            slots.release();
        }
    }

    private AnalysisReport run(Path capture, String name) throws IOException {

        long start = System.nanoTime();

        ReportBuilder builder = new ReportBuilder(
                name, config, properties.packetListLimit());

        engine.analyze(capture, builder,
                new AnalysisLimits(properties.maxPackets()));

        return builder.build((System.nanoTime() - start) / 1_000_000);
    }

    private void acquireSlot() {
        if (!slots.tryAcquire()) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                    "The server is busy with other analyses. Try again in a few seconds.");
        }
    }

    private static String displayName(String original) {

        if (original == null || original.isBlank()) {
            return "upload.pcap";
        }

        // Browsers may send a path; keep the last part only.
        String name = original.replace('\\', '/');
        name = name.substring(name.lastIndexOf('/') + 1);

        return name.length() > 120 ? name.substring(0, 120) : name;
    }
}
