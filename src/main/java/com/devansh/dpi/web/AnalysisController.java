package com.devansh.dpi.web;

import java.io.IOException;
import java.util.List;
import java.util.Map;

import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.devansh.dpi.web.SampleCatalog.Sample;
import com.devansh.dpi.web.SampleCatalog.SampleEntry;
import com.devansh.dpi.web.report.AnalysisReport;

@RestController
@RequestMapping("/api")
public class AnalysisController {

    private static final MediaType PCAP = MediaType.parseMediaType("application/vnd.tcpdump.pcap");

    private final AnalysisService analysisService;
    private final SampleCatalog samples;

    public AnalysisController(AnalysisService analysisService, SampleCatalog samples) {
        this.analysisService = analysisService;
        this.samples = samples;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    @GetMapping("/samples")
    public List<Sample> listSamples() {
        return samples.list();
    }

    @GetMapping("/samples/{id}/file")
    public ResponseEntity<Resource> downloadSample(@PathVariable String id) {

        SampleEntry entry = samples.get(id);

        return ResponseEntity.ok()
                .contentType(PCAP)
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename(entry.file()).build().toString())
                .body(new FileSystemResource(samples.path(entry)));
    }

    @PostMapping("/samples/{id}/analyze")
    public AnalysisReport analyzeSample(@PathVariable String id) throws IOException {

        SampleEntry entry = samples.get(id);

        return analysisService.analyzeFile(samples.path(entry), entry.file());
    }

    @PostMapping(path = "/analyze", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public AnalysisReport analyzeUpload(@RequestParam("file") MultipartFile file) throws IOException {
        return analysisService.analyzeUpload(file);
    }
}
