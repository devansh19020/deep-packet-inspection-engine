package com.devansh.dpi.engine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.devansh.dpi.TestCaptures;
import com.devansh.dpi.config.DpiConfig;
import com.devansh.dpi.config.RuleConfigLoader;
import com.devansh.dpi.web.ReportBuilder;
import com.devansh.dpi.web.report.AnalysisReport;
import com.devansh.dpi.web.report.AnalysisReport.AlertView;
import com.devansh.dpi.web.report.AnalysisReport.HttpView;
import com.devansh.dpi.web.report.AnalysisReport.ProtocolShare;
import com.devansh.dpi.web.report.AnalysisReport.TlsView;

/** Runs the engine over the bundled samples and checks what it finds. */
class DpiEngineTest {

    private static DpiConfig config;

    @TempDir
    Path tempDir;

    @BeforeAll
    static void loadRules() throws IOException {
        config = new RuleConfigLoader().load("rules.json");
    }

    private static AnalysisReport analyze(Path capture) throws IOException {
        ReportBuilder builder = new ReportBuilder(capture.getFileName().toString(), config, 500);
        new DpiEngine(config).analyze(capture, builder, AnalysisLimits.unlimited());
        return builder.build(0);
    }

    private static AnalysisReport sample(String name) throws IOException {
        return analyze(Path.of("samples", name));
    }

    private Path write(String name, byte[] bytes) throws IOException {
        Path file = tempDir.resolve(name);
        Files.write(file, bytes);
        return file;
    }

    @Test
    void suspiciousActivityRaisesEveryRule() throws IOException {
        AnalysisReport report = sample("suspicious-activity.pcap");

        assertThat(report.alerts()).extracting(AlertView::message).contains(
                "Suspicious domain detected: malware-site.com",
                "Suspicious domain detected: update.malware-site.com",
                "Suspicious domain detected: suspicious-site.com",
                "Suspicious HTTP path detected: /wp-admin",
                "Suspicious HTTP path detected: /login.php",
                "Connection detected to suspicious port: 4444",
                "Connection detected to suspicious port: 31337");

        assertThat(report.tls()).extracting(TlsView::serverName).contains("suspicious-site.com");

        // High-severity alerts come first.
        assertThat(report.alerts().get(0).severity()).isEqualTo("HIGH");

        // Binary HTTP bodies are not mistaken for TLS records.
        assertThat(report.packets())
                .filteredOn(p -> p.info().startsWith("TLS"))
                .allSatisfy(p -> assertThat(p.source() + p.destination()).contains(":443"));
    }

    @Test
    void webBrowsingExtractsHttpAndSniWithoutAlerts() throws IOException {
        AnalysisReport report = sample("web-browsing.pcap");

        assertThat(report.alerts()).isEmpty();
        assertThat(report.tls()).extracting(TlsView::serverName)
                .contains("code.example.com", "api.example.com");
        assertThat(report.http()).filteredOn(HttpView::request).extracting(HttpView::path)
                .containsExactly("/index.html", "/style.css", "/missing.png");
        assertThat(report.http()).filteredOn(h -> !h.request()).extracting(HttpView::statusCode)
                .containsExactly(200, 200, 404);
        assertThat(report.dns()).extracting(d -> d.queryName())
                .contains("www.example.org", "code.example.com", "api.example.com");
    }

    @Test
    void reassemblyRecoversReorderedAndPipelinedRequests() throws IOException {
        AnalysisReport report = sample("tcp-reassembly.pcap");

        assertThat(report.http()).filteredOn(HttpView::request).extracting(HttpView::path)
                .containsExactly(
                        "/reports/quarterly?year=2026&format=html",
                        "/api/search",
                        "/health",
                        "/admin");

        HttpView post = report.http().stream()
                .filter(h -> "POST".equals(h.method())).findFirst().orElseThrow();
        assertThat(post.bodyPreview()).contains("\"user\":\"analyst\"");

        // The pipelined /admin request is only visible after reassembly.
        assertThat(report.alerts()).extracting(AlertView::message)
                .containsExactly("Suspicious HTTP path detected: /admin");
    }

    @Test
    void mixedTrafficCoversManyProtocols() throws IOException {
        AnalysisReport report = sample("mixed-traffic.pcap");

        assertThat(report.summary().totalPackets()).isEqualTo(450);
        assertThat(report.summary().malformedPackets()).isZero();
        assertThat(report.protocols()).extracting(ProtocolShare::protocol)
                .contains("TLS", "HTTP", "DNS", "SSH", "SMTP", "ARP");
        assertThat(report.timeline().buckets()).hasSizeGreaterThan(10);
        assertThat(report.timeline().buckets().stream().mapToLong(b -> b.packets()).sum())
                .isEqualTo(450);
    }

    @Test
    void alertsAreCountedOncePerPacket() throws IOException {
        AnalysisReport report = sample("classic-http.pcap");

        assertThat(report.alerts()).allSatisfy(a ->
                assertThat(a.packetCount()).isGreaterThanOrEqualTo(1));
        assertThat(report.alerts()).extracting(AlertView::message)
                .doesNotHaveDuplicates();
    }

    @Test
    void malformedPacketsAreSkippedNotFatal() throws IOException {
        AnalysisReport report = analyze(write("bad.pcap", TestCaptures.malformedPackets()));

        assertThat(report.summary().totalPackets()).isEqualTo(2);
        assertThat(report.summary().malformedPackets()).isEqualTo(2);
        assertThat(report.packets()).allSatisfy(p ->
                assertThat(p.protocol()).isEqualTo("Malformed"));
    }

    @Test
    void cutOffCaptureIsAnalyzedWithWarning() throws IOException {
        byte[] whole = Files.readAllBytes(Path.of("samples", "web-browsing.pcap"));
        AnalysisReport report = analyze(write("cut.pcap", Arrays.copyOf(whole, 3000)));

        assertThat(report.summary().totalPackets()).isPositive();
        assertThat(report.summary().captureTruncated()).isTrue();
        assertThat(report.warnings()).singleElement().asString().contains("truncated");
    }

    @Test
    void packetLimitStopsTheRun() throws IOException {
        ReportBuilder builder = new ReportBuilder("mixed", config, 500);
        new DpiEngine(config).analyze(Path.of("samples", "mixed-traffic.pcap"),
                builder, new AnalysisLimits(100));
        AnalysisReport report = builder.build(0);

        assertThat(report.summary().totalPackets()).isEqualTo(100);
        assertThat(report.summary().captureTruncated()).isTrue();
    }

    @Test
    void rejectsPcapng() throws IOException {
        Path file = write("x.pcapng", TestCaptures.pcapng());
        assertThatThrownBy(() -> analyze(file))
                .isInstanceOf(UnsupportedCaptureException.class)
                .hasMessageContaining("PCAPNG");
    }

    @Test
    void rejectsNonEthernetLinkType() throws IOException {
        Path file = write("raw.pcap", TestCaptures.globalHeader(101));
        assertThatThrownBy(() -> analyze(file))
                .isInstanceOf(UnsupportedCaptureException.class)
                .hasMessageContaining("link type 101");
    }

    @Test
    void rejectsNonPcapFiles() throws IOException {
        Path file = write("notes.txt", "hello, this is not a capture file".getBytes());
        assertThatThrownBy(() -> analyze(file))
                .isInstanceOf(UnsupportedCaptureException.class)
                .hasMessageContaining("Not a PCAP file");
    }
}
