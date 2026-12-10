package com.devansh.dpi.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import com.devansh.dpi.TestCaptures;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class AnalysisControllerTest {

    @Autowired
    MockMvc mvc;

    @LocalServerPort
    int port;

    private static MockMultipartFile upload(String name, byte[] bytes) {
        return new MockMultipartFile("file", name, "application/octet-stream", bytes);
    }

    @Test
    void healthAndSampleList() throws Exception {
        mvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));

        mvc.perform(get("/api/samples"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(5)))
                .andExpect(jsonPath("$[0].sizeBytes", greaterThan(0)));
    }

    @Test
    void analyzesASample() throws Exception {
        mvc.perform(post("/api/samples/suspicious-activity/analyze"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileName").value("suspicious-activity.pcap"))
                .andExpect(jsonPath("$.alerts", hasSize(greaterThan(5))))
                .andExpect(jsonPath("$.rules.ports", hasSize(2)));
    }

    @Test
    void downloadsASample() throws Exception {
        mvc.perform(get("/api/samples/web-browsing/file"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", containsString("web-browsing.pcap")));
    }

    @Test
    void unknownSampleIs404() throws Exception {
        mvc.perform(post("/api/samples/nope/analyze"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("Unknown sample: nope"));
    }

    @Test
    void analyzesAnUpload() throws Exception {
        byte[] capture = Files.readAllBytes(Path.of("samples", "web-browsing.pcap"));

        mvc.perform(multipart("/api/analyze").file(upload("C:\\captures\\mine.pcap", capture)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileName").value("mine.pcap"))
                .andExpect(jsonPath("$.summary.totalPackets").value(78));
    }

    @Test
    void rejectsBadUploads() throws Exception {
        mvc.perform(multipart("/api/analyze").file(upload("a.txt", "this text file is definitely not a capture".getBytes())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("Not a PCAP file")));

        mvc.perform(multipart("/api/analyze").file(upload("a.pcapng", TestCaptures.pcapng())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("PCAPNG")));

        mvc.perform(multipart("/api/analyze").file(upload("a.pcap", TestCaptures.globalHeader(101))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("link type")));

        mvc.perform(multipart("/api/analyze").file(upload("a.pcap", new byte[0])))
                .andExpect(status().isBadRequest());
    }

    /** The size limit is enforced by the servlet container, so this uses a real request. */
    @Test
    void rejectsUploadsOver10Mb() throws Exception {
        String boundary = "dpi-test-boundary";
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.writeBytes(("--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"big.pcap\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        body.writeBytes(new byte[10 * 1024 * 1024 + 1]);
        body.writeBytes(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));

        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/analyze"))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray()))
                .build();

        HttpResponse<String> response = HttpClient.newHttpClient()
                .send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(413);
        assertThat(response.body()).contains("10 MB");
    }
}
