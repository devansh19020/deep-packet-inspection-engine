package com.devansh.dpi.web;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;

/** The bundled sample captures, listed in {@code samples/samples.json}. */
@Component
public class SampleCatalog {

    /** One entry of samples.json. */
    public record SampleEntry(
            String id,
            String title,
            String description,
            String file,
            List<String> highlights) {
    }

    /** What the API returns for a sample. */
    public record Sample(
            String id,
            String title,
            String description,
            List<String> highlights,
            long sizeBytes) {
    }

    private final Path directory;
    private final List<SampleEntry> entries;

    public SampleCatalog(DpiProperties properties) {

        this.directory = Path.of(properties.samplesDir()).toAbsolutePath().normalize();
        Path manifest = directory.resolve("samples.json");

        try {
            SampleEntry[] parsed = new ObjectMapper()
                    .readValue(manifest.toFile(), SampleEntry[].class);
            this.entries = List.of(parsed);
        } catch (IOException e) {
            throw new UncheckedIOException(
                    "Could not read sample manifest " + manifest, e);
        }

        for (SampleEntry entry : entries) {
            Path file = resolve(entry);
            if (!Files.isRegularFile(file)) {
                throw new IllegalStateException("Sample file missing: " + file);
            }
        }
    }

    public List<Sample> list() {

        List<Sample> samples = new ArrayList<>();

        for (SampleEntry entry : entries) {
            try {
                samples.add(new Sample(
                        entry.id(), entry.title(), entry.description(),
                        entry.highlights() == null ? List.of() : entry.highlights(),
                        Files.size(resolve(entry))));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        return samples;
    }

    public SampleEntry get(String id) {
        return find(id).orElseThrow(() ->
                new ApiException(HttpStatus.NOT_FOUND, "Unknown sample: " + id));
    }

    public Path path(SampleEntry entry) {
        return resolve(entry);
    }

    private Optional<SampleEntry> find(String id) {
        return entries.stream().filter(e -> e.id().equals(id)).findFirst();
    }

    private Path resolve(SampleEntry entry) {

        Path file = directory.resolve(entry.file()).normalize();

        if (!file.startsWith(directory)) {
            throw new IllegalStateException(
                    "Sample file outside samples directory: " + entry.file());
        }

        return file;
    }
}
