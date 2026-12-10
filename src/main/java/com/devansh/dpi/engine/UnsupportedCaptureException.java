package com.devansh.dpi.engine;

import java.io.IOException;

/**
 * The file is not a capture this engine can analyze: not a classic
 * PCAP file, a PCAPNG file, a non-Ethernet link type, or corrupt
 * record framing. The message is safe to show to end users.
 */
public class UnsupportedCaptureException extends IOException {

    public UnsupportedCaptureException(String message) {
        super(message);
    }
}
