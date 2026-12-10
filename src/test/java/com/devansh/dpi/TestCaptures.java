package com.devansh.dpi;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/** Hand-built capture bytes for error-handling tests. */
public final class TestCaptures {

    private TestCaptures() {
    }

    public static byte[] globalHeader(int linkType) {
        return ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0xA1B2C3D4).putShort((short) 2).putShort((short) 4)
                .putInt(0).putInt(0).putInt(65535).putInt(linkType)
                .array();
    }

    public static byte[] record(byte[] data) {
        return ByteBuffer.allocate(16 + data.length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(1).putInt(0).putInt(data.length).putInt(data.length)
                .put(data)
                .array();
    }

    /** An Ethernet capture with a runt frame and a frame cut inside its IPv4 header. */
    public static byte[] malformedPackets() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(globalHeader(1));
        out.writeBytes(record(new byte[10]));

        byte[] cutIpv4 = new byte[30];
        cutIpv4[12] = 0x08;
        cutIpv4[14] = 0x45;
        out.writeBytes(record(cutIpv4));
        return out.toByteArray();
    }

    /** Start of a PCAPNG section header block. */
    public static byte[] pcapng() {
        return new byte[] {
                0x0A, 0x0D, 0x0D, 0x0A, 0x1C, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A,
                1, 0, 0, 0, -1, -1, -1, -1, -1, -1, -1, -1, 0x1C, 0, 0, 0
        };
    }
}
