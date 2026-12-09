package protocol;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

/**
 * 3S+ Protocol Header Specification (v2.0):
 *
 * Header is sent in plaintext with the following fields:
 * - HS Version:    2 bytes (short) -> 2
 * - HS Release:    2 bytes (short) -> 0
 * - HS Message Type: 1 byte (byte)
 * - Payload Size:  4 bytes (int) -> byte length of payload (bounded for DoS protection)
 *
 * Total Header Size = 9 bytes.
 */
public class ProtocolHeader {

    public static final short DEFAULT_VERSION = 2;
    public static final short DEFAULT_RELEASE = 0;
    public static final int HEADER_SIZE = 9;
    public static final int MAX_PAYLOAD_SIZE = 4 * 1024 * 1024; // 4 MiB DoS bound

    // Stream Server <-> Proxy Protocol Messages
    public static final byte TYPE_1_CLIENT_HELLO = 1;
    public static final byte TYPE_2_SERVER_HELLO = 2;
    public static final byte TYPE_3_CLIENT_FINISHED = 3;
    public static final byte TYPE_4_MEDIA_BLOCK = 4;
    public static final byte TYPE_5_END_BLOCK = 5;
    public static final byte TYPE_6_REKEY = 6;

    // Authentication Server <-> Management / Proxy Messages
    public static final byte TYPE_10_MGMT_REQ = 10;
    public static final byte TYPE_11_MGMT_RESP = 11;
    public static final byte TYPE_20_AUTH_CLAIM = 20;
    public static final byte TYPE_21_AUTH_PROOF = 21;

    public static final byte TYPE_255_ERROR = (byte) 255;

    private final short version;
    private final short release;
    private final byte type;
    private final int payloadSize;

    public ProtocolHeader(byte type, int payloadSize) {
        this(DEFAULT_VERSION, DEFAULT_RELEASE, type, payloadSize);
    }

    public ProtocolHeader(short version, short release, byte type, int payloadSize) {
        this.version = version;
        this.release = release;
        this.type = type;
        this.payloadSize = payloadSize;
    }

    public short getVersion() { return version; }
    public short getRelease() { return release; }
    public byte getType() { return type; }
    public int getPayloadSize() { return payloadSize; }

    public void write(DataOutputStream out) throws IOException {
        out.writeShort(version);
        out.writeShort(release);
        out.writeByte(type);
        out.writeInt(payloadSize);
        out.flush();
    }

    public static ProtocolHeader read(DataInputStream in) throws IOException {
        short ver = in.readShort();
        short rel = in.readShort();
        byte type = in.readByte();
        int size = in.readInt();
        if (size < 0 || size > MAX_PAYLOAD_SIZE) {
            throw new IOException("Invalid or oversized message payload length: " + size);
        }
        return new ProtocolHeader(ver, rel, type, size);
    }

    @Override
    public String toString() {
        return String.format("Header[v%d.%d, Type=%d, Size=%d bytes]", version, release, type, payloadSize);
    }
}
