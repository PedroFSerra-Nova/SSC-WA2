package protocol;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Encapsulates a complete 3S Protocol Message:
 * Header (9 bytes) || Payload (payloadSize bytes)
 */
public class ProtocolMessage {

    private final ProtocolHeader header;
    private final byte[] payload;

    public ProtocolMessage(byte type, byte[] payload) {
        this.payload = (payload != null) ? payload : new byte[0];
        this.header = new ProtocolHeader(type, this.payload.length);
    }

    public ProtocolMessage(ProtocolHeader header, byte[] payload) {
        this.header = header;
        this.payload = (payload != null) ? payload : new byte[0];
    }

    public ProtocolHeader getHeader() { return header; }
    public byte getType() { return header.getType(); }
    public byte[] getPayload() { return payload; }
    public int getPayloadSize() { return payload.length; }

    /**
     * Serializes this message (Header + Payload) to the provided OutputStream.
     */
    public void writeTo(OutputStream out) throws IOException {
        DataOutputStream dos = (out instanceof DataOutputStream) ? (DataOutputStream) out : new DataOutputStream(out);
        header.write(dos);
        if (payload.length > 0) {
            dos.write(payload);
        }
        dos.flush();
    }

    /**
     * Reads a full ProtocolMessage from an InputStream, guaranteeing that partial TCP reads
     * are fully assembled before returning.
     */
    public static ProtocolMessage readFrom(InputStream in) throws IOException {
        DataInputStream dis = (in instanceof DataInputStream) ? (DataInputStream) in : new DataInputStream(in);
        ProtocolHeader hdr = ProtocolHeader.read(dis);
        byte[] data = new byte[hdr.getPayloadSize()];
        if (data.length > 0) {
            dis.readFully(data);
        }
        return new ProtocolMessage(hdr, data);
    }

    /**
     * Converts the message into raw wire bytes (for testing or logging).
     */
    public byte[] toBytes() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(ProtocolHeader.HEADER_SIZE + payload.length);
        writeTo(baos);
        return baos.toByteArray();
    }

    @Override
    public String toString() {
        return String.format("ProtocolMessage[%s, PayloadLen=%d]", header, payload.length);
    }
}
