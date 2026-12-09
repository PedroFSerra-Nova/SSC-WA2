package protocol;

import crypto.CipherSuite;
import crypto.CryptoAsym;
import crypto.CryptoEngine;
import pki.CertValidator;
import util.MiniJson;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.*;

/**
 * Concrete payload serializers/deserializers and cryptographic binders for the 3S+ Protocol:
 *  - Type 1: ClientHello (AuthenticationProofCredential + Ciphersuite proposals + Ephemeral ECDH + Nonce + Proxy Sig)
 *  - Type 2: ServerHello (Selected Ciphersuite or Rejection + Ephemeral ECDH + NonceBinding + TranscriptHash + Server Sig)
 *  - Type 3: ClientFinished (AEAD-encrypted confirmation + Media Request + optional HTTP Range)
 *  - Type 4: MediaBlock (epoch + seqNum + AEAD ciphertext & tag)
 *  - Type 5: EndBlock (epoch + seqF + AEAD-encrypted END marker + original file size)
 *  - Type 6: RekeyBlock (newEpoch + seqNum + AEAD-encrypted rekey nonce for mid-stream ratcheting)
 *  - Type 255: ErrorAlert
 */
public final class HandshakePayloads {

    private HandshakePayloads() {}

    // =========================================================================
    // Type 1: ClientHello (Proxy -> Stream Server)
    // =========================================================================
    public record ClientHello(
            String sessionIdB64,
            String authProofJson,
            List<String> proposedCiphersuites,
            String proxyEcdhPubB64,
            String proxyNonceB64,
            List<String> proxyCertChainPem,
            String proxySignatureB64
    ) {
        public static ClientHello createAndSign(
                byte[] sessionId,
                AuthCredentials.AuthenticationProofCredential authProof,
                List<CipherSuite> proposedSuites,
                PublicKey proxyEphemeralEcdhPub,
                byte[] proxyNonce,
                List<X509Certificate> proxyCertChain,
                PrivateKey proxyPrivateKey) throws GeneralSecurityException {

            ClientHello unsigned = new ClientHello(
                    Base64.getEncoder().encodeToString(sessionId),
                    authProof.toJson(),
                    CipherSuite.toWireNames(proposedSuites),
                    CryptoAsym.encodePublicKeyB64(proxyEphemeralEcdhPub),
                    Base64.getEncoder().encodeToString(proxyNonce),
                    CertValidator.encodeChainToPemList(proxyCertChain),
                    ""
            );
            String sig = CryptoAsym.ecdsaSignB64(proxyPrivateKey, unsigned.canonicalBytesForSignature());
            return new ClientHello(
                    unsigned.sessionIdB64,
                    unsigned.authProofJson,
                    unsigned.proposedCiphersuites,
                    unsigned.proxyEcdhPubB64,
                    unsigned.proxyNonceB64,
                    unsigned.proxyCertChainPem,
                    sig
            );
        }

        public byte[] canonicalBytesForSignature() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sessionId", sessionIdB64);
            m.put("authProofJson", authProofJson);
            m.put("proposedCiphersuites", proposedCiphersuites);
            m.put("proxyEcdhPub", proxyEcdhPubB64);
            m.put("proxyNonce", proxyNonceB64);
            return MiniJson.toCanonicalBytes(m);
        }

        public byte[] encode() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("sessionId", sessionIdB64);
            m.put("authProofJson", authProofJson);
            m.put("proposedCiphersuites", proposedCiphersuites);
            m.put("proxyEcdhPub", proxyEcdhPubB64);
            m.put("proxyNonce", proxyNonceB64);
            m.put("proxyCertChain", proxyCertChainPem);
            m.put("proxySignature", proxySignatureB64);
            return MiniJson.toCanonicalBytes(m);
        }

        public static ClientHello decode(byte[] payload) {
            Map<String, Object> m = MiniJson.parseObject(new String(payload, StandardCharsets.UTF_8));
            return new ClientHello(
                    MiniJson.getString(m, "sessionId"),
                    MiniJson.getString(m, "authProofJson"),
                    MiniJson.getStringList(m, "proposedCiphersuites"),
                    MiniJson.getString(m, "proxyEcdhPub"),
                    MiniJson.getString(m, "proxyNonce"),
                    MiniJson.getStringList(m, "proxyCertChain"),
                    MiniJson.getString(m, "proxySignature")
            );
        }
    }

    // =========================================================================
    // Type 2: ServerHello (Stream Server -> Proxy)
    // =========================================================================
    public record ServerHello(
            boolean accepted,
            String rejectReason,
            String selectedCiphersuite,
            String serverEcdhPubB64,
            String serverNonceB64,
            String nonceBindingB64,
            String transcriptHashB64,
            List<String> serverCertChainPem,
            String serverSignatureB64
    ) {
        public static String computeNonceBindingB64(byte[] proxyNonce, byte[] serverNonce)
                throws GeneralSecurityException {
            return Base64.getEncoder().encodeToString(
                    CryptoAsym.sha256(CryptoAsym.utf8("3S+-HELLO-BIND"), proxyNonce, serverNonce)
            );
        }

        public static ServerHello createAccepted(
                CipherSuite selectedSuite,
                PublicKey serverEphemeralEcdhPub,
                byte[] proxyNonce,
                byte[] serverNonce,
                byte[] rawClientHelloBytes,
                List<X509Certificate> serverCertChain,
                PrivateKey serverPrivateKey) throws GeneralSecurityException {

            String transcriptHash = Base64.getEncoder().encodeToString(
                    CryptoAsym.hash(selectedSuite.getHashAlgorithm(), rawClientHelloBytes)
            );
            ServerHello unsigned = new ServerHello(
                    true,
                    "",
                    selectedSuite.getWireName(),
                    CryptoAsym.encodePublicKeyB64(serverEphemeralEcdhPub),
                    Base64.getEncoder().encodeToString(serverNonce),
                    computeNonceBindingB64(proxyNonce, serverNonce),
                    transcriptHash,
                    CertValidator.encodeChainToPemList(serverCertChain),
                    ""
            );
            byte[] sig = CryptoAsym.ecdsaSign(
                    serverPrivateKey,
                    unsigned.canonicalBytesForSignature(),
                    selectedSuite.getSignatureAlgorithm()
            );
            return new ServerHello(
                    true, "", unsigned.selectedCiphersuite, unsigned.serverEcdhPubB64,
                    unsigned.serverNonceB64, unsigned.nonceBindingB64, unsigned.transcriptHashB64,
                    unsigned.serverCertChainPem, Base64.getEncoder().encodeToString(sig)
            );
        }

        public static ServerHello createRejected(
                String reason,
                byte[] proxyNonce,
                byte[] rawClientHelloBytes,
                List<X509Certificate> serverCertChain,
                PrivateKey serverPrivateKey) throws GeneralSecurityException {
            byte[] serverNonce = CryptoAsym.randomBytes(32);
            String transcriptHash = Base64.getEncoder().encodeToString(CryptoAsym.sha256(rawClientHelloBytes));
            ServerHello unsigned = new ServerHello(
                    false,
                    reason,
                    "",
                    "",
                    Base64.getEncoder().encodeToString(serverNonce),
                    computeNonceBindingB64(proxyNonce, serverNonce),
                    transcriptHash,
                    CertValidator.encodeChainToPemList(serverCertChain),
                    ""
            );
            String sig = CryptoAsym.ecdsaSignB64(serverPrivateKey, unsigned.canonicalBytesForSignature());
            return new ServerHello(
                    false, reason, "", "", unsigned.serverNonceB64, unsigned.nonceBindingB64,
                    unsigned.transcriptHashB64, unsigned.serverCertChainPem, sig
            );
        }

        public byte[] canonicalBytesForSignature() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("accepted", accepted);
            m.put("rejectReason", rejectReason);
            m.put("selectedCiphersuite", selectedCiphersuite);
            m.put("serverEcdhPub", serverEcdhPubB64);
            m.put("serverNonce", serverNonceB64);
            m.put("nonceBinding", nonceBindingB64);
            m.put("transcriptHash", transcriptHashB64);
            return MiniJson.toCanonicalBytes(m);
        }

        public byte[] encode() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("accepted", accepted);
            m.put("rejectReason", rejectReason);
            m.put("selectedCiphersuite", selectedCiphersuite);
            m.put("serverEcdhPub", serverEcdhPubB64);
            m.put("serverNonce", serverNonceB64);
            m.put("nonceBinding", nonceBindingB64);
            m.put("transcriptHash", transcriptHashB64);
            m.put("serverCertChain", serverCertChainPem);
            m.put("serverSignature", serverSignatureB64);
            return MiniJson.toCanonicalBytes(m);
        }

        public static ServerHello decode(byte[] payload) {
            Map<String, Object> m = MiniJson.parseObject(new String(payload, StandardCharsets.UTF_8));
            return new ServerHello(
                    MiniJson.getBoolean(m, "accepted"),
                    MiniJson.getString(m, "rejectReason"),
                    MiniJson.getString(m, "selectedCiphersuite"),
                    MiniJson.getString(m, "serverEcdhPub"),
                    MiniJson.getString(m, "serverNonce"),
                    MiniJson.getString(m, "nonceBinding"),
                    MiniJson.getString(m, "transcriptHash"),
                    MiniJson.getStringList(m, "serverCertChain"),
                    MiniJson.getString(m, "serverSignature")
            );
        }
    }

    // =========================================================================
    // Type 3: ClientFinished (AEAD-protected under p2sKey / p2sBaseIv)
    // =========================================================================
    public record ClientFinished(byte[] encryptedPayload) {
        public static final long FINISHED_SEQ = 1L;

        public static ClientFinished createEncrypted(
                CryptoEngine.SessionKeyMaterial keys,
                byte[] serverNonce,
                byte[] transcriptHash,
                String mediaRequest) throws Exception {

            byte[] verifyTag = CryptoAsym.hash(
                    keys.getSuite().getHashAlgorithm(),
                    CryptoAsym.utf8("3S+-CLIENT-FINISHED"),
                    serverNonce,
                    transcriptHash
            );

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(verifyTag.length);
            dos.write(verifyTag);
            dos.writeUTF(mediaRequest);
            dos.flush();

            byte[] plain = baos.toByteArray();
            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), 0, FINISHED_SEQ, ProtocolHeader.TYPE_3_CLIENT_FINISHED, 0);
            byte[] ct = CryptoEngine.encryptBlockAEAD(
                    keys.getSuite(), keys.getP2sKey(), keys.getP2sBaseIv(), FINISHED_SEQ, aad, plain);
            return new ClientFinished(ct);
        }

        public String decryptAndVerify(
                CryptoEngine.SessionKeyMaterial keys,
                byte[] expectedServerNonce,
                byte[] expectedTranscriptHash) throws Exception {

            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), 0, FINISHED_SEQ, ProtocolHeader.TYPE_3_CLIENT_FINISHED, 0);
            byte[] plain = CryptoEngine.decryptBlockAEAD(
                    keys.getSuite(), keys.getP2sKey(), keys.getP2sBaseIv(), FINISHED_SEQ, aad, encryptedPayload);

            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(plain));
            int len = dis.readInt();
            if (len < 16 || len > 128) throw new SecurityException("Invalid verify tag length");
            byte[] actualTag = new byte[len];
            dis.readFully(actualTag);
            String mediaRequest = dis.readUTF();

            byte[] expectedTag = CryptoAsym.hash(
                    keys.getSuite().getHashAlgorithm(),
                    CryptoAsym.utf8("3S+-CLIENT-FINISHED"),
                    expectedServerNonce,
                    expectedTranscriptHash
            );
            if (!java.security.MessageDigest.isEqual(expectedTag, actualTag)) {
                throw new SecurityException("ClientFinished key-confirmation verification failed");
            }
            return mediaRequest;
        }

        public byte[] encode() { return encryptedPayload; }
        public static ClientFinished decode(byte[] payload) { return new ClientFinished(payload); }
    }

    // =========================================================================
    // Type 4: Encrypted Media Block (epoch | seqNum | ciphertextWithTag)
    // =========================================================================
    public record MediaBlock(int epoch, long seqNum, byte[] ciphertextWithTag) {
        public static MediaBlock createEncrypted(CryptoEngine.SessionKeyMaterial keys, long seqNum, byte[] plainBlock)
                throws Exception {
            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), keys.getEpoch(), seqNum, ProtocolHeader.TYPE_4_MEDIA_BLOCK, 0);
            byte[] ct = CryptoEngine.encryptBlockAEAD(
                    keys.getSuite(), keys.getS2pKey(), keys.getS2pBaseIv(), seqNum, aad, plainBlock);
            return new MediaBlock(keys.getEpoch(), seqNum, ct);
        }

        public byte[] decrypt(CryptoEngine.SessionKeyMaterial keys) throws Exception {
            if (epoch != keys.getEpoch()) {
                throw new SecurityException("MediaBlock epoch mismatch: expected " + keys.getEpoch() + ", got " + epoch);
            }
            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), epoch, seqNum, ProtocolHeader.TYPE_4_MEDIA_BLOCK, 0);
            return CryptoEngine.decryptBlockAEAD(
                    keys.getSuite(), keys.getS2pKey(), keys.getS2pBaseIv(), seqNum, aad, ciphertextWithTag);
        }

        public byte[] encode() throws IOException {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(16 + ciphertextWithTag.length);
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(epoch);
            dos.writeLong(seqNum);
            dos.writeInt(ciphertextWithTag.length);
            dos.write(ciphertextWithTag);
            dos.flush();
            return baos.toByteArray();
        }

        public static MediaBlock decode(byte[] payload) throws IOException {
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(payload));
            int epoch = dis.readInt();
            long seqNum = dis.readLong();
            int len = dis.readInt();
            if (len < 0 || len > ProtocolHeader.MAX_PAYLOAD_SIZE) {
                throw new IOException("Invalid MediaBlock ciphertext length: " + len);
            }
            byte[] ct = new byte[len];
            dis.readFully(ct);
            return new MediaBlock(epoch, seqNum, ct);
        }
    }

    // =========================================================================
    // Type 5: Authenticated End-of-Stream Block
    // =========================================================================
    public record EndBlock(int epoch, long seqF, byte[] ciphertextWithTag) {
        public record EndDetails(long seqF, long originalFileSize, String randomNonce) {}

        public static EndBlock createEncrypted(CryptoEngine.SessionKeyMaterial keys, long seqF,
                                               long originalFileSize, String randomNonceStr) throws Exception {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeLong(seqF);
            dos.writeLong(originalFileSize);
            dos.writeUTF("END");
            dos.writeUTF(randomNonceStr);
            dos.flush();

            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), keys.getEpoch(), seqF, ProtocolHeader.TYPE_5_END_BLOCK, 0);
            byte[] ct = CryptoEngine.encryptBlockAEAD(
                    keys.getSuite(), keys.getS2pKey(), keys.getS2pBaseIv(), seqF, aad, baos.toByteArray());
            return new EndBlock(keys.getEpoch(), seqF, ct);
        }

        public EndDetails verifyAndDecrypt(long expectedSeqF, CryptoEngine.SessionKeyMaterial keys) throws Exception {
            if (seqF != expectedSeqF) {
                throw new SecurityException("Type 5 sequence mismatch: expected " + expectedSeqF + ", got " + seqF);
            }
            if (epoch != keys.getEpoch()) {
                throw new SecurityException("Type 5 epoch mismatch: expected " + keys.getEpoch() + ", got " + epoch);
            }
            byte[] aad = CryptoEngine.buildAad(
                    keys.getSessionId(), epoch, seqF, ProtocolHeader.TYPE_5_END_BLOCK, 0);
            byte[] plain = CryptoEngine.decryptBlockAEAD(
                    keys.getSuite(), keys.getS2pKey(), keys.getS2pBaseIv(), seqF, aad, ciphertextWithTag);
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(plain));
            long innerSeq = dis.readLong();
            long origSize = dis.readLong();
            String marker = dis.readUTF();
            String rnd = dis.readUTF();
            if (innerSeq != expectedSeqF || !"END".equals(marker) || rnd == null) {
                throw new SecurityException("Invalid Type 5 END payload");
            }
            return new EndDetails(innerSeq, origSize, rnd);
        }

        public byte[] encode() throws IOException {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(16 + ciphertextWithTag.length);
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(epoch);
            dos.writeLong(seqF);
            dos.writeInt(ciphertextWithTag.length);
            dos.write(ciphertextWithTag);
            dos.flush();
            return baos.toByteArray();
        }

        public static EndBlock decode(byte[] payload) throws IOException {
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(payload));
            int epoch = dis.readInt();
            long seqF = dis.readLong();
            int len = dis.readInt();
            if (len < 0 || len > ProtocolHeader.MAX_PAYLOAD_SIZE) {
                throw new IOException("Invalid EndBlock ciphertext length: " + len);
            }
            byte[] ct = new byte[len];
            dis.readFully(ct);
            return new EndBlock(epoch, seqF, ct);
        }
    }

    // =========================================================================
    // Type 6: Mid-Stream Key Ratcheting Block (MS8 Forward/Backward Secrecy)
    // =========================================================================
    public record RekeyBlock(int newEpoch, long seqNum, byte[] ciphertextWithTag) {
        public static RekeyBlock createEncrypted(CryptoEngine.SessionKeyMaterial currentKeys,
                                                 long seqNum, byte[] rekeyNonce) throws Exception {
            int nextEpoch = currentKeys.getEpoch() + 1;
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(nextEpoch);
            dos.writeLong(seqNum);
            dos.writeInt(rekeyNonce.length);
            dos.write(rekeyNonce);
            dos.flush();

            byte[] aad = CryptoEngine.buildAad(
                    currentKeys.getSessionId(), currentKeys.getEpoch(), seqNum, ProtocolHeader.TYPE_6_REKEY, 0);
            byte[] ct = CryptoEngine.encryptBlockAEAD(
                    currentKeys.getSuite(), currentKeys.getS2pKey(), currentKeys.getS2pBaseIv(),
                    seqNum, aad, baos.toByteArray());
            return new RekeyBlock(nextEpoch, seqNum, ct);
        }

        public byte[] decryptAndValidate(long expectedSeq, CryptoEngine.SessionKeyMaterial currentKeys) throws Exception {
            if (seqNum != expectedSeq) {
                throw new SecurityException("Type 6 REKEY sequence mismatch: expected " + expectedSeq + ", got " + seqNum);
            }
            if (newEpoch != currentKeys.getEpoch() + 1) {
                throw new SecurityException("Type 6 REKEY epoch mismatch");
            }
            byte[] aad = CryptoEngine.buildAad(
                    currentKeys.getSessionId(), currentKeys.getEpoch(), seqNum, ProtocolHeader.TYPE_6_REKEY, 0);
            byte[] plain = CryptoEngine.decryptBlockAEAD(
                    currentKeys.getSuite(), currentKeys.getS2pKey(), currentKeys.getS2pBaseIv(),
                    seqNum, aad, ciphertextWithTag);
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(plain));
            int innerEpoch = dis.readInt();
            long innerSeq = dis.readLong();
            int len = dis.readInt();
            if (innerEpoch != newEpoch || innerSeq != expectedSeq || len < 16 || len > 128) {
                throw new SecurityException("Invalid Type 6 REKEY payload");
            }
            byte[] nonce = new byte[len];
            dis.readFully(nonce);
            return nonce;
        }

        public byte[] encode() throws IOException {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(16 + ciphertextWithTag.length);
            DataOutputStream dos = new DataOutputStream(baos);
            dos.writeInt(newEpoch);
            dos.writeLong(seqNum);
            dos.writeInt(ciphertextWithTag.length);
            dos.write(ciphertextWithTag);
            dos.flush();
            return baos.toByteArray();
        }

        public static RekeyBlock decode(byte[] payload) throws IOException {
            DataInputStream dis = new DataInputStream(new ByteArrayInputStream(payload));
            int newEpoch = dis.readInt();
            long seqNum = dis.readLong();
            int len = dis.readInt();
            if (len < 0 || len > ProtocolHeader.MAX_PAYLOAD_SIZE) {
                throw new IOException("Invalid RekeyBlock length: " + len);
            }
            byte[] ct = new byte[len];
            dis.readFully(ct);
            return new RekeyBlock(newEpoch, seqNum, ct);
        }
    }

    // =========================================================================
    // Type 255: Error Alert
    // =========================================================================
    public record ErrorAlert(String errorMessage) {
        public byte[] encode() {
            return errorMessage.getBytes(StandardCharsets.UTF_8);
        }

        public static ErrorAlert decode(byte[] payload) {
            return new ErrorAlert(new String(payload, StandardCharsets.UTF_8));
        }
    }
}
