package common;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Core cryptographic engine for 3S+ (WA2):
 * - Ephemeral ECDH (secp256r1) key agreement
 * - RFC 5869 HKDF key expansion with purpose-separated directional keys & base IVs
 * - Mid-stream key ratcheting (epoch advancement for forward & backward secrecy)
 * - AEAD protection (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) with full AAD binding
 *   and TLS 1.3-style per-record deterministic nonce XORing (zero nonce reuse)
 */
public class CryptoEngine {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int GCM_TAG_BITS = 128;

    public static byte[] generateRandomBytes(int length) {
        byte[] b = new byte[length];
        SECURE_RANDOM.nextBytes(b);
        return b;
    }

    public static long generateInitialSequenceNumber() {
        return SECURE_RANDOM.nextLong(1000L, 1_000_000_000L);
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * TLS 1.3-style per-record nonce construction:
     * XORs the last 8 bytes of the 12-byte base IV with the 64-bit monotonic sequence number.
     */
    public static byte[] derivePerMessageIV(byte[] baseIv, long seqNumber) {
        byte[] iv = Arrays.copyOf(baseIv, baseIv.length);
        byte[] seqBytes = ByteBuffer.allocate(Long.BYTES).putLong(seqNumber).array();
        int offset = Math.max(0, iv.length - Long.BYTES);
        for (int i = 0; i < Long.BYTES && (offset + i) < iv.length; i++) {
            iv[offset + i] ^= seqBytes[i];
        }
        return iv;
    }

    // ==========================================================
    // Ephemeral ECDH & HKDF Session Key Material
    // ==========================================================

    public static KeyPair generateEphemeralECDHKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), SECURE_RANDOM);
        return kpg.generateKeyPair();
    }

    public static PublicKey decodeECPublicKey(byte[] encodedKey) throws GeneralSecurityException {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encodedKey));
    }

    /**
     * Purpose-separated session keys and base IVs derived from ECDH + HKDF.
     */
    public static final class SessionKeyMaterial {
        private final CipherSuite suite;
        private final byte[] sessionId;
        private final SecretKey s2pKey;
        private final byte[] s2pBaseIv;
        private final SecretKey p2sKey;
        private final byte[] p2sBaseIv;
        private final byte[] rekeySecret;
        private final int epoch;

        public SessionKeyMaterial(CipherSuite suite, byte[] sessionId,
                                  SecretKey s2pKey, byte[] s2pBaseIv,
                                  SecretKey p2sKey, byte[] p2sBaseIv,
                                  byte[] rekeySecret, int epoch) {
            this.suite = suite;
            this.sessionId = Arrays.copyOf(sessionId, sessionId.length);
            this.s2pKey = s2pKey;
            this.s2pBaseIv = Arrays.copyOf(s2pBaseIv, s2pBaseIv.length);
            this.p2sKey = p2sKey;
            this.p2sBaseIv = Arrays.copyOf(p2sBaseIv, p2sBaseIv.length);
            this.rekeySecret = Arrays.copyOf(rekeySecret, rekeySecret.length);
            this.epoch = epoch;
        }

        public CipherSuite getSuite() { return suite; }
        public byte[] getSessionId() { return sessionId; }
        public SecretKey getS2pKey() { return s2pKey; }
        public byte[] getS2pBaseIv() { return s2pBaseIv; }
        public SecretKey getP2sKey() { return p2sKey; }
        public byte[] getP2sBaseIv() { return p2sBaseIv; }
        public byte[] getRekeySecret() { return rekeySecret; }
        public int getEpoch() { return epoch; }
    }

    /**
     * Derives directional keys, base IVs, and a rekeying secret from ECDH shared secret
     * using RFC 5869 HKDF parameterized by the negotiated CipherSuite's hash algorithm.
     */
    public static SessionKeyMaterial deriveSessionKeyMaterial(
            CipherSuite suite,
            byte[] sessionId,
            PrivateKey myEphemeralPriv,
            PublicKey peerEphemeralPub,
            byte[] proxyNonce,
            byte[] serverNonce,
            byte[] handshakeContext) throws GeneralSecurityException {

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(myEphemeralPriv);
        ka.doPhase(peerEphemeralPub, true);
        byte[] sharedSecret = ka.generateSecret();

        byte[] salt = CryptoAsym.hash(suite.getHashAlgorithm(), sessionId, proxyNonce, serverNonce);
        byte[] prk = CryptoAsym.hkdfExtract(suite.getHmacAlgorithm(), salt, sharedSecret);
        Arrays.fill(sharedSecret, (byte) 0);

        byte[] ctx = (handshakeContext != null) ? handshakeContext : new byte[0];
        int keyLen = suite.getKeyBytes();
        int ivLen = suite.getIvBytes();

        byte[] s2pKeyBytes = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk, concatLabel("3S+-s2p-key", ctx), keyLen);
        byte[] s2pIv = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk, concatLabel("3S+-s2p-iv", ctx), ivLen);
        byte[] p2sKeyBytes = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk, concatLabel("3S+-p2s-key", ctx), keyLen);
        byte[] p2sIv = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk, concatLabel("3S+-p2s-iv", ctx), ivLen);
        byte[] rekeySecret = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk, concatLabel("3S+-rekey", ctx), 32);
        Arrays.fill(prk, (byte) 0);

        SecretKey s2pKey = new SecretKeySpec(s2pKeyBytes, suite.getKeyAlgorithm());
        SecretKey p2sKey = new SecretKeySpec(p2sKeyBytes, suite.getKeyAlgorithm());
        return new SessionKeyMaterial(suite, sessionId, s2pKey, s2pIv, p2sKey, p2sIv, rekeySecret, 0);
    }

    /**
     * Advances the streaming epoch (MS8 key ratcheting), erasing prior epoch dependency
     * to strengthen forward and backward secrecy mid-stream.
     */
    public static SessionKeyMaterial ratchetEpoch(SessionKeyMaterial current, byte[] rekeyNonce)
            throws GeneralSecurityException {
        CipherSuite suite = current.getSuite();
        int nextEpoch = current.getEpoch() + 1;
        byte[] epochBytes = ByteBuffer.allocate(Integer.BYTES).putInt(nextEpoch).array();
        byte[] prk = CryptoAsym.hkdfExtract(suite.getHmacAlgorithm(), rekeyNonce, current.getRekeySecret());

        byte[] nextS2pKeyBytes = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk,
                concatLabel("3S+-ratchet-s2p-key", epochBytes), suite.getKeyBytes());
        byte[] nextS2pIv = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk,
                concatLabel("3S+-ratchet-s2p-iv", epochBytes), suite.getIvBytes());
        byte[] nextRekeySecret = CryptoAsym.hkdfExpand(suite.getHmacAlgorithm(), prk,
                concatLabel("3S+-ratchet-secret", epochBytes), 32);
        Arrays.fill(prk, (byte) 0);

        SecretKey nextS2pKey = new SecretKeySpec(nextS2pKeyBytes, suite.getKeyAlgorithm());
        return new SessionKeyMaterial(
                suite,
                current.getSessionId(),
                nextS2pKey,
                nextS2pIv,
                current.getP2sKey(),
                current.getP2sBaseIv(),
                nextRekeySecret,
                nextEpoch
        );
    }

    private static byte[] concatLabel(String label, byte[] context) {
        byte[] l = label.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[l.length + context.length];
        System.arraycopy(l, 0, out, 0, l.length);
        System.arraycopy(context, 0, out, l.length, context.length);
        return out;
    }

    // ==========================================================
    // AEAD Block Encryption / Decryption with Full AAD
    // ==========================================================

    public static byte[] buildAad(byte[] sessionId, int epoch, long seqNum, byte msgType, int plaintextOrCipherLen) {
        int sidLen = (sessionId != null) ? sessionId.length : 0;
        ByteBuffer buf = ByteBuffer.allocate(sidLen + Integer.BYTES + Long.BYTES + Byte.BYTES + Integer.BYTES);
        if (sidLen > 0) {
            buf.put(sessionId);
        }
        buf.putInt(epoch);
        buf.putLong(seqNum);
        buf.put(msgType);
        buf.putInt(plaintextOrCipherLen);
        return buf.array();
    }

    public static byte[] encryptBlockAEAD(CipherSuite suite, SecretKey key, byte[] baseIv,
                                          long seqNum, byte[] aad, byte[] plaintext) throws GeneralSecurityException {
        byte[] nonce = derivePerMessageIV(baseIv, seqNum);
        Cipher cipher = Cipher.getInstance(suite.getJcaTransformation());
        if (suite.getJcaTransformation().toUpperCase().contains("GCM")) {
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(nonce));
        }
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(plaintext);
    }

    public static byte[] decryptBlockAEAD(CipherSuite suite, SecretKey key, byte[] baseIv,
                                          long seqNum, byte[] aad, byte[] ciphertextWithTag) throws GeneralSecurityException {
        byte[] nonce = derivePerMessageIV(baseIv, seqNum);
        Cipher cipher = Cipher.getInstance(suite.getJcaTransformation());
        if (suite.getJcaTransformation().toUpperCase().contains("GCM")) {
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonce));
        } else {
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(nonce));
        }
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(ciphertextWithTag);
    }
}
