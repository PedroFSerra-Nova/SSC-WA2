package crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * Asymmetric cryptography, password hashing (Argon2id), HKDF (RFC 5869),
 * ECIES encryption/decryption, and ECDSA signing/verification utilities.
 * Backed by Java JCA and Bouncy Castle (bcprov-jdk18on).
 */
public final class CryptoAsym {

    public static final String EC_CURVE = "secp256r1";
    public static final int ARGON2_ITERATIONS = 3;
    public static final int ARGON2_MEMORY_KB = 64 * 1024;
    public static final int ARGON2_PARALLELISM = 2;
    public static final int ARGON2_HASH_BYTES = 32;

    private static final SecureRandom RNG = new SecureRandom();

    static {
        ensureProvider();
    }

    private CryptoAsym() {}

    public static void ensureProvider() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    public static byte[] randomBytes(int len) {
        byte[] b = new byte[len];
        RNG.nextBytes(b);
        return b;
    }

    // ==========================================================
    // EC Key Pairs & File Serialization
    // ==========================================================

    public static KeyPair generateEcKeyPair() throws GeneralSecurityException {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec(EC_CURVE), RNG);
        return kpg.generateKeyPair();
    }

    public static String encodePublicKeyB64(PublicKey pub) {
        return Base64.getEncoder().encodeToString(pub.getEncoded());
    }

    public static PublicKey decodePublicKeyB64(String b64) throws GeneralSecurityException {
        return decodePublicKey(Base64.getDecoder().decode(b64));
    }

    public static PublicKey decodePublicKey(byte[] spkiBytes) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePublic(new X509EncodedKeySpec(spkiBytes));
    }

    public static PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException {
        KeyFactory kf = KeyFactory.getInstance("EC");
        return kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
    }

    public static void savePrivateKey(Path path, PrivateKey priv) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        Files.write(path, priv.getEncoded());
    }

    public static PrivateKey loadPrivateKey(Path path) throws IOException, GeneralSecurityException {
        return decodePrivateKey(Files.readAllBytes(path));
    }

    // ==========================================================
    // ECDSA Signatures
    // ==========================================================

    public static byte[] ecdsaSign(PrivateKey priv, byte[] data, String sigAlg) throws GeneralSecurityException {
        Signature sig = Signature.getInstance(sigAlg);
        sig.initSign(priv, RNG);
        sig.update(data);
        return sig.sign();
    }

    public static boolean ecdsaVerify(PublicKey pub, byte[] data, byte[] signature, String sigAlg)
            throws GeneralSecurityException {
        Signature sig = Signature.getInstance(sigAlg);
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(signature);
    }

    public static String ecdsaSignB64(PrivateKey priv, byte[] data) throws GeneralSecurityException {
        return Base64.getEncoder().encodeToString(ecdsaSign(priv, data, "SHA256withECDSA"));
    }

    public static boolean ecdsaVerifyB64(PublicKey pub, byte[] data, String sigB64)
            throws GeneralSecurityException {
        return ecdsaVerify(pub, data, Base64.getDecoder().decode(sigB64), "SHA256withECDSA");
    }

    // ==========================================================
    // ECIES Encryption / Decryption (Bouncy Castle)
    // ==========================================================

    public static byte[] eciesEncrypt(PublicKey recipientPub, byte[] plaintext) throws GeneralSecurityException {
        ensureProvider();
        Cipher cipher = Cipher.getInstance("ECIES", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.ENCRYPT_MODE, recipientPub, RNG);
        return cipher.doFinal(plaintext);
    }

    public static byte[] eciesDecrypt(PrivateKey recipientPriv, byte[] ciphertext) throws GeneralSecurityException {
        ensureProvider();
        Cipher cipher = Cipher.getInstance("ECIES", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.DECRYPT_MODE, recipientPriv);
        return cipher.doFinal(ciphertext);
    }

    // ==========================================================
    // Argon2id Password Hashing (Bouncy Castle)
    // ==========================================================

    public static byte[] argon2id(char[] password, byte[] salt) {
        return argon2id(password, salt, ARGON2_ITERATIONS, ARGON2_MEMORY_KB, ARGON2_PARALLELISM);
    }

    public static byte[] argon2id(char[] password, byte[] salt, int iterations, int memoryKB, int parallelism) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(iterations)
                .withMemoryAsKB(memoryKB)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] out = new byte[ARGON2_HASH_BYTES];
        gen.generateBytes(password, out);
        return out;
    }

    // ==========================================================
    // HKDF (RFC 5869) & Cryptographic Hashing
    // ==========================================================

    public static byte[] hkdfExtract(String hmacAlg, byte[] salt, byte[] ikm) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(hmacAlg);
        byte[] effectiveSalt = (salt != null && salt.length > 0) ? salt : new byte[mac.getMacLength()];
        mac.init(new SecretKeySpec(effectiveSalt, hmacAlg));
        return mac.doFinal(ikm);
    }

    public static byte[] hkdfExpand(String hmacAlg, byte[] prk, byte[] info, int outLen)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance(hmacAlg);
        int hashLen = mac.getMacLength();
        int n = (int) Math.ceil((double) outLen / hashLen);
        byte[] okm = new byte[n * hashLen];
        byte[] t = new byte[0];
        for (int i = 1; i <= n; i++) {
            mac.init(new SecretKeySpec(prk, hmacAlg));
            mac.update(t);
            if (info != null) {
                mac.update(info);
            }
            mac.update((byte) i);
            t = mac.doFinal();
            System.arraycopy(t, 0, okm, (i - 1) * hashLen, hashLen);
        }
        return Arrays.copyOf(okm, outLen);
    }

    public static byte[] hash(String hashAlg, byte[]... parts) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance(hashAlg);
        for (byte[] p : parts) {
            if (p != null) {
                md.update(p);
            }
        }
        return md.digest();
    }

    public static byte[] sha256(byte[]... parts) throws GeneralSecurityException {
        return hash("SHA-256", parts);
    }

    public static String b64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static byte[] b64UrlDecode(String str) {
        return Base64.getUrlDecoder().decode(str);
    }

    public static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
