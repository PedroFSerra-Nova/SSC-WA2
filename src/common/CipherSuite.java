package common;

import java.util.*;

/**
 * TLS 1.3-inspired Ciphersuite definitions for the 3S+ Secure Streaming Protocol (MS4 & MS7).
 *
 * Implements the three required suites from WA2 Section 2.2:
 *  - TLS_AES_128_GCM_SHA256       (0x13, 0x01) - Mandatory
 *  - TLS_AES_256_GCM_SHA384       (0x13, 0x02) - Recommended
 *  - TLS_CHACHA20_POLY1305_SHA256 (0x13, 0x03) - Recommended
 */
public enum CipherSuite {

    TLS_AES_128_GCM_SHA256(
            0x1301,
            "TLS_AES_128_GCM_SHA256",
            "AES/GCM/NoPadding",
            "AES",
            128,
            12,
            "SHA-256",
            "HmacSHA256",
            "SHA256withECDSA",
            3
    ),
    TLS_AES_256_GCM_SHA384(
            0x1302,
            "TLS_AES_256_GCM_SHA384",
            "AES/GCM/NoPadding",
            "AES",
            256,
            12,
            "SHA-384",
            "HmacSHA384",
            "SHA384withECDSA",
            1
    ),
    TLS_CHACHA20_POLY1305_SHA256(
            0x1303,
            "TLS_CHACHA20_POLY1305_SHA256",
            "ChaCha20-Poly1305",
            "ChaCha20",
            256,
            12,
            "SHA-256",
            "HmacSHA256",
            "SHA256withECDSA",
            2
    );

    private final int code;
    private final String wireName;
    private final String jcaTransformation;
    private final String keyAlgorithm;
    private final int keyBits;
    private final int ivBytes;
    private final String hashAlgorithm;
    private final String hmacAlgorithm;
    private final String signatureAlgorithm;
    private final int securityRank;

    CipherSuite(int code, String wireName, String jcaTransformation, String keyAlgorithm,
                int keyBits, int ivBytes, String hashAlgorithm, String hmacAlgorithm,
                String signatureAlgorithm, int securityRank) {
        this.code = code;
        this.wireName = wireName;
        this.jcaTransformation = jcaTransformation;
        this.keyAlgorithm = keyAlgorithm;
        this.keyBits = keyBits;
        this.ivBytes = ivBytes;
        this.hashAlgorithm = hashAlgorithm;
        this.hmacAlgorithm = hmacAlgorithm;
        this.signatureAlgorithm = signatureAlgorithm;
        this.securityRank = securityRank;
    }

    public int getCode() { return code; }
    public String getWireName() { return wireName; }
    public String getJcaTransformation() { return jcaTransformation; }
    public String getKeyAlgorithm() { return keyAlgorithm; }
    public int getKeyBits() { return keyBits; }
    public int getKeyBytes() { return keyBits / 8; }
    public int getIvBytes() { return ivBytes; }
    public String getHashAlgorithm() { return hashAlgorithm; }
    public String getHmacAlgorithm() { return hmacAlgorithm; }
    public String getSignatureAlgorithm() { return signatureAlgorithm; }
    public int getSecurityRank() { return securityRank; }

    public String hexCode() {
        return String.format("0x%04X", code);
    }

    public static CipherSuite fromName(String name) {
        if (name == null) {
            throw new IllegalArgumentException("Null ciphersuite name");
        }
        String norm = name.trim().toUpperCase(Locale.ROOT);
        if (norm.equals("TLS_AES_GCM_SHA256")) {
            return TLS_AES_128_GCM_SHA256;
        }
        for (CipherSuite cs : values()) {
            if (cs.wireName.equalsIgnoreCase(norm) || cs.name().equalsIgnoreCase(norm)) {
                return cs;
            }
        }
        throw new IllegalArgumentException("Unsupported ciphersuite: " + name);
    }

    public static List<CipherSuite> defaultOrderedList() {
        return List.of(TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256);
    }

    public static List<String> toWireNames(List<CipherSuite> suites) {
        List<String> names = new ArrayList<>(suites.size());
        for (CipherSuite cs : suites) {
            names.add(cs.wireName);
        }
        return names;
    }

    public static List<CipherSuite> parsePolicyList(String csv) {
        if (csv == null || csv.isBlank()) {
            return defaultOrderedList();
        }
        List<CipherSuite> out = new ArrayList<>();
        for (String part : csv.split(",")) {
            if (!part.isBlank()) {
                out.add(fromName(part));
            }
        }
        return out.isEmpty() ? defaultOrderedList() : out;
    }

    /**
     * Selects the strongest mutually supported ciphersuite according to the Stream Server's
     * security policy (ordered by server preference, preventing downgrade to weak/disallowed suites).
     */
    public static CipherSuite negotiate(List<String> proposedNames, List<CipherSuite> serverPolicy) {
        if (proposedNames == null || proposedNames.isEmpty() || serverPolicy == null || serverPolicy.isEmpty()) {
            return null;
        }
        Set<CipherSuite> clientSet = new LinkedHashSet<>();
        for (String name : proposedNames) {
            try {
                clientSet.add(fromName(name));
            } catch (IllegalArgumentException ignored) {
                // Unknown suite offered by client is ignored unless nothing matches
            }
        }
        for (CipherSuite policySuite : serverPolicy) {
            if (clientSet.contains(policySuite)) {
                return policySuite;
            }
        }
        return null;
    }
}
