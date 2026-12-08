package pki;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * X.509v3 Certificate Chain PEM serializer, loader, and strict verifier.
 * Validates 3-tier PKI chains (Leaf -> Intermediate CA -> Root CA) against a trusted Root CA.
 */
public final class CertValidator {

    private static final Pattern PEM_BLOCK = Pattern.compile(
            "-----BEGIN CERTIFICATE-----\\s*([A-Za-z0-9+/=\\r\\n]+?)\\s*-----END CERTIFICATE-----",
            Pattern.DOTALL
    );

    private CertValidator() {}

    public static String toPem(X509Certificate cert) throws GeneralSecurityException {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    public static List<String> encodeChainToPemList(List<X509Certificate> chain) throws GeneralSecurityException {
        List<String> out = new ArrayList<>(chain.size());
        for (X509Certificate cert : chain) {
            out.add(toPem(cert));
        }
        return out;
    }

    public static String encodeChainToPemString(List<X509Certificate> chain) throws GeneralSecurityException {
        StringBuilder sb = new StringBuilder();
        for (X509Certificate cert : chain) {
            sb.append(toPem(cert));
        }
        return sb.toString();
    }

    public static X509Certificate parsePem(String pem) throws GeneralSecurityException {
        Matcher m = PEM_BLOCK.matcher(pem);
        if (!m.find()) {
            throw new GeneralSecurityException("No X.509 PEM certificate found");
        }
        byte[] der = Base64.getMimeDecoder().decode(m.group(1));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
    }

    public static List<X509Certificate> parsePemChain(String pemContent) throws GeneralSecurityException {
        Matcher m = PEM_BLOCK.matcher(pemContent);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> certs = new ArrayList<>();
        while (m.find()) {
            byte[] der = Base64.getMimeDecoder().decode(m.group(1));
            certs.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
        }
        if (certs.isEmpty()) {
            throw new GeneralSecurityException("Empty certificate chain");
        }
        return certs;
    }

    public static List<X509Certificate> decodeChainFromPemList(List<String> pemList) throws GeneralSecurityException {
        if (pemList == null || pemList.isEmpty()) {
            throw new GeneralSecurityException("Empty PEM certificate list");
        }
        List<X509Certificate> certs = new ArrayList<>(pemList.size());
        for (String p : pemList) {
            certs.add(parsePem(p));
        }
        return certs;
    }

    public static X509Certificate loadCert(Path path) throws IOException, GeneralSecurityException {
        return parsePem(Files.readString(path, StandardCharsets.UTF_8));
    }

    public static List<X509Certificate> loadCertChain(Path path) throws IOException, GeneralSecurityException {
        return parsePemChain(Files.readString(path, StandardCharsets.UTF_8));
    }

    /**
     * Verifies a certificate chain [leaf, intermediate..., root] against trustedRoot.
     * Enforces:
     * 1. Non-empty chain anchored at exact trustedRoot bytes
     * 2. Validity window (notBefore <= now <= notAfter) on every cert
     * 3. BasicConstraints CA >= 0 on all issuer certs
     * 4. Cryptographic signature verification along the entire chain
     * 5. Optional Common Name prefix check on the leaf certificate
     */
    public static X509Certificate verifyChain(List<X509Certificate> chain,
                                              X509Certificate trustedRoot,
                                              String expectedLeafCnPrefix) throws GeneralSecurityException {
        if (chain == null || chain.isEmpty()) {
            throw new GeneralSecurityException("Certificate chain is empty");
        }
        if (trustedRoot == null) {
            throw new GeneralSecurityException("Trusted Root CA is null");
        }

        Date now = new Date();
        for (int i = 0; i < chain.size(); i++) {
            X509Certificate cert = chain.get(i);
            cert.checkValidity(now);
            if (i > 0 && cert.getBasicConstraints() < 0) {
                throw new GeneralSecurityException("Issuer certificate at index " + i + " is not a CA");
            }
            if (i < chain.size() - 1) {
                X509Certificate issuer = chain.get(i + 1);
                if (!cert.getIssuerX500Principal().equals(issuer.getSubjectX500Principal())) {
                    throw new GeneralSecurityException("Issuer DN mismatch at index " + i);
                }
                cert.verify(issuer.getPublicKey());
            }
        }

        X509Certificate anchor = chain.get(chain.size() - 1);
        if (!Arrays.equals(anchor.getEncoded(), trustedRoot.getEncoded())) {
            // Also support chains that omit the root cert and terminate at Intermediate CA
            if (!anchor.getIssuerX500Principal().equals(trustedRoot.getSubjectX500Principal())) {
                throw new GeneralSecurityException("Certificate chain is not anchored to trusted Root CA");
            }
            anchor.verify(trustedRoot.getPublicKey());
        } else {
            anchor.verify(trustedRoot.getPublicKey());
        }

        X509Certificate leaf = chain.get(0);
        if (expectedLeafCnPrefix != null && !expectedLeafCnPrefix.isEmpty()) {
            String cn = extractCommonName(leaf.getSubjectX500Principal().getName());
            if (cn == null || !cn.startsWith(expectedLeafCnPrefix)) {
                throw new GeneralSecurityException("Unexpected leaf CN '" + cn + "', expected prefix '" + expectedLeafCnPrefix + "'");
            }
        }
        return leaf;
    }

    public static String extractCommonName(String dn) {
        if (dn == null) return null;
        for (String part : dn.split(",")) {
            String trimmed = part.trim();
            if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                return trimmed.substring(3).trim();
            }
        }
        return null;
    }
}
