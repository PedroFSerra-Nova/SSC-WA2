package pki;

import common.CryptoAsym;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.*;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;

/**
 * Pre-provisioned 3-tier X.509v3 PKI generator using Bouncy Castle ASN.1 & JCA ECDSA.
 * Provisions:
 *  - Root CA (CN=3S-Root-CA)
 *  - Intermediate CA (CN=3S-Intermediate-CA)
 *  - Entity certificate chains & keys for: AuthServer (as), StreamServer (ss), Proxy (proxy), Admin (admin)
 *  - Per-user X.509v3 certificate chains issued upon user registration (pki/users/<safeId>-chain.pem)
 *
 * Usage: java -cp "bin;lib/*" pki.PkiSetup [pkiDir=pki] [--force]
 */
public final class PkiSetup {

    private static final SecureRandom RNG = new SecureRandom();
    private static final long VALIDITY_DAYS = 365L * 3;

    private PkiSetup() {}

    public static void main(String[] args) throws Exception {
        Path pkiDir = Paths.get(args.length > 0 && !args[0].equals("--force") ? args[0] : "pki");
        boolean force = false;
        for (String a : args) {
            if ("--force".equalsIgnoreCase(a)) force = true;
        }
        bootstrapDefaultPki(pkiDir, force);
        System.out.println("[PKI] Pre-provisioned X.509v3 certificates and keys in: " + pkiDir.toAbsolutePath());
    }

    public static synchronized void bootstrapDefaultPki(Path pkiDir, boolean force)
            throws IOException, GeneralSecurityException {
        CryptoAsym.ensureProvider();
        Files.createDirectories(pkiDir);
        Files.createDirectories(pkiDir.resolve("users"));

        Path rootCertPath = pkiDir.resolve("root-ca.pem");
        Path interCertPath = pkiDir.resolve("inter-ca.pem");
        if (!force && Files.exists(rootCertPath) && Files.exists(interCertPath)
                && Files.exists(pkiDir.resolve("as-chain.pem"))
                && Files.exists(pkiDir.resolve("ss-chain.pem"))
                && Files.exists(pkiDir.resolve("proxy-chain.pem"))
                && Files.exists(pkiDir.resolve("admin-chain.pem"))) {
            return;
        }

        // 1. Root CA
        KeyPair rootKp = CryptoAsym.generateEcKeyPair();
        X509Certificate rootCert = generateV3Cert(
                "CN=3S-Root-CA, O=FCT-NOVA-CSS, C=PT",
                "CN=3S-Root-CA, O=FCT-NOVA-CSS, C=PT",
                rootKp.getPublic(),
                rootKp.getPrivate(),
                true,
                1,
                VALIDITY_DAYS
        );
        Files.writeString(rootCertPath, CertValidator.toPem(rootCert), StandardCharsets.UTF_8);
        CryptoAsym.savePrivateKey(pkiDir.resolve("root-ca.key"), rootKp.getPrivate());

        // 2. Intermediate CA
        KeyPair interKp = CryptoAsym.generateEcKeyPair();
        X509Certificate interCert = generateV3Cert(
                "CN=3S-Root-CA, O=FCT-NOVA-CSS, C=PT",
                "CN=3S-Intermediate-CA, O=FCT-NOVA-CSS, C=PT",
                interKp.getPublic(),
                rootKp.getPrivate(),
                true,
                0,
                VALIDITY_DAYS
        );
        Files.writeString(interCertPath, CertValidator.toPem(interCert), StandardCharsets.UTF_8);
        CryptoAsym.savePrivateKey(pkiDir.resolve("inter-ca.key"), interKp.getPrivate());

        // 3. Entity Chains: AuthServer, StreamServer, Proxy, Admin
        issueEntity(pkiDir, "as", "CN=3S-AuthServer, O=FCT-NOVA-CSS, C=PT", interKp.getPrivate(), interCert, rootCert);
        issueEntity(pkiDir, "ss", "CN=3S-StreamServer, O=FCT-NOVA-CSS, C=PT", interKp.getPrivate(), interCert, rootCert);
        issueEntity(pkiDir, "proxy", "CN=3S-Proxy, O=FCT-NOVA-CSS, C=PT", interKp.getPrivate(), interCert, rootCert);
        issueEntity(pkiDir, "admin", "CN=3S-Admin, O=FCT-NOVA-CSS, C=PT", interKp.getPrivate(), interCert, rootCert);
    }

    private static void issueEntity(Path pkiDir, String alias, String subjectDn,
                                    PrivateKey interPriv, X509Certificate interCert, X509Certificate rootCert)
            throws IOException, GeneralSecurityException {
        KeyPair kp = CryptoAsym.generateEcKeyPair();
        X509Certificate leaf = generateV3Cert(
                X500Name.getInstance(interCert.getSubjectX500Principal().getEncoded()),
                new X500Name(subjectDn),
                kp.getPublic(),
                interPriv,
                false,
                -1,
                VALIDITY_DAYS
        );
        String chainPem = CertValidator.encodeChainToPemString(List.of(leaf, interCert, rootCert));
        Files.writeString(pkiDir.resolve(alias + "-chain.pem"), chainPem, StandardCharsets.UTF_8);
        CryptoAsym.savePrivateKey(pkiDir.resolve(alias + ".key"), kp.getPrivate());
    }

    /**
     * Issues and persists an X.509v3 certificate chain for an enrolled user.
     */
    public static Path issueUserCertChain(Path pkiDir, String primaryId, PublicKey userPubKey)
            throws IOException, GeneralSecurityException {
        bootstrapDefaultPki(pkiDir, false);
        X509Certificate rootCert = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        X509Certificate interCert = CertValidator.loadCert(pkiDir.resolve("inter-ca.pem"));
        PrivateKey interPriv = CryptoAsym.loadPrivateKey(pkiDir.resolve("inter-ca.key"));

        X509Certificate leaf = generateV3Cert(
                X500Name.getInstance(interCert.getSubjectX500Principal().getEncoded()),
                new X500Name("CN=" + sanitizeDnValue(primaryId) + ", O=FCT-NOVA-CSS-Users, C=PT"),
                userPubKey,
                interPriv,
                false,
                -1,
                365L
        );
        String chainPem = CertValidator.encodeChainToPemString(List.of(leaf, interCert, rootCert));
        Path userChainPath = pkiDir.resolve("users").resolve(sanitizeFileName(primaryId) + "-chain.pem");
        Files.createDirectories(userChainPath.getParent());
        Files.writeString(userChainPath, chainPem, StandardCharsets.UTF_8);
        return userChainPath;
    }

    public static String sanitizeFileName(String id) {
        return id.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    private static String sanitizeDnValue(String val) {
        return val.replace(",", " ").replace("=", " ");
    }

    public static X509Certificate generateV3Cert(
            String issuerDn,
            String subjectDn,
            PublicKey subjectPub,
            PrivateKey issuerPriv,
            boolean isCa,
            int pathLenConstraint,
            long validityDays) throws IOException, GeneralSecurityException {
        return generateV3Cert(new X500Name(issuerDn), new X500Name(subjectDn),
                subjectPub, issuerPriv, isCa, pathLenConstraint, validityDays);
    }

    public static X509Certificate generateV3Cert(
            X500Name issuer,
            X500Name subject,
            PublicKey subjectPub,
            PrivateKey issuerPriv,
            boolean isCa,
            int pathLenConstraint,
            long validityDays) throws IOException, GeneralSecurityException {

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 60_000L);
        Date notAfter = new Date(now + validityDays * 86_400_000L);

        V3TBSCertificateGenerator tbsGen = new V3TBSCertificateGenerator();
        tbsGen.setSerialNumber(new ASN1Integer(new BigInteger(64, RNG).abs().add(BigInteger.ONE)));
        tbsGen.setSignature(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256));
        tbsGen.setIssuer(issuer);
        tbsGen.setStartDate(new Time(notBefore));
        tbsGen.setEndDate(new Time(notAfter));
        tbsGen.setSubject(subject);
        tbsGen.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(subjectPub.getEncoded()));

        ExtensionsGenerator extGen = new ExtensionsGenerator();
        if (isCa) {
            BasicConstraints bc = (pathLenConstraint >= 0)
                    ? new BasicConstraints(pathLenConstraint)
                    : new BasicConstraints(true);
            extGen.addExtension(Extension.basicConstraints, true, bc);
            extGen.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            extGen.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            extGen.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyAgreement));
        }
        tbsGen.setExtensions(extGen.generate());

        TBSCertificate tbsCert = tbsGen.generateTBSCertificate();
        byte[] tbsBytes = tbsCert.getEncoded(ASN1Encoding.DER);
        byte[] sigBytes = CryptoAsym.ecdsaSign(issuerPriv, tbsBytes, "SHA256withECDSA");

        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(tbsCert);
        v.add(new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256));
        v.add(new DERBitString(sigBytes));

        byte[] derCert = new DERSequence(v).getEncoded(ASN1Encoding.DER);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(derCert));
    }
}
