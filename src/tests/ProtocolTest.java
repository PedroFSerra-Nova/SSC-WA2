package tests;

import auth.AuthServer;
import auth.MgmtClient;
import crypto.CipherSuite;
import crypto.CryptoAsym;
import crypto.CryptoEngine;
import pki.CertValidator;
import pki.PkiSetup;
import protocol.AuthCredentials;
import protocol.AuthCredentials.AuthenticationProofCredential;
import protocol.AuthCredentials.ClaimingCredential;
import protocol.HandshakePayloads.*;
import protocol.ProtocolHeader;
import protocol.ProtocolMessage;
import proxy.ProxyAuthenticator;
import proxy.ProxySocketServer;
import proxy.ProxySocketServer.StreamMetrics;
import server.StreamServer;
import util.MiniJson;

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;

/**
 * Automated Verification, Security Attack & Benchmark Suite for 3S+ (WA2 MS1-MS8).
 *
 * Usage:
 *   java -cp "bin;lib/*" -ea tests.ProtocolTest
 *   java -cp "bin;lib/*" tests.ProtocolTest attack [ssHost=127.0.0.1] [ssPort=8081] [asHost=127.0.0.1] [asPort=8443] [pkiDir=pki]
 */
public class ProtocolTest {

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "attack".equalsIgnoreCase(args[0])) {
            String ssHost = args.length > 1 ? args[1] : "127.0.0.1";
            int ssPort = args.length > 2 ? Integer.parseInt(args[2]) : 8081;
            String asHost = args.length > 3 ? args[3] : "127.0.0.1";
            int asPort = args.length > 4 ? Integer.parseInt(args[4]) : 8443;
            Path pkiDir = Paths.get(args.length > 5 ? args[5] : "pki");
            runLiveAttacks(ssHost, ssPort, asHost, asPort, pkiDir);
            return;
        }

        System.out.println("==========================================================================");
        System.out.println("     3S+ SECURE STREAMING (WA2) - AUTOMATED VALIDATION & BENCHMARK        ");
        System.out.println("==========================================================================");

        Path testRoot = Files.createTempDirectory("3s-wa2-test-");
        Path pkiDir = testRoot.resolve("pki");
        Path regPath = testRoot.resolve("data").resolve("users.json");
        Path mediaDir = testRoot.resolve("media");
        Files.createDirectories(mediaDir);

        // Copy media/sample.mp4 if present, plus create a 1.5 MiB test file to exercise Type 6 REKEY (>256 blocks)
        Path repoSample = Paths.get("media", "sample.mp4");
        if (Files.exists(repoSample)) {
            Files.copy(repoSample, mediaDir.resolve("sample.mp4"), StandardCopyOption.REPLACE_EXISTING);
        } else {
            byte[] synthetic = CryptoAsym.randomBytes(200_000);
            Files.write(mediaDir.resolve("sample.mp4"), synthetic);
        }
        byte[] benchData = new byte[1_572_864]; // 1.5 MiB (384 blocks of 4096 B -> triggers REKEY)
        new SecureRandom().nextBytes(benchData);
        Files.write(mediaDir.resolve("bench_1_5mb.mp4"), benchData);

        PkiSetup.bootstrapDefaultPki(pkiDir, true);

        try (AuthServer authServer = new AuthServer(0, pkiDir, regPath)) {
            int asPort = authServer.bind();
            authServer.startAsync();

            try (StreamServer streamServer = new StreamServer(0, mediaDir, pkiDir, CipherSuite.defaultOrderedList())) {
                int ssPort = streamServer.bind();
                streamServer.startAsync();

                testPkiValidation(pkiDir);
                testMgmtApiMs1("127.0.0.1", asPort, pkiDir);
                testAuthProtocolMs2Ms3("127.0.0.1", asPort, pkiDir);
                testHandshakeCiphersuitesAndAttacksMs4Ms7("127.0.0.1", asPort, ssPort, mediaDir, pkiDir);
                testEndToEndStreamingAndBlockAttacksMs5Ms6Ms8("127.0.0.1", asPort, ssPort, mediaDir, pkiDir);
                runCiphersuiteBenchmarks("127.0.0.1", asPort, ssPort, mediaDir, pkiDir);
            }
        } finally {
            deleteDirQuietly(testRoot);
        }

        System.out.println("==========================================================================");
        System.out.println("       ALL WA2 FUNCTIONAL, SECURITY & BENCHMARK TESTS PASSED!             ");
        System.out.println("==========================================================================");
    }

    // =========================================================================
    // [1] PKI & X.509v3 Certificate Chain Tests
    // =========================================================================
    private static void testPkiValidation(Path pkiDir) throws Exception {
        System.out.print("[1/6] PKI X.509v3 3-Tier Chain & Rogue CA Rejection ................. ");
        X509Certificate root = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        List<X509Certificate> ssChain = CertValidator.loadCertChain(pkiDir.resolve("ss-chain.pem"));
        X509Certificate leaf = CertValidator.verifyChain(ssChain, root, "3S-StreamServer");
        assert leaf != null;

        // Wrong CN check
        assertThrows(GeneralSecurityException.class, () ->
                CertValidator.verifyChain(ssChain, root, "3S-AuthServer"));

        // Rogue untrusted Root CA check
        KeyPair rogueKp = CryptoAsym.generateEcKeyPair();
        X509Certificate rogueRoot = PkiSetup.generateV3Cert(
                "CN=Rogue-CA", "CN=Rogue-CA", rogueKp.getPublic(), rogueKp.getPrivate(), true, 1, 30);
        assertThrows(GeneralSecurityException.class, () ->
                CertValidator.verifyChain(ssChain, rogueRoot, "3S-StreamServer"));

        System.out.println("OK!");
    }

    // =========================================================================
    // [2] MS1: Secure Management API (Register / Modify / Get / Delete)
    // =========================================================================
    private static void testMgmtApiMs1(String host, int asPort, Path pkiDir) throws Exception {
        System.out.print("[2/6] MS1 MGMT API (Register, Modify, Delete, Replay/Sig Reject) ..... ");
        MgmtClient mgmt = new MgmtClient(host, asPort, pkiDir);

        // Register user
        mgmt.registerNewUser("bob@fct.unl.pt", "SecretBob#123", List.of("bob", "bobby"),
                Map.of("role", "subscriber", "country", "PT"), 3);

        // Get user
        Map<String, Object> getResp = mgmt.sendMgmtRequest("GET", Map.of("primaryId", "bob@fct.unl.pt"));
        assert MiniJson.getBoolean(getResp, "ok");
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) getResp.get("data");
        assert "ACTIVE".equals(MiniJson.getString(data, "accountStatus"));

        // Modify attributes & password
        Map<String, Object> modResp = mgmt.sendMgmtRequest("MODIFY", Map.of(
                "primaryId", "bob@fct.unl.pt",
                "attributes", Map.of("role", "vip", "country", "PT"),
                "password", "NewSecretBob#456"
        ));
        assert MiniJson.getBoolean(modResp, "ok");

        // Tampered / invalid signature MGMT envelope must fail
        try (Socket s = new Socket(host, asPort)) {
            Map<String, Object> badEnv = new LinkedHashMap<>();
            badEnv.put("op", "DELETE");
            badEnv.put("nonce", Base64.getEncoder().encodeToString(CryptoAsym.randomBytes(24)));
            badEnv.put("timestamp", Instant.now().getEpochSecond());
            badEnv.put("encryptedBody", Base64.getEncoder().encodeToString("junk".getBytes()));
            badEnv.put("callerCertChain", CertValidator.encodeChainToPemList(
                    CertValidator.loadCertChain(pkiDir.resolve("admin-chain.pem"))));
            badEnv.put("signature", Base64.getEncoder().encodeToString(new byte[64]));
            new ProtocolMessage(ProtocolHeader.TYPE_10_MGMT_REQ,
                    MiniJson.toJson(badEnv).getBytes(StandardCharsets.UTF_8)).writeTo(s.getOutputStream());
            ProtocolMessage resp = ProtocolMessage.readFrom(s.getInputStream());
            Map<String, Object> m = MiniJson.parseObject(new String(resp.getPayload(), StandardCharsets.UTF_8));
            assert !MiniJson.getBoolean(m, "ok");
        }

        // Delete user
        Map<String, Object> delResp = mgmt.sendMgmtRequest("DELETE", Map.of("primaryId", "bob@fct.unl.pt"));
        assert MiniJson.getBoolean(delResp, "ok");
        Map<String, Object> getAfterDel = mgmt.sendMgmtRequest("GET", Map.of("primaryId", "bob@fct.unl.pt"));
        assert !MiniJson.getBoolean(getAfterDel, "ok");

        System.out.println("OK!");
    }

    // =========================================================================
    // [3] MS2 & MS3: Two-Message Auth Protocol, Lockout, Replay & Validity Bounds
    // =========================================================================
    private static void testAuthProtocolMs2Ms3(String host, int asPort, Path pkiDir) throws Exception {
        System.out.print("[3/6] MS2/MS3 2-Msg Auth, Lockout, Bad Sig, Replay, 30-150s Bounds ... ");
        MgmtClient mgmt = new MgmtClient(host, asPort, pkiDir);
        KeyPair aliceKp = mgmt.registerNewUser("alice@fct.unl.pt", "AlicePass!2026",
                List.of("alice"), Map.of("role", "viewer", "tier", "hd"), 3);

        ProxyAuthenticator auth = new ProxyAuthenticator(host, asPort, pkiDir, "3S-Proxy-Test");
        auth.configureUser("alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                "AlicePass!2026".toCharArray(), aliceKp.getPublic(), aliceKp.getPrivate());

        // Valid 2-message authentication
        AuthenticationProofCredential apc = auth.authenticate(90L);
        assert apc != null && apc.jwt() != null;

        X509Certificate trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        List<X509Certificate> asChain = CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"));
        PublicKey asPub = CertValidator.verifyChain(asChain, trustedRoot, "3S-AuthServer").getPublicKey();

        // Validity interval < 30s or > 150s must be rejected
        byte[] nShort = CryptoAsym.randomBytes(32);
        ClaimingCredential tooShort = ClaimingCredential.createAndSign(
                "alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                nShort, "AlicePass!2026".toCharArray(), 15L,
                "3S-Proxy-Test", AuthCredentials.DEFAULT_AUDIENCE, asPub,
                aliceKp.getPublic(), aliceKp.getPrivate(), auth.getProxyCertChain(), auth.getProxyPrivateKey());
        assertThrows(SecurityException.class, () -> auth.sendClaimToAs(tooShort, nShort));

        byte[] nLong = CryptoAsym.randomBytes(32);
        ClaimingCredential tooLong = ClaimingCredential.createAndSign(
                "alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                nLong, "AlicePass!2026".toCharArray(), 300L,
                "3S-Proxy-Test", AuthCredentials.DEFAULT_AUDIENCE, asPub,
                aliceKp.getPublic(), aliceKp.getPrivate(), auth.getProxyCertChain(), auth.getProxyPrivateKey());
        assertThrows(SecurityException.class, () -> auth.sendClaimToAs(tooLong, nLong));

        // Replay of ClaimingCredential (same challengeNonce) must be rejected
        byte[] nReplay = CryptoAsym.randomBytes(32);
        ClaimingCredential validOnce = ClaimingCredential.createAndSign(
                "alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                nReplay, "AlicePass!2026".toCharArray(), 60L,
                "3S-Proxy-Test", AuthCredentials.DEFAULT_AUDIENCE, asPub,
                aliceKp.getPublic(), aliceKp.getPrivate(), auth.getProxyCertChain(), auth.getProxyPrivateKey());
        auth.sendClaimToAs(validOnce, nReplay); // succeeds once
        assertThrows(SecurityException.class, () -> auth.sendClaimToAs(validOnce, nReplay)); // replay rejected

        // Tampered attribute without re-signing must fail (and counts as failed attempt 1)
        byte[] nTamper = CryptoAsym.randomBytes(32);
        ClaimingCredential baseClaim = ClaimingCredential.createAndSign(
                "alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                nTamper, "AlicePass!2026".toCharArray(), 60L,
                "3S-Proxy-Test", AuthCredentials.DEFAULT_AUDIENCE, asPub,
                aliceKp.getPublic(), aliceKp.getPrivate(), auth.getProxyCertChain(), auth.getProxyPrivateKey());
        ClaimingCredential tamperedClaim = new ClaimingCredential(
                baseClaim.primaryId(), baseClaim.secondaryIds(), Map.of("role", "admin"),
                baseClaim.challengeNonceB64(), baseClaim.encryptedPasswordProofB64(),
                baseClaim.validityStart(), baseClaim.validityEnd(),
                baseClaim.proxyId(), baseClaim.targetAudience(),
                baseClaim.userPublicKeyB64(), baseClaim.userSignatureB64(),
                baseClaim.proxyCertChainPem(), baseClaim.proxySignatureB64()
        );
        assertThrows(SecurityException.class, () -> auth.sendClaimToAs(tamperedClaim, nTamper));

        // Invalid User ECDSA signature (wrong user private key) -> rejected & counts as failed attempt 1
        KeyPair wrongUserKp = CryptoAsym.generateEcKeyPair();
        auth.configureUser("alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                "AlicePass!2026".toCharArray(), aliceKp.getPublic(), wrongUserKp.getPrivate());
        assertThrows(SecurityException.class, () -> auth.authenticate(60L)); // attempt 1

        // Failed attempts 2 and 3 (wrong password) -> account becomes BLOCKED at threshold=3
        auth.configureUser("alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                "WrongPass1".toCharArray(), aliceKp.getPublic(), aliceKp.getPrivate());
        assertThrows(SecurityException.class, () -> auth.authenticate(60L)); // attempt 2
        assertThrows(SecurityException.class, () -> auth.authenticate(60L)); // attempt 3 -> BLOCKED

        // Even with the CORRECT password, blocked account is rejected!
        auth.configureUser("alice@fct.unl.pt", List.of("alice"), Map.of("role", "viewer"),
                "AlicePass!2026".toCharArray(), aliceKp.getPublic(), aliceKp.getPrivate());
        assertThrows(SecurityException.class, () -> auth.authenticate(60L));

        // Unblock via MGMT API -> login succeeds again
        mgmt.sendMgmtRequest("MODIFY", Map.of("primaryId", "alice@fct.unl.pt", "accountStatus", "ACTIVE"));
        AuthenticationProofCredential recovered = auth.authenticate(90L);
        assert recovered != null;

        System.out.println("OK!");
    }

    // =========================================================================
    // [4] MS4 & MS7: Handshake, 3 Ciphersuites, Downgrade MitM, ECDH MitM, Token Forgery
    // =========================================================================
    private static void testHandshakeCiphersuitesAndAttacksMs4Ms7(
            String host, int asPort, int ssPort, Path mediaDir, Path pkiDir) throws Exception {
        System.out.print("[4/6] MS4/MS7 3 Ciphersuites, Token Checks, Downgrade & ECDH MitM ..... ");
        ProxyAuthenticator auth = new ProxyAuthenticator(host, asPort, pkiDir, "3S-Proxy-01");
        auth.configureUserFromPki(pkiDir, "alice@fct.unl.pt", List.of("alice"),
                Map.of("role", "viewer"), "AlicePass!2026".toCharArray());
        AuthenticationProofCredential validApc = auth.authenticate(90L);

        // 4a. Test policy rejection when StreamServer disables proposed suite
        try (StreamServer strictServer = new StreamServer(0, mediaDir, pkiDir,
                List.of(CipherSuite.TLS_AES_256_GCM_SHA384))) {
            int strictPort = strictServer.bind();
            strictServer.startAsync();
            ProxySocketServer only128Proxy = new ProxySocketServer(
                    0, host, strictPort, host, asPort, pkiDir, List.of(CipherSuite.TLS_AES_128_GCM_SHA256));
            only128Proxy.getAuthenticator().configureUserFromPki(pkiDir, "alice@fct.unl.pt",
                    List.of("alice"), Map.of("role", "viewer"), "AlicePass!2026".toCharArray());
            assertThrows(SecurityException.class, () ->
                    only128Proxy.streamFromOrigin(new ByteArrayOutputStream(), "sample.mp4", null, 60L, true));
        }

        // 4b. Test forged JWT rejection by StreamServer
        String[] jwtParts = validApc.jwt().split("\\.");
        AuthenticationProofCredential forgedApc = new AuthenticationProofCredential(
                jwtParts[0] + "." + jwtParts[1] + "." + CryptoAsym.b64UrlEncode(new byte[64]),
                validApc.asCertChainPem()
        );
        try (Socket s = new Socket(host, ssPort)) {
            KeyPair dh = CryptoEngine.generateEphemeralECDHKeyPair();
            ClientHello ch = ClientHello.createAndSign(
                    CryptoAsym.randomBytes(16), forgedApc, CipherSuite.defaultOrderedList(),
                    dh.getPublic(), CryptoAsym.randomBytes(32),
                    auth.getProxyCertChain(), auth.getProxyPrivateKey());
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, ch.encode()).writeTo(s.getOutputStream());
            ProtocolMessage resp = ProtocolMessage.readFrom(s.getInputStream());
            assert resp.getType() == ProtocolHeader.TYPE_255_ERROR;
        }

        // 4c. Test expired token rejection by StreamServer
        X509Certificate trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        List<X509Certificate> asChain = CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"));
        PrivateKey asPriv = CryptoAsym.loadPrivateKey(pkiDir.resolve("as.key"));
        long oldStart = Instant.now().getEpochSecond() - 120L;
        AuthenticationProofCredential expiredApc = AuthenticationProofCredential.issue(
                "alice@fct.unl.pt", "3S-Proxy-01",
                auth.getProxyCertChain().get(0).getPublicKey(),
                AuthCredentials.DEFAULT_AUDIENCE, oldStart, oldStart + 60L,
                CryptoAsym.randomBytes(32), Map.of("role", "viewer"), asChain, asPriv);
        try (Socket s = new Socket(host, ssPort)) {
            KeyPair dh = CryptoEngine.generateEphemeralECDHKeyPair();
            ClientHello ch = ClientHello.createAndSign(
                    CryptoAsym.randomBytes(16), expiredApc, CipherSuite.defaultOrderedList(),
                    dh.getPublic(), CryptoAsym.randomBytes(32),
                    auth.getProxyCertChain(), auth.getProxyPrivateKey());
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, ch.encode()).writeTo(s.getOutputStream());
            ProtocolMessage resp = ProtocolMessage.readFrom(s.getInputStream());
            assert resp.getType() == ProtocolHeader.TYPE_255_ERROR;
        }

        // 4d. Test ClientHello replay attack (same proxyNonce) -> rejected
        byte[] reusedNonce = CryptoAsym.randomBytes(32);
        KeyPair dh1 = CryptoEngine.generateEphemeralECDHKeyPair();
        ClientHello chOnce = ClientHello.createAndSign(
                CryptoAsym.randomBytes(16), validApc, CipherSuite.defaultOrderedList(),
                dh1.getPublic(), reusedNonce, auth.getProxyCertChain(), auth.getProxyPrivateKey());
        try (Socket s1 = new Socket(host, ssPort)) {
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, chOnce.encode()).writeTo(s1.getOutputStream());
            ProtocolMessage r1 = ProtocolMessage.readFrom(s1.getInputStream());
            assert r1.getType() == ProtocolHeader.TYPE_2_SERVER_HELLO;
        }
        try (Socket s2 = new Socket(host, ssPort)) {
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, chOnce.encode()).writeTo(s2.getOutputStream());
            ProtocolMessage r2 = ProtocolMessage.readFrom(s2.getInputStream());
            assert r2.getType() == ProtocolHeader.TYPE_255_ERROR;
        }

        // 4e. Test MitM Ciphersuite Downgrade & MitM ECDH Key Substitution
        KeyPair dhReal = CryptoEngine.generateEphemeralECDHKeyPair();
        ClientHello realCh = ClientHello.createAndSign(
                CryptoAsym.randomBytes(16), validApc, CipherSuite.defaultOrderedList(),
                dhReal.getPublic(), CryptoAsym.randomBytes(32),
                auth.getProxyCertChain(), auth.getProxyPrivateKey());
        // MitM strips strong suites down to AES-128-GCM only without Proxy's key
        ClientHello downgradedCh = new ClientHello(
                realCh.sessionIdB64(), realCh.authProofJson(),
                List.of("TLS_AES_128_GCM_SHA256"),
                realCh.proxyEcdhPubB64(), realCh.proxyNonceB64(),
                realCh.proxyCertChainPem(), realCh.proxySignatureB64());
        try (Socket s = new Socket(host, ssPort)) {
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, downgradedCh.encode()).writeTo(s.getOutputStream());
            ProtocolMessage r = ProtocolMessage.readFrom(s.getInputStream());
            assert r.getType() == ProtocolHeader.TYPE_255_ERROR;
        }

        // MitM substitutes ephemeral ECDH public key in ClientHello
        KeyPair attackerDh = CryptoEngine.generateEphemeralECDHKeyPair();
        ClientHello mitmDhCh = new ClientHello(
                realCh.sessionIdB64(), realCh.authProofJson(),
                realCh.proposedCiphersuites(),
                CryptoAsym.encodePublicKeyB64(attackerDh.getPublic()), realCh.proxyNonceB64(),
                realCh.proxyCertChainPem(), realCh.proxySignatureB64());
        try (Socket s = new Socket(host, ssPort)) {
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, mitmDhCh.encode()).writeTo(s.getOutputStream());
            ProtocolMessage r = ProtocolMessage.readFrom(s.getInputStream());
            assert r.getType() == ProtocolHeader.TYPE_255_ERROR;
        }

        // Verify CertValidator works for trustedRoot
        assert trustedRoot != null;
        System.out.println("OK!");
    }

    // =========================================================================
    // [5] MS5, MS6 & MS8: End-to-End Streaming (3 Suites + REKEY) & Block Attacks
    // =========================================================================
    private static void testEndToEndStreamingAndBlockAttacksMs5Ms6Ms8(
            String host, int asPort, int ssPort, Path mediaDir, Path pkiDir) throws Exception {
        System.out.print("[5/6] MS5/MS6/MS8 E2E Stream (3 Suites + REKEY) & Block Attacks ...... ");
        byte[] expectedSample = Files.readAllBytes(mediaDir.resolve("sample.mp4"));
        byte[] expectedBench = Files.readAllBytes(mediaDir.resolve("bench_1_5mb.mp4"));

        // Test all 3 ciphersuites end-to-end
        for (CipherSuite suite : List.of(
                CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_AES_256_GCM_SHA384,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256)) {
            ProxySocketServer proxy = new ProxySocketServer(0, host, ssPort, host, asPort, pkiDir, List.of(suite));
            proxy.getAuthenticator().configureUserFromPki(pkiDir, "alice@fct.unl.pt",
                    List.of("alice"), Map.of("role", "viewer"), "AlicePass!2026".toCharArray());

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            StreamMetrics m = proxy.streamFromOrigin(baos, "sample.mp4", null, 90L, true);
            assert m.negotiatedSuite() == suite;
            assert m.totalPlaintextBytes() == expectedSample.length;
            assert m.originalFileSize() == expectedSample.length;
            assert Arrays.equals(expectedSample, baos.toByteArray());
        }

        // Verify mid-stream Type 6 REKEY across 1.5 MiB file (>256 blocks -> finalEpoch >= 1)
        ProxySocketServer rekeyProxy = new ProxySocketServer(
                0, host, ssPort, host, asPort, pkiDir, List.of(CipherSuite.TLS_CHACHA20_POLY1305_SHA256));
        rekeyProxy.getAuthenticator().configureUserFromPki(pkiDir, "alice@fct.unl.pt",
                List.of("alice"), Map.of("role", "viewer"), "AlicePass!2026".toCharArray());
        ByteArrayOutputStream benchOut = new ByteArrayOutputStream();
        StreamMetrics rekeyMetrics = rekeyProxy.streamFromOrigin(benchOut, "bench_1_5mb.mp4", null, 90L, true);
        assert rekeyMetrics.finalEpoch() >= 1 : "Expected at least 1 mid-stream REKEY epoch";
        assert Arrays.equals(expectedBench, benchOut.toByteArray());

        // Unit-level AEAD media block attack verification (tampering, AAD/seqNum mismatch, replay, wrong epoch)
        KeyPair kpA = CryptoEngine.generateEphemeralECDHKeyPair();
        KeyPair kpB = CryptoEngine.generateEphemeralECDHKeyPair();
        byte[] sid = CryptoAsym.randomBytes(16);
        byte[] n1 = CryptoAsym.randomBytes(32);
        byte[] n2 = CryptoAsym.randomBytes(32);
        byte[] ctx = CryptoAsym.sha256("ctx".getBytes(StandardCharsets.UTF_8));
        CryptoEngine.SessionKeyMaterial keys = CryptoEngine.deriveSessionKeyMaterial(
                CipherSuite.TLS_AES_256_GCM_SHA384, sid, kpA.getPrivate(), kpB.getPublic(), n1, n2, ctx);

        MediaBlock b1 = MediaBlock.createEncrypted(keys, 10L, "media-frame-10".getBytes(StandardCharsets.UTF_8));
        // Bit-flip in ciphertext
        byte[] ctTampered = Arrays.copyOf(b1.ciphertextWithTag(), b1.ciphertextWithTag().length);
        ctTampered[0] ^= 0x01;
        MediaBlock badCt = new MediaBlock(b1.epoch(), b1.seqNum(), ctTampered);
        assertThrows(GeneralSecurityException.class, () -> badCt.decrypt(keys));

        // Sequence number / AAD tamper (reordering / replay)
        MediaBlock badSeq = new MediaBlock(b1.epoch(), 11L, b1.ciphertextWithTag());
        assertThrows(GeneralSecurityException.class, () -> badSeq.decrypt(keys));

        // Epoch mismatch after ratcheting (forward/backward isolation)
        CryptoEngine.SessionKeyMaterial ratcheted = CryptoEngine.ratchetEpoch(keys, CryptoAsym.randomBytes(32));
        assertThrows(SecurityException.class, () -> b1.decrypt(ratcheted));

        System.out.println("OK!");
    }

    // =========================================================================
    // [6] Experimental Benchmark Across All 3 Required TLS 1.3 Ciphersuites
    // =========================================================================
    private static void runCiphersuiteBenchmarks(
            String host, int asPort, int ssPort, Path mediaDir, Path pkiDir) throws Exception {
        System.out.println("[6/6] Running Experimental Benchmarks on media/bench_1_5mb.mp4 (1.5 MiB)...");
        System.out.println("----------------------------------------------------------------------------------");
        System.out.printf("%-30s | %6s | %9s | %10s | %10s | %6s%n",
                "Ciphersuite", "Blocks", "Time (s)", "KB/s", "MB/s", "Epoch");
        System.out.println("----------------------------------------------------------------------------------");

        for (CipherSuite suite : List.of(
                CipherSuite.TLS_AES_128_GCM_SHA256,
                CipherSuite.TLS_AES_256_GCM_SHA384,
                CipherSuite.TLS_CHACHA20_POLY1305_SHA256)) {
            ProxySocketServer proxy = new ProxySocketServer(0, host, ssPort, host, asPort, pkiDir, List.of(suite));
            proxy.getAuthenticator().configureUserFromPki(pkiDir, "alice@fct.unl.pt",
                    List.of("alice"), Map.of("role", "viewer"), "AlicePass!2026".toCharArray());
            ByteArrayOutputStream sink = new ByteArrayOutputStream(1_600_000);
            StreamMetrics m = proxy.streamFromOrigin(sink, "bench_1_5mb.mp4", null, 90L, true);
            System.out.printf("%-30s | %6d | %9.4f | %10.2f | %10.2f | %6d%n",
                    suite.getWireName(), m.decryptedBlocksForwarded(), m.elapsedSeconds(),
                    m.throughputKBps(), m.throughputMBps(), m.finalEpoch());
        }
        System.out.println("----------------------------------------------------------------------------------");
    }

    // =========================================================================
    // Live Network Attack Simulator CLI Mode
    // =========================================================================
    private static void runLiveAttacks(String ssHost, int ssPort, String asHost, int asPort, Path pkiDir)
            throws Exception {
        System.out.println("Launching Live Network Attacks against AS (" + asHost + ":" + asPort
                + ") and SS (" + ssHost + ":" + ssPort + ")...");

        // 1. Unsigned / invalid MGMT request against AS
        try (Socket s = new Socket(asHost, asPort)) {
            Map<String, Object> env = new LinkedHashMap<>();
            env.put("op", "DELETE");
            env.put("nonce", Base64.getEncoder().encodeToString(CryptoAsym.randomBytes(24)));
            env.put("timestamp", Instant.now().getEpochSecond());
            env.put("encryptedBody", Base64.getEncoder().encodeToString("fake".getBytes()));
            env.put("callerCertChain", CertValidator.encodeChainToPemList(
                    CertValidator.loadCertChain(pkiDir.resolve("admin-chain.pem"))));
            env.put("signature", Base64.getEncoder().encodeToString(new byte[64]));
            new ProtocolMessage(ProtocolHeader.TYPE_10_MGMT_REQ,
                    MiniJson.toJson(env).getBytes(StandardCharsets.UTF_8)).writeTo(s.getOutputStream());
            ProtocolMessage resp = ProtocolMessage.readFrom(s.getInputStream());
            System.out.println("[Attack 1 - Forged MGMT Sig] Server response: "
                    + new String(resp.getPayload(), StandardCharsets.UTF_8));
        }

        // 2. Malformed/Forged Token ClientHello against StreamServer
        try (Socket s = new Socket(ssHost, ssPort)) {
            List<X509Certificate> proxyChain = CertValidator.loadCertChain(pkiDir.resolve("proxy-chain.pem"));
            PrivateKey proxyPriv = CryptoAsym.loadPrivateKey(pkiDir.resolve("proxy.key"));
            KeyPair dh = CryptoEngine.generateEphemeralECDHKeyPair();
            AuthenticationProofCredential fakeApc = new AuthenticationProofCredential(
                    "aaa.bbb.ccc", CertValidator.encodeChainToPemList(
                    CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"))));
            ClientHello ch = ClientHello.createAndSign(
                    CryptoAsym.randomBytes(16), fakeApc, CipherSuite.defaultOrderedList(),
                    dh.getPublic(), CryptoAsym.randomBytes(32), proxyChain, proxyPriv);
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, ch.encode()).writeTo(s.getOutputStream());
            ProtocolMessage resp = ProtocolMessage.readFrom(s.getInputStream());
            System.out.println("[Attack 2 - Forged JWT Ticket] Server response Type=" + resp.getType()
                    + " -> " + new String(resp.getPayload(), StandardCharsets.UTF_8));
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void assertThrows(Class<? extends Throwable> expected, ThrowingRunnable fn) {
        try {
            fn.run();
        } catch (Throwable t) {
            if (expected.isInstance(t)) {
                return;
            }
            throw new AssertionError("Expected " + expected.getName() + " but caught " + t.getClass().getName(), t);
        }
        throw new AssertionError("Expected " + expected.getName() + " to be thrown, but succeeded");
    }

    private static void deleteDirQuietly(Path dir) {
        try (var walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
