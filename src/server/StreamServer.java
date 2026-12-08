package server;

import common.AuthCredentials.AuthenticationProofCredential;
import common.AuthCredentials.VerifiedTokenClaims;
import common.CipherSuite;
import common.CryptoAsym;
import common.CryptoEngine;
import common.CryptoEngine.SessionKeyMaterial;
import common.HandshakePayloads;
import common.HandshakePayloads.*;
import common.ProtocolHeader;
import common.ProtocolMessage;
import pki.CertValidator;
import pki.PkiSetup;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/**
 * 3S+ Secure Origin Stream Server (WA2 MS4, MS5, MS7, MS8).
 *
 * Implements:
 * - Validation of Authentication-Proof Credentials (JWT ES256 + AS X.509v3 cert chain)
 * - Mutual peer authentication with Proxy (X.509v3 cert chain + ECDSA)
 * - TLS 1.3-inspired ciphersuite negotiation with policy enforcement & anti-downgrade transcriptHash
 * - Authenticated Ephemeral ECDH (secp256r1) + HKDF key derivation (Perfect Forward Secrecy)
 * - Authenticated key confirmation (Type 3 ClientFinished)
 * - Per-block AEAD streaming (Type 4), mid-stream epoch key ratcheting (Type 6 REKEY),
 *   and authenticated anti-truncation termination (Type 5 END)
 * - Per-IP rate limiting & nonce replay cache (DoS & replay protection)
 *
 * Usage: java -cp "bin;lib/*" server.StreamServer [port=8081] [mediaDir=media] [pkiDir=pki] [policySuites]
 */
public class StreamServer implements Closeable {

    public static final int DEFAULT_PORT = 8081;
    static final int BLOCK_SIZE = 4096;
    static final int REKEY_INTERVAL_BLOCKS = 256;
    private static final int SOCKET_TIMEOUT_MS = 15_000;
    private static final int RATE_LIMIT_MAX_REQ = 240;
    private static final long RATE_LIMIT_WINDOW_MS = 60_000L;

    private final int port;
    private final Path mediaRoot;
    private final List<CipherSuite> policySuites;
    private final X509Certificate trustedRoot;
    private final List<X509Certificate> serverCertChain;
    private final PrivateKey serverPrivateKey;

    private final ConcurrentHashMap<String, Long> seenProxyNonces = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Deque<Long>> ipRateBuckets = new ConcurrentHashMap<>();
    private final ExecutorService pool = Executors.newCachedThreadPool();

    private ServerSocket serverSocket;
    private volatile boolean running;

    public StreamServer(int port, Path mediaRoot, Path pkiDir, List<CipherSuite> policySuites)
            throws IOException, GeneralSecurityException {
        CryptoAsym.ensureProvider();
        this.port = port;
        this.mediaRoot = mediaRoot.toAbsolutePath().normalize();
        this.policySuites = (policySuites != null && !policySuites.isEmpty())
                ? List.copyOf(policySuites)
                : CipherSuite.defaultOrderedList();
        PkiSetup.bootstrapDefaultPki(pkiDir, false);
        this.trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        this.serverCertChain = CertValidator.loadCertChain(pkiDir.resolve("ss-chain.pem"));
        this.serverPrivateKey = CryptoAsym.loadPrivateKey(pkiDir.resolve("ss.key"));
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        Path root = Paths.get(args.length > 1 ? args[1] : "media");
        Path pkiDir = Paths.get(args.length > 2 ? args[2] : "pki");
        List<CipherSuite> policy = args.length > 3
                ? CipherSuite.parsePolicyList(args[3])
                : CipherSuite.defaultOrderedList();

        try (StreamServer ss = new StreamServer(port, root, pkiDir, policy)) {
            ss.bind();
            System.out.println("==================================================================");
            System.out.println("3S+ Secure Stream Server listening on port " + ss.getBoundPort());
            System.out.println("Media Directory : " + root.toAbsolutePath().normalize());
            System.out.println("PKI Directory   : " + pkiDir.toAbsolutePath());
            System.out.println("Policy Suites   : " + CipherSuite.toWireNames(policy));
            System.out.println("==================================================================");
            ss.serveLoop();
        }
    }

    public synchronized int bind() throws IOException {
        if (serverSocket == null) {
            serverSocket = new ServerSocket(port);
        }
        running = true;
        return serverSocket.getLocalPort();
    }

    public int getBoundPort() {
        return serverSocket != null ? serverSocket.getLocalPort() : port;
    }

    public void startAsync() throws IOException {
        bind();
        Thread t = new Thread(this::serveLoop, "StreamServer-Accept");
        t.setDaemon(true);
        t.start();
    }

    public void serveLoop() {
        while (running && serverSocket != null && !serverSocket.isClosed()) {
            try {
                Socket client = serverSocket.accept();
                String ip = client.getInetAddress().getHostAddress();
                if (!allowIpRequest(ip)) {
                    try (client) {
                        sendErrorAlert(client.getOutputStream(), "Rate limit exceeded (DoS protection)");
                    } catch (IOException ignored) {}
                    continue;
                }
                client.setSoTimeout(SOCKET_TIMEOUT_MS);
                pool.submit(() -> handleSecureSession(client));
            } catch (IOException e) {
                if (running) {
                    System.err.println("[StreamServer] Accept error: " + e.getMessage());
                }
            }
        }
    }

    @Override
    public void close() throws IOException {
        running = false;
        if (serverSocket != null && !serverSocket.isClosed()) {
            serverSocket.close();
        }
        pool.shutdownNow();
    }

    private boolean allowIpRequest(String ip) {
        long now = System.currentTimeMillis();
        Deque<Long> q = ipRateBuckets.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (q) {
            while (!q.isEmpty() && now - q.peekFirst() > RATE_LIMIT_WINDOW_MS) {
                q.pollFirst();
            }
            if (q.size() >= RATE_LIMIT_MAX_REQ) {
                return false;
            }
            q.addLast(now);
            return true;
        }
    }

    private void registerProxyNonceOnce(String nonceB64) {
        long now = Instant.now().getEpochSecond();
        if (seenProxyNonces.size() > 10_000) {
            seenProxyNonces.entrySet().removeIf(e -> e.getValue() < now);
        }
        if (seenProxyNonces.putIfAbsent(nonceB64, now + 300L) != null) {
            throw new SecurityException("Replay detected: proxyNonce already used");
        }
    }

    private void handleSecureSession(Socket socket) {
        try (socket) {
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());
            try {

            // =========================================================================
            // 1. RECEIVE TYPE 1: CLIENT_HELLO
            // =========================================================================
            ProtocolMessage msg1 = ProtocolMessage.readFrom(in);
            if (msg1.getType() != ProtocolHeader.TYPE_1_CLIENT_HELLO) {
                sendErrorAlert(out, "Expected Type 1 ClientHello, received Type " + msg1.getType());
                return;
            }
            byte[] rawClientHello = msg1.getPayload();
            ClientHello ch = ClientHello.decode(rawClientHello);

            // 1a. Verify Proxy X.509v3 cert chain & Proxy ECDSA signature over ClientHello
            List<X509Certificate> proxyChain = CertValidator.decodeChainFromPemList(ch.proxyCertChainPem());
            X509Certificate proxyLeaf = CertValidator.verifyChain(proxyChain, trustedRoot, "3S-Proxy");
            if (!CryptoAsym.ecdsaVerifyB64(proxyLeaf.getPublicKey(), ch.canonicalBytesForSignature(), ch.proxySignatureB64())) {
                sendErrorAlert(out, "Invalid Proxy ECDSA signature on ClientHello");
                return;
            }

            // 1b. Check Proxy nonce freshness & replay protection
            byte[] proxyNonce = Base64.getDecoder().decode(ch.proxyNonceB64());
            if (proxyNonce.length < 16) {
                sendErrorAlert(out, "ClientHello proxyNonce too short");
                return;
            }
            registerProxyNonceOnce(ch.proxyNonceB64());

            // 1c. Validate Authentication-Proof Credential (JWT ES256 + AS cert chain + audience + expiry + proxy binding)
            AuthenticationProofCredential apc = AuthenticationProofCredential.fromJson(ch.authProofJson());
            VerifiedTokenClaims claims = apc.verify(trustedRoot, "3S-StreamServer", null);
            String actualProxyPubB64 = CryptoAsym.encodePublicKeyB64(proxyLeaf.getPublicKey());
            if (!actualProxyPubB64.equals(claims.proxyPubKeyB64())) {
                sendErrorAlert(out, "Token proxyPubKey binding mismatch");
                return;
            }

            // 1d. Negotiate Ciphersuite against server policy
            CipherSuite selected = CipherSuite.negotiate(ch.proposedCiphersuites(), policySuites);
            if (selected == null) {
                String reason = "No acceptable ciphersuite in proposal " + ch.proposedCiphersuites()
                        + "; server policy allows " + CipherSuite.toWireNames(policySuites);
                System.err.println("[StreamServer] Policy rejection: " + reason);
                ServerHello rej = ServerHello.createRejected(reason, proxyNonce, rawClientHello, serverCertChain, serverPrivateKey);
                new ProtocolMessage(ProtocolHeader.TYPE_2_SERVER_HELLO, rej.encode()).writeTo(out);
                return;
            }

            // =========================================================================
            // 2. SEND TYPE 2: SERVER_HELLO & DERIVE EPHEMERAL ECDH + HKDF KEYS
            // =========================================================================
            byte[] sessionId = Base64.getDecoder().decode(ch.sessionIdB64());
            byte[] serverNonce = CryptoAsym.randomBytes(32);
            KeyPair serverDhKp = CryptoEngine.generateEphemeralECDHKeyPair();

            ServerHello sh = ServerHello.createAccepted(
                    selected,
                    serverDhKp.getPublic(),
                    proxyNonce,
                    serverNonce,
                    rawClientHello,
                    serverCertChain,
                    serverPrivateKey
            );
            new ProtocolMessage(ProtocolHeader.TYPE_2_SERVER_HELLO, sh.encode()).writeTo(out);

            PublicKey proxyEcdhPub = CryptoEngine.decodeECPublicKey(Base64.getDecoder().decode(ch.proxyEcdhPubB64()));
            byte[] transcriptHash = Base64.getDecoder().decode(sh.transcriptHashB64());

            SessionKeyMaterial keys = CryptoEngine.deriveSessionKeyMaterial(
                    selected,
                    sessionId,
                    serverDhKp.getPrivate(),
                    proxyEcdhPub,
                    proxyNonce,
                    serverNonce,
                    transcriptHash
            );
            // Drop ephemeral private key reference immediately after key derivation (PFS)
            serverDhKp = null;

            System.out.printf("[StreamServer] Handshake Type 2 OK: user='%s', suite=%s (%s), proxy='%s'%n",
                    claims.subject(), selected.getWireName(), selected.hexCode(), claims.proxyId());

            // =========================================================================
            // 3. RECEIVE TYPE 3: CLIENT_FINISHED (Key Confirmation + Media Request)
            // =========================================================================
            ProtocolMessage msg3 = ProtocolMessage.readFrom(in);
            if (msg3.getType() == ProtocolHeader.TYPE_255_ERROR) {
                System.err.println("[StreamServer] Proxy aborted handshake: "
                        + ErrorAlert.decode(msg3.getPayload()).errorMessage());
                return;
            }
            if (msg3.getType() != ProtocolHeader.TYPE_3_CLIENT_FINISHED) {
                sendErrorAlert(out, "Expected Type 3 ClientFinished, received Type " + msg3.getType());
                return;
            }

            ClientFinished cf = ClientFinished.decode(msg3.getPayload());
            String mediaRequest = cf.decryptAndVerify(keys, serverNonce, transcriptHash);

            // Parse requested filename & optional HTTP Range
            String fileName = mediaRequest;
            String rangeHeader = null;
            int nl = mediaRequest.indexOf('\n');
            if (nl >= 0) {
                fileName = mediaRequest.substring(0, nl).trim();
                String extra = mediaRequest.substring(nl + 1).trim();
                if (extra.toLowerCase(Locale.ROOT).startsWith("range:")) {
                    rangeHeader = extra.substring("range:".length()).trim();
                }
            }

            Path file = mediaRoot.resolve(fileName).normalize();
            if (!file.startsWith(mediaRoot) || !Files.isRegularFile(file)) {
                sendErrorAlert(out, "Media file not found: " + fileName);
                return;
            }

            // =========================================================================
            // 4. STREAM ENCRYPTED MEDIA (Type 4), REKEY (Type 6), END (Type 5)
            // =========================================================================
            serveEncryptedFile(out, file, rangeHeader, keys);

            } catch (IOException e) {
                // Browser/Proxy disconnected mid-stream (normal on video seek/close)
            } catch (Exception e) {
                System.err.println("[StreamServer] Session rejected/error: " + e.getMessage());
                sendErrorAlert(out, e.getMessage() != null ? e.getMessage() : "Security error");
            }
        } catch (IOException ignored) {
        }
    }

    private void serveEncryptedFile(OutputStream out, Path file, String rangeHeader, SessionKeyMaterial initialKeys)
            throws Exception {
        SessionKeyMaterial keys = initialKeys;
        long totalFileSize = Files.size(file);
        long start = 0;
        long end = totalFileSize - 1;
        boolean partial = false;

        long seqNum = 1L;
        if (rangeHeader != null && rangeHeader.startsWith("bytes=") && !rangeHeader.contains(",")) {
            try {
                String[] p = rangeHeader.substring(6).trim().split("-", -1);
                long s;
                long e = end;
                if (p[0].isEmpty()) {
                    s = Math.max(0, totalFileSize - Long.parseLong(p[1]));
                } else {
                    s = Long.parseLong(p[0]);
                    if (p.length > 1 && !p[1].isEmpty()) {
                        e = Math.min(Long.parseLong(p[1]), totalFileSize - 1);
                    }
                }
                if (s > e || s >= totalFileSize) {
                    byte[] hdr416 = buildHttpHeaders(416, "Range Not Satisfiable", 0, null,
                            "Content-Range: bytes */" + totalFileSize + "\r\nX-3S-Original-File-Size: " + totalFileSize + "\r\n");
                    sendMediaBlock(out, keys, seqNum++, hdr416);
                    sendEndBlock(out, keys, seqNum, totalFileSize);
                    return;
                }
                start = s;
                end = e;
                partial = true;
            } catch (NumberFormatException | ArrayIndexOutOfBoundsException ignored) {}
        }

        long length = end - start + 1;
        String extraHeaders = "Accept-Ranges: bytes\r\n"
                + "X-3S-Original-File-Size: " + totalFileSize + "\r\n"
                + (partial ? "Content-Range: bytes " + start + "-" + end + "/" + totalFileSize + "\r\n" : "");
        byte[] httpHeaderBlock = buildHttpHeaders(
                partial ? 206 : 200,
                partial ? "Partial Content" : "OK",
                length,
                "video/mp4",
                extraHeaders
        );

        // First Type 4 block carries encrypted HTTP headers
        sendMediaBlock(out, keys, seqNum++, httpHeaderBlock);

        int blocksSent = 0;
        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            raf.seek(start);
            byte[] buffer = new byte[BLOCK_SIZE];
            long remaining = length;
            while (remaining > 0) {
                int n = raf.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if (n < 0) break;
                byte[] chunk = (n == buffer.length) ? buffer : Arrays.copyOf(buffer, n);
                sendMediaBlock(out, keys, seqNum++, chunk);
                remaining -= n;
                blocksSent++;

                // Mid-stream epoch key ratcheting every REKEY_INTERVAL_BLOCKS (MS8)
                if (remaining > 0 && (blocksSent % REKEY_INTERVAL_BLOCKS == 0)) {
                    byte[] rekeyNonce = CryptoAsym.randomBytes(32);
                    RekeyBlock rk = RekeyBlock.createEncrypted(keys, seqNum++, rekeyNonce);
                    new ProtocolMessage(ProtocolHeader.TYPE_6_REKEY, rk.encode()).writeTo(out);
                    keys = CryptoEngine.ratchetEpoch(keys, rekeyNonce);
                }
            }
        }

        sendEndBlock(out, keys, seqNum, totalFileSize);
        System.out.printf("[StreamServer] Streamed '%s' (%d blocks, epoch=%d, origSize=%d bytes)%n",
                file.getFileName(), blocksSent, keys.getEpoch(), totalFileSize);
    }

    private static void sendMediaBlock(OutputStream out, SessionKeyMaterial keys, long seqNum, byte[] plain)
            throws Exception {
        MediaBlock mb = MediaBlock.createEncrypted(keys, seqNum, plain);
        new ProtocolMessage(ProtocolHeader.TYPE_4_MEDIA_BLOCK, mb.encode()).writeTo(out);
    }

    private static void sendEndBlock(OutputStream out, SessionKeyMaterial keys, long seqF, long totalFileSize)
            throws Exception {
        String rnd = HexFormat.of().formatHex(CryptoAsym.randomBytes(16));
        EndBlock eb = EndBlock.createEncrypted(keys, seqF, totalFileSize, rnd);
        new ProtocolMessage(ProtocolHeader.TYPE_5_END_BLOCK, eb.encode()).writeTo(out);
    }

    private static void sendErrorAlert(OutputStream out, String message) {
        try {
            byte[] payload = new ErrorAlert(message).encode();
            new ProtocolMessage(ProtocolHeader.TYPE_255_ERROR, payload).writeTo(out);
        } catch (IOException ignored) {}
    }

    private static byte[] buildHttpHeaders(int code, String reason, long contentLength,
                                           String contentType, String extraHeaders) {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n");
        if (contentType != null) sb.append("Content-Type: ").append(contentType).append("\r\n");
        sb.append("Content-Length: ").append(contentLength).append("\r\n");
        sb.append("Connection: close\r\n");
        if (extraHeaders != null) sb.append(extraHeaders);
        sb.append("\r\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }
}
