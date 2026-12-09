package proxy;

import crypto.CipherSuite;
import crypto.CryptoAsym;
import crypto.CryptoEngine;
import crypto.CryptoEngine.SessionKeyMaterial;
import pki.CertValidator;
import protocol.AuthCredentials.AuthenticationProofCredential;
import protocol.HandshakePayloads.*;
import protocol.ProtocolHeader;
import protocol.ProtocolMessage;
import util.HttpUtil;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.concurrent.Executors;

/**
 * 3S+ Secure Proxy Server (WA2 MS3, MS5, MS6, MS7, MS8).
 *
 * Bridges a local Web Browser (HTTP/1.1) to the 3S+ Authentication Server and Secure Stream Server:
 *  - Authenticates users via ProxyAuthenticator (strict 2-message protocol -> JWT APC)
 *  - Performs 3-step authenticated ECDH handshake with StreamServer (Type 1, Type 2, Type 3)
 *  - Enforces anti-downgrade transcriptHash & nonceBinding verification
 *  - Decrypts Type 4 AEAD blocks, validates monotonic seqNum, processes Type 6 REKEY epochs,
 *    and verifies Type 5 END block anti-truncation
 *  - Prints all WA2 Section 4 metrics after each movie stream
 *
 * Usage:
 *   java -cp "bin;lib/*" proxy.ProxySocketServer [port=8080] [originHost=localhost] [originPort=8081]
 *        [authHost=localhost] [authPort=8443] [pkiDir=pki] [userEmail] [userPassword] [username] [attrsCsv] [suitesCsv]
 */
public class ProxySocketServer {

    public static final int DEFAULT_PORT = 8080;
    public static final long DEFAULT_TOKEN_VALIDITY_SEC = 120L;

    public record StreamMetrics(
            String mediaName,
            String authenticatedUser,
            CipherSuite negotiatedSuite,
            int finalEpoch,
            int encryptedBlocksReceived,
            int decryptedBlocksForwarded,
            long totalPlaintextBytes,
            long originalFileSize,
            long totalEncryptedWireBytes,
            double elapsedSeconds,
            double throughputKBps,
            double throughputMBps
    ) {}

    private final int port;
    private final String originHost;
    private final int originPort;
    private final Path pkiDir;
    private final ProxyAuthenticator authenticator;
    private final List<CipherSuite> proposedSuites;

    public ProxySocketServer(int port, String originHost, int originPort,
                             String authHost, int authPort, Path pkiDir,
                             List<CipherSuite> proposedSuites)
            throws IOException, GeneralSecurityException {
        this.port = port;
        this.originHost = originHost;
        this.originPort = originPort;
        this.pkiDir = pkiDir;
        this.authenticator = new ProxyAuthenticator(authHost, authPort, pkiDir, "3S-Proxy-01");
        this.proposedSuites = (proposedSuites != null && !proposedSuites.isEmpty())
                ? List.copyOf(proposedSuites)
                : CipherSuite.defaultOrderedList();
    }

    public ProxyAuthenticator getAuthenticator() {
        return authenticator;
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        String originHost = args.length > 1 ? args[1] : "localhost";
        int originPort = args.length > 2 ? Integer.parseInt(args[2]) : 8081;
        String authHost = args.length > 3 ? args[3] : "localhost";
        int authPort = args.length > 4 ? Integer.parseInt(args[4]) : 8443;
        Path pkiDir = Paths.get(args.length > 5 ? args[5] : "pki");

        List<CipherSuite> suites = args.length > 10
                ? CipherSuite.parsePolicyList(args[10])
                : CipherSuite.defaultOrderedList();

        ProxySocketServer proxy = new ProxySocketServer(port, originHost, originPort, authHost, authPort, pkiDir, suites);

        if (args.length >= 8 && !args[6].isBlank()) {
            String email = args[6];
            char[] password = args[7].toCharArray();
            String username = args.length > 8 && !args[8].isBlank() ? args[8] : email.split("@")[0];
            Map<String, String> attrs = parseAttrs(args.length > 9 ? args[9] : "role=viewer");
            proxy.getAuthenticator().configureUserFromPki(pkiDir, email, List.of(username), attrs, password);
            proxy.getAuthenticator().getOrAuthenticate(DEFAULT_TOKEN_VALIDITY_SEC);
            System.out.println("[Proxy] Pre-authenticated user: " + email);
        }

        System.out.println("==================================================================");
        System.out.println("3S+ Secure Proxy listening on http://localhost:" + port + "/");
        System.out.println("Stream Server : " + originHost + ":" + originPort);
        System.out.println("Auth Server   : " + authHost + ":" + authPort);
        System.out.println("Suites        : " + CipherSuite.toWireNames(suites));
        System.out.println("==================================================================");

        proxy.startBlocking();
    }

    public void startBlocking() throws IOException {
        try (ServerSocket server = new ServerSocket(port)) {
            var pool = Executors.newCachedThreadPool();
            while (true) {
                Socket client = server.accept();
                pool.submit(() -> handleBrowserConnection(client));
            }
        }
    }

    private void handleBrowserConnection(Socket browser) {
        try (browser) {
            InputStream in = browser.getInputStream();
            OutputStream out = browser.getOutputStream();

            String requestLine = HttpUtil.readLine(in);
            if (requestLine == null) {
                writeSimpleStatus(out, 400, "Bad Request");
                return;
            }
            String[] parts = requestLine.split(" ");
            if (parts.length < 2) {
                writeSimpleStatus(out, 400, "Bad Request");
                return;
            }
            String method = parts[0];
            String fullPath = parts[1];

            String rangeHeader = null;
            int contentLength = 0;
            String line;
            while ((line = HttpUtil.readLine(in)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c > 0) {
                    String hdr = line.substring(0, c).trim();
                    String val = line.substring(c + 1).trim();
                    if (hdr.equalsIgnoreCase("Range")) {
                        rangeHeader = val;
                    } else if (hdr.equalsIgnoreCase("Content-Length")) {
                        contentLength = Integer.parseInt(val);
                    }
                }
            }

            if ("GET".equalsIgnoreCase(method) && (fullPath.equals("/") || fullPath.isEmpty())) {
                serveHomePage(out, null);
                return;
            }

            if ("POST".equalsIgnoreCase(method) && fullPath.equals("/login")) {
                byte[] bodyBytes = in.readNBytes(Math.min(contentLength, 16_384));
                Map<String, String> form = parseFormUrlEncoded(new String(bodyBytes, StandardCharsets.UTF_8));
                String statusMsg;
                try {
                    String email = form.getOrDefault("email", "");
                    String username = form.getOrDefault("username", "");
                    String attrsCsv = form.getOrDefault("attrs", "role=viewer");
                    String pw = form.getOrDefault("password", "");
                    authenticator.configureUserFromPki(
                            pkiDir, email, List.of(username), parseAttrs(attrsCsv), pw.toCharArray());
                    authenticator.authenticate(DEFAULT_TOKEN_VALIDITY_SEC);
                    statusMsg = "Authenticated as " + email;
                } catch (Exception e) {
                    statusMsg = "Authentication failed: " + e.getMessage();
                }
                serveHomePage(out, statusMsg);
                return;
            }

            if ("GET".equalsIgnoreCase(method) && fullPath.startsWith("/video/")) {
                String name = URLDecoder.decode(fullPath.substring("/video/".length()), StandardCharsets.UTF_8);
                if (!authenticator.isConfigured()) {
                    writeSimpleStatus(out, 401, "Unauthorized - Authenticate at http://localhost:" + port + "/");
                    return;
                }
                final boolean[] responseStarted = {false};
                OutputStream trackedOut = new FilterOutputStream(out) {
                    @Override public void write(int b) throws IOException {
                        responseStarted[0] = true;
                        out.write(b);
                    }
                    @Override public void write(byte[] b, int off, int len) throws IOException {
                        responseStarted[0] = true;
                        out.write(b, off, len);
                    }
                };
                try {
                    StreamMetrics metrics = streamFromOrigin(trackedOut, name, rangeHeader, DEFAULT_TOKEN_VALIDITY_SEC);
                    if (metrics != null) {
                        printMetrics(metrics);
                    }
                } catch (Exception e) {
                    System.err.println("[Proxy Error] " + e.getMessage());
                    if (!responseStarted[0]) {
                        String msg = e.getMessage() != null ? e.getMessage() : "Bad Gateway";
                        if (msg.toLowerCase(Locale.ROOT).contains("not found")) {
                            writeSimpleStatus(out, 404, "Not Found");
                        } else {
                            writeSimpleStatus(out, 502, "Bad Gateway");
                        }
                    }
                }
                return;
            }

            writeSimpleStatus(out, 404, "Not Found");
        } catch (IOException e) {
            // Browser disconnected mid-stream (normal on video seek/close)
        } catch (Exception e) {
            System.err.println("[Proxy Error] " + e.getMessage());
        }
    }

    private void serveHomePage(OutputStream out, String bannerMsg) throws IOException {
        String user = authenticator.isConfigured() ? authenticator.getCurrentUserEmail() : "(not authenticated)";
        String tokenInfo = authenticator.getCachedClaims() != null
                ? "Active JWT (exp=" + authenticator.getCachedClaims().expiresAt() + ")"
                : "No active token";
        String banner = (bannerMsg != null && !bannerMsg.isBlank())
                ? "<p style=\"padding:10px;border:1px solid #888;background:#f4f4f4\"><strong>"
                + escapeHtml(bannerMsg) + "</strong></p>"
                : "";

        String html = """
                <!doctype html>
                <html><head><meta charset="utf-8"><title>3S+ Secure Streaming Proxy</title></head>
                <body style="font-family:sans-serif;max-width:920px;margin:2rem auto">
                  <h1>3S+ – Authenticated &amp; Encrypted MP4 Streaming</h1>
                  """ + banner + """
                  <p><strong>Authenticated User:</strong> """ + escapeHtml(user) + " | <strong>Token:</strong> " + escapeHtml(tokenInfo) + """
                  </p>
                  <form method="post" action="/login" style="padding:12px;border:1px solid #ccc;margin-bottom:16px">
                    <strong>Authenticate with Authentication Server:</strong><br><br>
                    Email: <input name="email" value="alice@fct.unl.pt" required>
                    Username: <input name="username" value="alice" required>
                    Attrs: <input name="attrs" value="role=viewer" size="16">
                    Password: <input name="password" type="password" required>
                    <button type="submit">Authenticate</button>
                  </form>
                  <p>Media File: <input id="f" value="sample.mp4">
                     <button onclick="load()">Stream Video</button></p>
                  <video id="v" controls preload="metadata" style="width:100%"></video>
                  <script>
                    function load() {
                      const v = document.getElementById('v');
                      v.src = '/video/' + encodeURIComponent(document.getElementById('f').value);
                      v.load();
                    }
                  </script>
                </body></html>
                """;

        byte[] page = html.getBytes(StandardCharsets.UTF_8);
        String headers = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "Content-Length: " + page.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(headers.getBytes(StandardCharsets.US_ASCII));
        out.write(page);
        out.flush();
    }

    /**
     * Executes the full 3S+ Stream Server handshake (Types 1-3) and decrypts/forwards
     * the media stream (Type 4, Type 6 REKEY, Type 5 END) to targetOut.
     *
     * @param stripHttpHeaderBlock if true, strips the HTTP response header block from bytes written to targetOut
     *                             (used by automated byte-exact verification tests).
     */
    public StreamMetrics streamFromOrigin(OutputStream targetOut, String mediaName, String rangeHeader,
                                          long tokenValiditySec) throws Exception {
        return streamFromOrigin(targetOut, mediaName, rangeHeader, tokenValiditySec, false);
    }

    public StreamMetrics streamFromOrigin(OutputStream targetOut, String mediaName, String rangeHeader,
                                          long tokenValiditySec, boolean stripHttpHeaderBlock) throws Exception {
        AuthenticationProofCredential apc = authenticator.getOrAuthenticate(tokenValiditySec);

        try (Socket origin = new Socket(originHost, originPort)) {
            origin.setSoTimeout(15_000);
            OutputStream originOut = new BufferedOutputStream(origin.getOutputStream());
            InputStream originIn = new BufferedInputStream(origin.getInputStream());

            // =========================================================================
            // 1. SEND TYPE 1: CLIENT_HELLO
            // =========================================================================
            byte[] sessionId = CryptoAsym.randomBytes(16);
            byte[] proxyNonce = CryptoAsym.randomBytes(32);
            KeyPair proxyDhKp = CryptoEngine.generateEphemeralECDHKeyPair();

            ClientHello ch = ClientHello.createAndSign(
                    sessionId,
                    apc,
                    proposedSuites,
                    proxyDhKp.getPublic(),
                    proxyNonce,
                    authenticator.getProxyCertChain(),
                    authenticator.getProxyPrivateKey()
            );
            byte[] rawClientHello = ch.encode();
            new ProtocolMessage(ProtocolHeader.TYPE_1_CLIENT_HELLO, rawClientHello).writeTo(originOut);

            // =========================================================================
            // 2. RECEIVE TYPE 2: SERVER_HELLO & VERIFY ANTI-DOWNGRADE + SERVER SIG
            // =========================================================================
            ProtocolMessage msg2 = ProtocolMessage.readFrom(originIn);
            if (msg2.getType() == ProtocolHeader.TYPE_255_ERROR) {
                String err = ErrorAlert.decode(msg2.getPayload()).errorMessage();
                throw new SecurityException("StreamServer rejected handshake: " + err);
            }
            if (msg2.getType() != ProtocolHeader.TYPE_2_SERVER_HELLO) {
                throw new SecurityException("Expected Type 2 ServerHello, received Type " + msg2.getType());
            }

            ServerHello sh = ServerHello.decode(msg2.getPayload());
            List<X509Certificate> serverChain = CertValidator.decodeChainFromPemList(sh.serverCertChainPem());
            X509Certificate serverLeaf = CertValidator.verifyChain(
                    serverChain, authenticator.getTrustedRoot(), "3S-StreamServer");

            if (!sh.accepted()) {
                if (!CryptoAsym.ecdsaVerifyB64(serverLeaf.getPublicKey(), sh.canonicalBytesForSignature(), sh.serverSignatureB64())) {
                    throw new SecurityException("Invalid StreamServer ECDSA signature on rejection");
                }
                throw new SecurityException("StreamServer rejected ciphersuites: " + sh.rejectReason());
            }

            CipherSuite selected = CipherSuite.fromName(sh.selectedCiphersuite());
            if (!proposedSuites.contains(selected)) {
                throw new SecurityException("Downgrade/policy violation: server chose unproposed suite " + selected);
            }

            // Verify ServerHello ECDSA signature using negotiated signature algorithm
            byte[] shSigBytes = Base64.getDecoder().decode(sh.serverSignatureB64());
            if (!CryptoAsym.ecdsaVerify(serverLeaf.getPublicKey(), sh.canonicalBytesForSignature(),
                    shSigBytes, selected.getSignatureAlgorithm())) {
                throw new SecurityException("Invalid StreamServer ECDSA signature on ServerHello");
            }

            // Verify nonce binding & anti-downgrade transcriptHash
            byte[] serverNonce = Base64.getDecoder().decode(sh.serverNonceB64());
            String expectedNonceBind = ServerHello.computeNonceBindingB64(proxyNonce, serverNonce);
            if (!expectedNonceBind.equals(sh.nonceBindingB64())) {
                throw new SecurityException("ServerHello nonceBinding mismatch");
            }
            byte[] expectedTranscript = CryptoAsym.hash(selected.getHashAlgorithm(), rawClientHello);
            byte[] actualTranscript = Base64.getDecoder().decode(sh.transcriptHashB64());
            if (!MessageDigest.isEqual(expectedTranscript, actualTranscript)) {
                throw new SecurityException("Anti-downgrade check failed: ServerHello transcriptHash mismatch");
            }

            // Derive SessionKeyMaterial via ECDH + HKDF & erase ephemeral private key reference
            PublicKey serverEcdhPub = CryptoEngine.decodeECPublicKey(Base64.getDecoder().decode(sh.serverEcdhPubB64()));
            SessionKeyMaterial keys = CryptoEngine.deriveSessionKeyMaterial(
                    selected,
                    sessionId,
                    proxyDhKp.getPrivate(),
                    serverEcdhPub,
                    proxyNonce,
                    serverNonce,
                    actualTranscript
            );
            proxyDhKp = null;

            // =========================================================================
            // 3. SEND TYPE 3: CLIENT_FINISHED (AEAD Key Confirmation + Media Request)
            // =========================================================================
            String mediaRequest = (rangeHeader != null && !rangeHeader.isBlank())
                    ? (mediaName + "\nRange: " + rangeHeader)
                    : mediaName;
            ClientFinished cf = ClientFinished.createEncrypted(keys, serverNonce, actualTranscript, mediaRequest);
            new ProtocolMessage(ProtocolHeader.TYPE_3_CLIENT_FINISHED, cf.encode()).writeTo(originOut);

            // =========================================================================
            // 4. DECRYPT MEDIA STREAM (Type 4), REKEY (Type 6), END (Type 5)
            // =========================================================================
            long expectedSeq = 1L;
            int encryptedBlocksReceived = 0;
            int decryptedBlocksForwarded = 0;
            long totalEncryptedWireBytes = 0;
            long totalPlaintextBytes = 0;
            long originalFileSize = -1L;
            boolean headersReceived = false;
            boolean receivedType5End = false;
            long startTimeNs = System.nanoTime();

            while (true) {
                ProtocolMessage streamMsg = ProtocolMessage.readFrom(originIn);
                byte type = streamMsg.getType();

                if (type == ProtocolHeader.TYPE_255_ERROR) {
                    String err = ErrorAlert.decode(streamMsg.getPayload()).errorMessage();
                    throw new SecurityException("StreamServer error during stream: " + err);
                }

                if (type == ProtocolHeader.TYPE_6_REKEY) {
                    RekeyBlock rk = RekeyBlock.decode(streamMsg.getPayload());
                    byte[] rekeyNonce = rk.decryptAndValidate(expectedSeq++, keys);
                    keys = CryptoEngine.ratchetEpoch(keys, rekeyNonce);
                    continue;
                }

                if (type == ProtocolHeader.TYPE_5_END_BLOCK) {
                    EndBlock eb = EndBlock.decode(streamMsg.getPayload());
                    EndBlock.EndDetails details = eb.verifyAndDecrypt(expectedSeq, keys);
                    if (originalFileSize < 0) {
                        originalFileSize = details.originalFileSize();
                    }
                    receivedType5End = true;
                    break;
                }

                if (type != ProtocolHeader.TYPE_4_MEDIA_BLOCK) {
                    throw new SecurityException("Unexpected protocol message type during stream: " + type);
                }

                MediaBlock mb = MediaBlock.decode(streamMsg.getPayload());
                if (mb.seqNum() != expectedSeq) {
                    throw new SecurityException("Replay/out-of-order block detected! Expected seq="
                            + expectedSeq + ", got " + mb.seqNum());
                }

                byte[] plainChunk = mb.decrypt(keys);
                expectedSeq++;

                if (!headersReceived) {
                    headersReceived = true;
                    originalFileSize = extractOriginalFileSizeHeader(new String(plainChunk, StandardCharsets.US_ASCII));
                    if (!stripHttpHeaderBlock) {
                        targetOut.write(plainChunk);
                        targetOut.flush();
                    }
                    continue;
                }

                encryptedBlocksReceived++;
                totalEncryptedWireBytes += ProtocolHeader.HEADER_SIZE + streamMsg.getPayloadSize();

                targetOut.write(plainChunk);
                targetOut.flush();

                decryptedBlocksForwarded++;
                totalPlaintextBytes += plainChunk.length;
            }

            if (!receivedType5End) {
                throw new SecurityException("Premature stream truncation: missing Type 5 END block");
            }

            long elapsedNs = Math.max(1L, System.nanoTime() - startTimeNs);
            double elapsedSec = elapsedNs / 1_000_000_000.0;
            double throughputKBps = (totalPlaintextBytes / 1024.0) / elapsedSec;
            double throughputMBps = (totalPlaintextBytes / (1024.0 * 1024.0)) / elapsedSec;

            return new StreamMetrics(
                    mediaName,
                    authenticator.getCurrentUserEmail(),
                    selected,
                    keys.getEpoch(),
                    encryptedBlocksReceived,
                    decryptedBlocksForwarded,
                    totalPlaintextBytes,
                    originalFileSize,
                    totalEncryptedWireBytes,
                    elapsedSec,
                    throughputKBps,
                    throughputMBps
            );
        }
    }

    public static void printMetrics(StreamMetrics m) {
        double overheadPct = m.totalPlaintextBytes() > 0
                ? ((double) (m.totalEncryptedWireBytes() - m.totalPlaintextBytes()) / m.totalPlaintextBytes()) * 100.0
                : 0.0;
        long sizeDiff = m.originalFileSize() >= 0 ? (m.totalPlaintextBytes() - m.originalFileSize()) : 0L;
        System.out.println("------------------------------------------------------------------");
        System.out.println("[3S+ Proxy Metrics] Media: " + m.mediaName());
        System.out.println("  Authenticated User           : " + m.authenticatedUser());
        System.out.println("  Negotiated Ciphersuite       : " + m.negotiatedSuite().getWireName()
                + " (" + m.negotiatedSuite().hexCode() + "), Final Epoch=" + m.finalEpoch());
        System.out.println("  Encrypted Blocks Received    : " + m.encryptedBlocksReceived());
        System.out.println("  Decrypted Blocks Forwarded   : " + m.decryptedBlocksForwarded());
        System.out.printf ("  Observed Stream Throughput   : %.2f KB/s (%.2f MB/s)%n",
                m.throughputKBps(), m.throughputMBps());
        System.out.println("  Total Decrypted Size (Proxy) : " + m.totalPlaintextBytes() + " bytes");
        System.out.println("  Original File Size (Server)  : " + m.originalFileSize() + " bytes (diff: " + sizeDiff + " bytes)");
        System.out.printf ("  Encrypted Wire Volume        : %d bytes (+%.2f%% overhead)%n",
                m.totalEncryptedWireBytes(), overheadPct);
        System.out.println("------------------------------------------------------------------");
    }

    private static long extractOriginalFileSizeHeader(String httpHeaders) {
        for (String line : httpHeaders.split("\r\n")) {
            if (line.regionMatches(true, 0, "X-3S-Original-File-Size:", 0, "X-3S-Original-File-Size:".length())) {
                try {
                    return Long.parseLong(line.substring("X-3S-Original-File-Size:".length()).trim());
                } catch (NumberFormatException ignored) {}
            }
        }
        return -1L;
    }

    private static Map<String, String> parseAttrs(String csv) {
        Map<String, String> m = new LinkedHashMap<>();
        if (csv == null) return m;
        for (String pair : csv.split(",")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                m.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
            }
        }
        return m;
    }

    private static Map<String, String> parseFormUrlEncoded(String body) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String pair : body.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static void writeSimpleStatus(OutputStream out, int code, String reason) throws IOException {
        String resp = "HTTP/1.1 " + code + " " + reason + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }
}
