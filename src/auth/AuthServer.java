package auth;

import crypto.CryptoAsym;
import pki.CertValidator;
import pki.PkiSetup;
import protocol.AuthCredentials;
import protocol.AuthCredentials.AuthenticationProofCredential;
import protocol.AuthCredentials.ClaimingCredential;
import protocol.ProtocolHeader;
import protocol.ProtocolMessage;
import util.MiniJson;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;

/**
 * 3S+ Authentication Server (WA2 MS1 & MS2).
 *
 * Exposes two secure TCP/JSON protocol endpoints over 9-byte 3S+ framing:
 * 1. MGMT API (TYPE_10_MGMT_REQ -> TYPE_11_MGMT_RESP):
 *    ECIES-encrypted + ECDSA-signed Register / Modify / Delete / Get user management operations.
 * 2. AUTH API (TYPE_20_AUTH_CLAIM -> TYPE_21_AUTH_PROOF):
 *    Strict two-message authentication protocol (Extended Kerberos v5 ticket-issuing model)
 *    with 2FA verification (Argon2id password proof via ECIES + User ECDSA signature + Proxy ECDSA signature
 *    + X.509v3 cert chain), replay protection, 30-150s validity bounds, and automatic account lockout.
 *
 * Usage: java -cp "bin;lib/*" auth.AuthServer [port=8443] [pkiDir=pki] [registryPath=data/users.json]
 */
public class AuthServer implements Closeable {

    public static final int DEFAULT_PORT = 8443;
    private static final int SOCKET_TIMEOUT_MS = 15_000;
    private static final int RATE_LIMIT_MAX_REQ = 120;
    private static final long RATE_LIMIT_WINDOW_MS = 60_000L;

    private final int port;
    private final Path pkiDir;
    private final UserRegistry registry;
    private final X509Certificate trustedRoot;
    private final List<X509Certificate> asCertChain;
    private final PrivateKey asPrivateKey;

    private final ConcurrentHashMap<String, Long> seenNonces = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Deque<Long>> ipRateBuckets = new ConcurrentHashMap<>();
    private final ExecutorService pool = Executors.newCachedThreadPool();

    private ServerSocket serverSocket;
    private volatile boolean running;

    public AuthServer(int port, Path pkiDir, Path registryPath) throws IOException, GeneralSecurityException {
        CryptoAsym.ensureProvider();
        this.port = port;
        this.pkiDir = pkiDir;
        PkiSetup.bootstrapDefaultPki(pkiDir, false);
        this.registry = new UserRegistry(registryPath);
        this.trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        this.asCertChain = CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"));
        this.asPrivateKey = CryptoAsym.loadPrivateKey(pkiDir.resolve("as.key"));
    }

    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        Path pkiDir = Paths.get(args.length > 1 ? args[1] : "pki");
        Path regPath = Paths.get(args.length > 2 ? args[2] : "data/users.json");

        try (AuthServer server = new AuthServer(port, pkiDir, regPath)) {
            server.bind();
            System.out.println("==================================================================");
            System.out.println("3S+ Authentication Server listening on port " + server.getBoundPort());
            System.out.println("PKI Directory  : " + pkiDir.toAbsolutePath());
            System.out.println("User Registry  : " + regPath.toAbsolutePath());
            System.out.println("==================================================================");
            server.serveLoop();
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
        Thread t = new Thread(this::serveLoop, "AuthServer-Accept");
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
                        sendError(client.getOutputStream(), "Rate limit exceeded (DoS protection)");
                    } catch (IOException ignored) {}
                    continue;
                }
                client.setSoTimeout(SOCKET_TIMEOUT_MS);
                pool.submit(() -> handleConnection(client));
            } catch (IOException e) {
                if (running) {
                    System.err.println("[AuthServer] Accept error: " + e.getMessage());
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

    public UserRegistry getRegistry() {
        return registry;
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

    private void handleConnection(Socket socket) {
        try (socket) {
            InputStream in = new BufferedInputStream(socket.getInputStream());
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());

            ProtocolMessage req = ProtocolMessage.readFrom(in);
            switch (req.getType()) {
                case ProtocolHeader.TYPE_10_MGMT_REQ -> handleMgmtRequest(req.getPayload(), out);
                case ProtocolHeader.TYPE_20_AUTH_CLAIM -> handleAuthClaim(req.getPayload(), out);
                default -> sendError(out, "Unsupported AuthServer message type: " + req.getType());
            }
        } catch (Exception e) {
            System.err.println("[AuthServer] Connection handling error: " + e.getMessage());
        }
    }

    // =========================================================================
    // MS1: Secure Management API (ECIES + ECDSA + X.509v3 Cert Chain)
    // =========================================================================

    private void handleMgmtRequest(byte[] payload, OutputStream out) throws IOException {
        String reqNonce = "";
        try {
            Map<String, Object> env = MiniJson.parseObject(new String(payload, StandardCharsets.UTF_8));
            String op = MiniJson.getString(env, "op");
            reqNonce = MiniJson.getString(env, "nonce");
            long timestamp = MiniJson.getLong(env, "timestamp");
            String encBodyB64 = MiniJson.getString(env, "encryptedBody");
            List<String> callerChainPem = MiniJson.getStringList(env, "callerCertChain");
            String sigB64 = MiniJson.getString(env, "signature");

            // 1. Verify caller certificate chain (must be 3S-Admin or 3S-Proxy)
            List<X509Certificate> callerChain = CertValidator.decodeChainFromPemList(callerChainPem);
            X509Certificate callerLeaf = CertValidator.verifyChain(callerChain, trustedRoot, null);
            String cn = CertValidator.extractCommonName(callerLeaf.getSubjectX500Principal().getName());
            if (cn == null || (!cn.startsWith("3S-Admin") && !cn.startsWith("3S-Proxy"))) {
                throw new SecurityException("Unauthorized MGMT caller CN: " + cn);
            }

            // 2. Verify ECDSA signature over envelope
            Map<String, Object> unsignedEnv = new LinkedHashMap<>();
            unsignedEnv.put("op", op);
            unsignedEnv.put("nonce", reqNonce);
            unsignedEnv.put("timestamp", timestamp);
            unsignedEnv.put("encryptedBody", encBodyB64);
            if (!CryptoAsym.ecdsaVerifyB64(callerLeaf.getPublicKey(), MiniJson.toCanonicalBytes(unsignedEnv), sigB64)) {
                throw new SecurityException("Invalid MGMT request ECDSA signature");
            }

            // 3. Check timestamp freshness & nonce replay
            long now = Instant.now().getEpochSecond();
            if (Math.abs(now - timestamp) > 60L) {
                throw new SecurityException("MGMT request timestamp outside allowed skew");
            }
            registerNonceOnce("MGMT:" + reqNonce, now + 120L);

            // 4. Decrypt ECIES payload
            byte[] plainBody = CryptoAsym.eciesDecrypt(asPrivateKey, Base64.getDecoder().decode(encBodyB64));
            Map<String, Object> body = MiniJson.parseObject(new String(plainBody, StandardCharsets.UTF_8));

            Map<String, Object> resultData = executeMgmtOp(op, body);
            sendSignedMgmtResponse(out, true, "OK", reqNonce, resultData);

        } catch (Exception e) {
            sendSignedMgmtResponse(out, false, e.getMessage(), reqNonce, Map.of());
        }
    }

    private Map<String, Object> executeMgmtOp(String op, Map<String, Object> body) throws Exception {
        String primaryId = MiniJson.getString(body, "primaryId");
        return switch (op.toUpperCase(Locale.ROOT)) {
            case "REGISTER" -> {
                List<String> secIds = MiniJson.getStringList(body, "secondaryIds");
                Map<String, String> attrs = MiniJson.getStringMap(body, "attributes");
                String pw = MiniJson.getString(body, "password");
                int threshold = body.containsKey("failedThreshold") ? (int) MiniJson.getLong(body, "failedThreshold") : 3;
                String pubB64 = MiniJson.getString(body, "ecdsaPublicKey");
                if (pw == null || pw.isEmpty() || pubB64 == null || pubB64.isEmpty()) {
                    throw new IllegalArgumentException("Missing password or ecdsaPublicKey");
                }
                PublicKey userPub = CryptoAsym.decodePublicKeyB64(pubB64);
                Path certPath = PkiSetup.issueUserCertChain(pkiDir, primaryId, userPub);
                registry.registerUser(primaryId, secIds, attrs, pw.toCharArray(), threshold, pubB64, certPath.toString());
                System.out.println("[AuthServer MGMT] Registered user: " + primaryId + " (cert: " + certPath + ")");
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("primaryId", primaryId);
                res.put("certChainPath", certPath.toString());
                res.put("status", "ACTIVE");
                yield res;
            }
            case "MODIFY" -> {
                List<String> secIds = body.containsKey("secondaryIds") ? MiniJson.getStringList(body, "secondaryIds") : null;
                Map<String, String> attrs = body.containsKey("attributes") ? MiniJson.getStringMap(body, "attributes") : null;
                String newPw = body.containsKey("password") ? MiniJson.getString(body, "password") : null;
                UserRegistry.AccountStatus status = body.containsKey("accountStatus")
                        ? UserRegistry.AccountStatus.valueOf(MiniJson.getString(body, "accountStatus")) : null;
                Integer threshold = body.containsKey("failedThreshold")
                        ? (int) MiniJson.getLong(body, "failedThreshold") : null;
                String newPub = body.containsKey("ecdsaPublicKey") ? MiniJson.getString(body, "ecdsaPublicKey") : null;
                String newCertPath = null;
                if (newPub != null && !newPub.isBlank()) {
                    newCertPath = PkiSetup.issueUserCertChain(pkiDir, primaryId, CryptoAsym.decodePublicKeyB64(newPub)).toString();
                }
                UserRegistry.UserRecord updated = registry.modifyUser(
                        primaryId, secIds, attrs,
                        newPw != null ? newPw.toCharArray() : null,
                        status, threshold, newPub, newCertPath
                );
                System.out.println("[AuthServer MGMT] Modified user: " + primaryId + " -> status=" + updated.accountStatus);
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("primaryId", updated.primaryId);
                res.put("accountStatus", updated.accountStatus.name());
                res.put("failedAttempts", updated.failedAttempts);
                yield res;
            }
            case "DELETE" -> {
                UserRegistry.UserRecord removed = registry.deleteUser(primaryId);
                if (removed.certChainPath != null && !removed.certChainPath.isBlank()) {
                    Files.deleteIfExists(Paths.get(removed.certChainPath));
                }
                System.out.println("[AuthServer MGMT] Deleted user: " + primaryId);
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("deleted", primaryId);
                yield res;
            }
            case "GET" -> {
                UserRegistry.UserRecord rec = registry.findUser(primaryId);
                if (rec == null) throw new NoSuchElementException("User not found: " + primaryId);
                Map<String, Object> res = new LinkedHashMap<>();
                res.put("primaryId", rec.primaryId);
                res.put("secondaryIds", rec.secondaryIds);
                res.put("attributes", rec.attributes);
                res.put("accountStatus", rec.accountStatus.name());
                res.put("failedAttempts", rec.failedAttempts);
                res.put("failedThreshold", rec.failedThreshold);
                res.put("certChainPath", rec.certChainPath);
                yield res;
            }
            default -> throw new IllegalArgumentException("Unknown MGMT op: " + op);
        };
    }

    private void sendSignedMgmtResponse(OutputStream out, boolean ok, String message,
                                        String reqNonce, Map<String, Object> data) throws IOException {
        try {
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("ok", ok);
            resp.put("message", message != null ? message : "");
            resp.put("nonce", reqNonce != null ? reqNonce : "");
            resp.put("data", data != null ? data : Map.of());
            String sig = CryptoAsym.ecdsaSignB64(asPrivateKey, MiniJson.toCanonicalBytes(resp));
            resp.put("signature", sig);
            resp.put("asCertChain", CertValidator.encodeChainToPemList(asCertChain));
            byte[] bytes = MiniJson.toJson(resp).getBytes(StandardCharsets.UTF_8);
            new ProtocolMessage(ProtocolHeader.TYPE_11_MGMT_RESP, bytes).writeTo(out);
        } catch (GeneralSecurityException e) {
            sendError(out, "Failed to sign MGMT response: " + e.getMessage());
        }
    }

    // =========================================================================
    // MS2: Strict Two-Message Authentication Protocol
    // =========================================================================

    private void handleAuthClaim(byte[] payload, OutputStream out) throws IOException {
        String challengeNonceB64 = "";
        try {
            ClaimingCredential claim = ClaimingCredential.fromJson(new String(payload, StandardCharsets.UTF_8));
            challengeNonceB64 = claim.challengeNonceB64();

            // 1. Validate Proxy X.509v3 Certificate Chain & Proxy ECDSA Signature
            List<X509Certificate> proxyChain = CertValidator.decodeChainFromPemList(claim.proxyCertChainPem());
            X509Certificate proxyLeaf = CertValidator.verifyChain(proxyChain, trustedRoot, "3S-Proxy");
            if (!CryptoAsym.ecdsaVerifyB64(proxyLeaf.getPublicKey(), claim.canonicalBytesForProxySignature(), claim.proxySignatureB64())) {
                throw new SecurityException("Invalid Proxy ECDSA signature on Claiming Credential");
            }

            // 2. Validate challenge nonce & prevent replay
            byte[] challengeNonce = Base64.getDecoder().decode(claim.challengeNonceB64());
            if (challengeNonce.length < 16) {
                throw new SecurityException("Challenge nonce too short");
            }
            long now = Instant.now().getEpochSecond();
            registerNonceOnce("AUTH:" + claim.challengeNonceB64(), now + 300L);

            // 3. Validate requested validity interval (mandatory 30s to 150s)
            long span = claim.validityEnd() - claim.validityStart();
            if (span < AuthCredentials.MIN_VALIDITY_SECONDS || span > AuthCredentials.MAX_VALIDITY_SECONDS) {
                throw new SecurityException("Requested validity period must be between 30s and 150s (got " + span + "s)");
            }
            if (Math.abs(now - claim.validityStart()) > 30L) {
                throw new SecurityException("Validity start time outside allowed clock skew");
            }

            // 4. Lookup registered user
            UserRegistry.UserRecord user = registry.findUser(claim.primaryId());
            if (user == null) {
                throw new SecurityException("Authentication failed: unknown user or invalid credentials");
            }
            if (user.accountStatus == UserRegistry.AccountStatus.BLOCKED) {
                throw new SecurityException("Account is BLOCKED due to failed authentication policy");
            }

            // All subsequent validation failures against an existing ACTIVE user count toward failedThreshold!
            try {
                // 5. Verify secondary identifiers & attributes match registration
                if (claim.secondaryIds() == null || claim.secondaryIds().isEmpty()
                        || !new HashSet<>(user.secondaryIds).containsAll(claim.secondaryIds())) {
                    throw new SecurityException("Secondary identifier mismatch");
                }
                if (claim.attributes() == null || claim.attributes().isEmpty()) {
                    throw new SecurityException("At least one registered user attribute is required");
                }
                for (Map.Entry<String, String> entry : claim.attributes().entrySet()) {
                    String expectedVal = user.attributes.get(entry.getKey());
                    if (expectedVal == null || !expectedVal.equals(entry.getValue())) {
                        throw new SecurityException("User attribute mismatch for key: " + entry.getKey());
                    }
                }

                // 6. Verify registered ECDSA public key (+ optional user cert chain file) & User ECDSA signature
                PublicKey claimedPub = CryptoAsym.decodePublicKeyB64(claim.userPublicKeyB64());
                PublicKey registeredPub = CryptoAsym.decodePublicKeyB64(user.ecdsaPublicKeyB64);
                if (!MessageDigest.isEqual(claimedPub.getEncoded(), registeredPub.getEncoded())) {
                    throw new SecurityException("User ECDSA public key does not match registered key");
                }
                if (user.certChainPath != null && !user.certChainPath.isBlank()) {
                    Path cp = Paths.get(user.certChainPath);
                    if (Files.exists(cp)) {
                        X509Certificate userLeaf = CertValidator.verifyChain(CertValidator.loadCertChain(cp), trustedRoot, null);
                        if (!MessageDigest.isEqual(userLeaf.getPublicKey().getEncoded(), registeredPub.getEncoded())) {
                            throw new SecurityException("Registered user cert chain key mismatch");
                        }
                    }
                }
                if (!CryptoAsym.ecdsaVerifyB64(registeredPub, claim.canonicalBytesForUserSignature(), claim.userSignatureB64())) {
                    throw new SecurityException("Invalid User ECDSA signature on Claiming Credential");
                }

                // 7. Decrypt ECIES password proof & verify Argon2id password verifier
                byte[] decPwBytes = CryptoAsym.eciesDecrypt(asPrivateKey, Base64.getDecoder().decode(claim.encryptedPasswordProofB64()));
                Map<String, Object> pwProof = MiniJson.parseObject(new String(decPwBytes, StandardCharsets.UTF_8));
                if (!claim.primaryId().equals(MiniJson.getString(pwProof, "primaryId"))
                        || !claim.challengeNonceB64().equals(MiniJson.getString(pwProof, "challengeNonce"))) {
                    throw new SecurityException("Password proof binding mismatch");
                }
                String password = MiniJson.getString(pwProof, "password");
                if (password == null || !registry.verifyPassword(user, password.toCharArray())) {
                    throw new SecurityException("Invalid password credential");
                }
            } catch (Exception authFailure) {
                boolean blockedNow = registry.recordFailedAttempt(user.primaryId);
                String reason = blockedNow
                        ? "Authentication failed; account is now BLOCKED"
                        : "Authentication failed";
                System.err.println("[AuthServer AUTH] Rejected '" + user.primaryId + "': " + authFailure.getMessage()
                        + (blockedNow ? " [ACCOUNT BLOCKED]" : ""));
                sendAuthErrorResponse(out, reason, challengeNonceB64);
                return;
            }

            // 8. Success: reset failed counter & issue signed JWT Authentication-Proof Credential
            registry.resetFailedAttempts(user.primaryId);
            AuthenticationProofCredential apc = AuthenticationProofCredential.issue(
                    user.primaryId,
                    claim.proxyId(),
                    proxyLeaf.getPublicKey(),
                    claim.targetAudience(),
                    claim.validityStart(),
                    claim.validityEnd(),
                    challengeNonce,
                    claim.attributes(),
                    asCertChain,
                    asPrivateKey
            );

            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("authenticated", true);
            resp.put("credential", MiniJson.parseObject(apc.toJson()));
            byte[] respBytes = MiniJson.toJson(resp).getBytes(StandardCharsets.UTF_8);
            new ProtocolMessage(ProtocolHeader.TYPE_21_AUTH_PROOF, respBytes).writeTo(out);
            System.out.println("[AuthServer AUTH] Issued Authentication-Proof Credential for '" + user.primaryId
                    + "' via Proxy '" + claim.proxyId() + "' (valid " + span + "s)");

        } catch (Exception e) {
            System.err.println("[AuthServer AUTH] Claim error: " + e.getMessage());
            sendAuthErrorResponse(out, e.getMessage(), challengeNonceB64);
        }
    }

    private void sendAuthErrorResponse(OutputStream out, String error, String challengeNonceB64) throws IOException {
        try {
            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("authenticated", false);
            resp.put("error", error != null ? error : "Authentication failed");
            resp.put("challengeNonce", challengeNonceB64 != null ? challengeNonceB64 : "");
            String sig = CryptoAsym.ecdsaSignB64(asPrivateKey, MiniJson.toCanonicalBytes(resp));
            resp.put("signature", sig);
            resp.put("asCertChain", CertValidator.encodeChainToPemList(asCertChain));
            byte[] respBytes = MiniJson.toJson(resp).getBytes(StandardCharsets.UTF_8);
            new ProtocolMessage(ProtocolHeader.TYPE_21_AUTH_PROOF, respBytes).writeTo(out);
        } catch (GeneralSecurityException e) {
            sendError(out, "Authentication failed");
        }
    }

    private void registerNonceOnce(String key, long expiresAtEpochSec) {
        long now = Instant.now().getEpochSecond();
        if (seenNonces.size() > 10_000) {
            seenNonces.entrySet().removeIf(en -> en.getValue() < now);
        }
        Long prev = seenNonces.putIfAbsent(key, expiresAtEpochSec);
        if (prev != null) {
            throw new SecurityException("Replay detected: nonce already used");
        }
    }

    private static void sendError(OutputStream out, String msg) {
        try {
            new ProtocolMessage(ProtocolHeader.TYPE_255_ERROR, msg.getBytes(StandardCharsets.UTF_8)).writeTo(out);
        } catch (IOException ignored) {}
    }
}
