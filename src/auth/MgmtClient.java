package auth;

import crypto.CryptoAsym;
import pki.CertValidator;
import pki.PkiSetup;
import protocol.ProtocolHeader;
import protocol.ProtocolMessage;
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
 * Secure Client for the Authentication Server's MGMT API (MS1).
 * Supports programmatic invocation (used by tests & scripts) and CLI commands:
 *   register <email> <password> <username> <k=v,...> [threshold=3]
 *   modify   <email> [--status ACTIVE|BLOCKED] [--password <pw>] [--attr k=v] [--threshold N]
 *   delete   <email>
 *   get      <email>
 *
 * Usage: java -cp "bin;lib/*" auth.MgmtClient <host> <port> <pkiDir> <command> [args...]
 */
public final class MgmtClient {

    private final String host;
    private final int port;
    private final Path pkiDir;
    private final X509Certificate trustedRoot;
    private final PublicKey asPublicKey;
    private final List<X509Certificate> adminChain;
    private final PrivateKey adminPriv;

    public MgmtClient(String host, int port, Path pkiDir) throws IOException, GeneralSecurityException {
        this.host = host;
        this.port = port;
        this.pkiDir = pkiDir;
        this.trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        List<X509Certificate> asChain = CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"));
        this.asPublicKey = CertValidator.verifyChain(asChain, trustedRoot, "3S-AuthServer").getPublicKey();
        this.adminChain = CertValidator.loadCertChain(pkiDir.resolve("admin-chain.pem"));
        this.adminPriv = CryptoAsym.loadPrivateKey(pkiDir.resolve("admin.key"));
    }

    public Map<String, Object> sendMgmtRequest(String op, Map<String, Object> body) throws Exception {
        String nonce = Base64.getEncoder().encodeToString(CryptoAsym.randomBytes(24));
        long ts = Instant.now().getEpochSecond();

        byte[] encryptedBody = CryptoAsym.eciesEncrypt(asPublicKey, MiniJson.toCanonicalBytes(body));
        String encBodyB64 = Base64.getEncoder().encodeToString(encryptedBody);

        Map<String, Object> env = new LinkedHashMap<>();
        env.put("op", op);
        env.put("nonce", nonce);
        env.put("timestamp", ts);
        env.put("encryptedBody", encBodyB64);
        String sig = CryptoAsym.ecdsaSignB64(adminPriv, MiniJson.toCanonicalBytes(env));
        env.put("callerCertChain", CertValidator.encodeChainToPemList(adminChain));
        env.put("signature", sig);

        try (Socket s = new Socket(host, port)) {
            s.setSoTimeout(15_000);
            OutputStream out = new BufferedOutputStream(s.getOutputStream());
            InputStream in = new BufferedInputStream(s.getInputStream());

            new ProtocolMessage(ProtocolHeader.TYPE_10_MGMT_REQ, MiniJson.toJson(env).getBytes(StandardCharsets.UTF_8))
                    .writeTo(out);

            ProtocolMessage respMsg = ProtocolMessage.readFrom(in);
            if (respMsg.getType() == ProtocolHeader.TYPE_255_ERROR) {
                throw new IOException("AuthServer error: " + new String(respMsg.getPayload(), StandardCharsets.UTF_8));
            }
            if (respMsg.getType() != ProtocolHeader.TYPE_11_MGMT_RESP) {
                throw new IOException("Unexpected MGMT response type: " + respMsg.getType());
            }

            Map<String, Object> resp = MiniJson.parseObject(new String(respMsg.getPayload(), StandardCharsets.UTF_8));
            List<X509Certificate> asChain = CertValidator.decodeChainFromPemList(MiniJson.getStringList(resp, "asCertChain"));
            X509Certificate asLeaf = CertValidator.verifyChain(asChain, trustedRoot, "3S-AuthServer");
            String respSig = MiniJson.getString(resp, "signature");

            Map<String, Object> unsignedResp = new LinkedHashMap<>();
            unsignedResp.put("ok", resp.get("ok"));
            unsignedResp.put("message", resp.get("message"));
            unsignedResp.put("nonce", resp.get("nonce"));
            unsignedResp.put("data", resp.get("data"));
            if (!CryptoAsym.ecdsaVerifyB64(asLeaf.getPublicKey(), MiniJson.toCanonicalBytes(unsignedResp), respSig)) {
                throw new SecurityException("Invalid AuthServer signature on MGMT response");
            }
            if (!nonce.equals(MiniJson.getString(resp, "nonce"))) {
                throw new SecurityException("MGMT response nonce mismatch");
            }
            return resp;
        }
    }

    public KeyPair registerNewUser(String email, String password, List<String> secondaryIds,
                                   Map<String, String> attributes, int threshold) throws Exception {
        KeyPair userKp = CryptoAsym.generateEcKeyPair();
        Path userKeyPath = pkiDir.resolve("users").resolve(PkiSetup.sanitizeFileName(email) + ".key");
        CryptoAsym.savePrivateKey(userKeyPath, userKp.getPrivate());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("primaryId", email);
        body.put("secondaryIds", secondaryIds);
        body.put("attributes", attributes);
        body.put("password", password);
        body.put("failedThreshold", threshold);
        body.put("ecdsaPublicKey", CryptoAsym.encodePublicKeyB64(userKp.getPublic()));

        Map<String, Object> resp = sendMgmtRequest("REGISTER", body);
        if (!MiniJson.getBoolean(resp, "ok")) {
            throw new IllegalStateException("REGISTER failed: " + MiniJson.getString(resp, "message"));
        }
        return userKp;
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.out.println("Usage: java -cp \"bin;lib/*\" auth.MgmtClient <host> <port> <pkiDir> <register|modify|delete|get> ...");
            System.out.println("  register <email> <password> <username> <k=v,...> [threshold=3]");
            System.out.println("  modify   <email> [--status ACTIVE|BLOCKED] [--password <pw>] [--attr k=v] [--threshold N]");
            System.out.println("  delete   <email>");
            System.out.println("  get      <email>");
            return;
        }
        String host = args[0];
        int port = Integer.parseInt(args[1]);
        Path pkiDir = Paths.get(args[2]);
        String cmd = args[3].toLowerCase(Locale.ROOT);
        MgmtClient client = new MgmtClient(host, port, pkiDir);

        switch (cmd) {
            case "register" -> {
                String email = args[4];
                String password = args[5];
                List<String> sec = Arrays.asList(args[6].split(","));
                Map<String, String> attrs = parseAttrs(args.length > 7 ? args[7] : "role=viewer");
                int threshold = args.length > 8 ? Integer.parseInt(args[8]) : 3;
                client.registerNewUser(email, password, sec, attrs, threshold);
                System.out.println("[MgmtClient] Registered '" + email + "'. User private key saved in "
                        + pkiDir.resolve("users").resolve(PkiSetup.sanitizeFileName(email) + ".key"));
            }
            case "modify" -> {
                String email = args[4];
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("primaryId", email);
                for (int i = 5; i < args.length; i++) {
                    switch (args[i]) {
                        case "--status" -> body.put("accountStatus", args[++i]);
                        case "--password" -> body.put("password", args[++i]);
                        case "--attr" -> body.put("attributes", parseAttrs(args[++i]));
                        case "--threshold" -> body.put("failedThreshold", Integer.parseInt(args[++i]));
                        case "--secondary" -> body.put("secondaryIds", Arrays.asList(args[++i].split(",")));
                        default -> throw new IllegalArgumentException("Unknown flag: " + args[i]);
                    }
                }
                Map<String, Object> resp = client.sendMgmtRequest("MODIFY", body);
                System.out.println("[MgmtClient] MODIFY response: " + MiniJson.toJson(resp));
            }
            case "delete" -> {
                Map<String, Object> body = Map.of("primaryId", args[4]);
                Map<String, Object> resp = client.sendMgmtRequest("DELETE", body);
                System.out.println("[MgmtClient] DELETE response: " + MiniJson.toJson(resp));
            }
            case "get" -> {
                Map<String, Object> body = Map.of("primaryId", args[4]);
                Map<String, Object> resp = client.sendMgmtRequest("GET", body);
                System.out.println("[MgmtClient] GET response: " + MiniJson.toJson(resp));
            }
            default -> System.err.println("Unknown command: " + cmd);
        }
    }

    private static Map<String, String> parseAttrs(String csv) {
        Map<String, String> m = new LinkedHashMap<>();
        for (String pair : csv.split(",")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                m.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
            }
        }
        return m;
    }
}
