package proxy;

import crypto.CryptoAsym;
import pki.CertValidator;
import pki.PkiSetup;
import protocol.AuthCredentials;
import protocol.AuthCredentials.AuthenticationProofCredential;
import protocol.AuthCredentials.ClaimingCredential;
import protocol.AuthCredentials.VerifiedTokenClaims;
import protocol.ProtocolHeader;
import protocol.ProtocolMessage;
import util.MiniJson;

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.*;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;

/**
 * Proxy-side Authentication Client (WA2 MS3).
 * Executes the strict two-message Authentication Protocol with the Authentication Server:
 *   1. Builds & signs ClaimingCredential (ECIES password proof + User ECDSA + Proxy ECDSA + X.509 chain)
 *   2. Validates returned AuthenticationProofCredential (AS X.509 chain, ES256 sig, nonceBinding, expiry)
 *   3. Caches valid ticket and refreshes automatically when expired.
 */
public class ProxyAuthenticator {

    private final String authHost;
    private final int authPort;
    private final String proxyId;
    private final X509Certificate trustedRoot;
    private final PublicKey asPublicKey;
    private final List<X509Certificate> proxyCertChain;
    private final PrivateKey proxyPrivateKey;

    private String currentUserEmail;
    private List<String> currentSecondaryIds;
    private Map<String, String> currentAttributes;
    private char[] currentPassword;
    private PublicKey currentUserPub;
    private PrivateKey currentUserPriv;

    private AuthenticationProofCredential cachedCredential;
    private VerifiedTokenClaims cachedClaims;

    public ProxyAuthenticator(String authHost, int authPort, Path pkiDir, String proxyId)
            throws IOException, GeneralSecurityException {
        CryptoAsym.ensureProvider();
        this.authHost = authHost;
        this.authPort = authPort;
        this.proxyId = proxyId;
        this.trustedRoot = CertValidator.loadCert(pkiDir.resolve("root-ca.pem"));
        List<X509Certificate> asChain = CertValidator.loadCertChain(pkiDir.resolve("as-chain.pem"));
        this.asPublicKey = CertValidator.verifyChain(asChain, trustedRoot, "3S-AuthServer").getPublicKey();
        this.proxyCertChain = CertValidator.loadCertChain(pkiDir.resolve("proxy-chain.pem"));
        this.proxyPrivateKey = CryptoAsym.loadPrivateKey(pkiDir.resolve("proxy.key"));
    }

    public synchronized void configureUser(String primaryId,
                                           List<String> secondaryIds,
                                           Map<String, String> attributes,
                                           char[] password,
                                           PublicKey userPublicKey,
                                           PrivateKey userPrivateKey) {
        this.currentUserEmail = primaryId;
        this.currentSecondaryIds = secondaryIds;
        this.currentAttributes = attributes;
        this.currentPassword = Arrays.copyOf(password, password.length);
        this.currentUserPub = userPublicKey;
        this.currentUserPriv = userPrivateKey;
        this.cachedCredential = null;
        this.cachedClaims = null;
    }

    public synchronized void configureUserFromPki(Path pkiDir, String primaryId,
                                                  List<String> secondaryIds,
                                                  Map<String, String> attributes,
                                                  char[] password)
            throws IOException, GeneralSecurityException {
        String safe = PkiSetup.sanitizeFileName(primaryId);
        PrivateKey uPriv = CryptoAsym.loadPrivateKey(pkiDir.resolve("users").resolve(safe + ".key"));
        List<X509Certificate> uChain = CertValidator.loadCertChain(pkiDir.resolve("users").resolve(safe + "-chain.pem"));
        X509Certificate uLeaf = CertValidator.verifyChain(uChain, trustedRoot, null);
        configureUser(primaryId, secondaryIds, attributes, password, uLeaf.getPublicKey(), uPriv);
    }

    public synchronized boolean isConfigured() {
        return currentUserEmail != null && currentPassword != null && currentUserPriv != null;
    }

    public synchronized String getCurrentUserEmail() {
        return currentUserEmail;
    }

    public synchronized VerifiedTokenClaims getCachedClaims() {
        return cachedClaims;
    }

    public List<X509Certificate> getProxyCertChain() {
        return proxyCertChain;
    }

    public PrivateKey getProxyPrivateKey() {
        return proxyPrivateKey;
    }

    public X509Certificate getTrustedRoot() {
        return trustedRoot;
    }

    /**
     * Returns a valid cached AuthenticationProofCredential or authenticates with the AS.
     */
    public synchronized AuthenticationProofCredential getOrAuthenticate(long validitySeconds) throws Exception {
        if (!isConfigured()) {
            throw new IllegalStateException("No user credentials configured on Proxy");
        }
        long now = Instant.now().getEpochSecond();
        if (cachedCredential != null && cachedClaims != null && now + 5 < cachedClaims.expiresAt()) {
            return cachedCredential;
        }
        return authenticate(validitySeconds);
    }

    /**
     * Performs a fresh 2-message authentication exchange with the Authentication Server.
     */
    public synchronized AuthenticationProofCredential authenticate(long validitySeconds) throws Exception {
        if (!isConfigured()) {
            throw new IllegalStateException("No user credentials configured on Proxy");
        }
        byte[] challengeNonce = CryptoAsym.randomBytes(32);
        ClaimingCredential claim = ClaimingCredential.createAndSign(
                currentUserEmail,
                currentSecondaryIds,
                currentAttributes,
                challengeNonce,
                currentPassword,
                validitySeconds,
                proxyId,
                AuthCredentials.DEFAULT_AUDIENCE,
                asPublicKey,
                currentUserPub,
                currentUserPriv,
                proxyCertChain,
                proxyPrivateKey
        );
        AuthenticationProofCredential apc = sendClaimToAs(claim, challengeNonce);
        this.cachedClaims = apc.verify(trustedRoot, AuthCredentials.DEFAULT_AUDIENCE, challengeNonce);
        this.cachedCredential = apc;
        return apc;
    }

    /**
     * Sends an explicit ClaimingCredential over the 2-message AUTH API and verifies the response.
     * Exposed so automated security tests can also send crafted/tampered ClaimingCredentials.
     */
    public AuthenticationProofCredential sendClaimToAs(ClaimingCredential claim, byte[] expectedChallengeNonce)
            throws Exception {
        try (Socket socket = new Socket(authHost, authPort)) {
            socket.setSoTimeout(15_000);
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());
            InputStream in = new BufferedInputStream(socket.getInputStream());

            byte[] claimBytes = claim.toJson().getBytes(StandardCharsets.UTF_8);
            new ProtocolMessage(ProtocolHeader.TYPE_20_AUTH_CLAIM, claimBytes).writeTo(out);

            ProtocolMessage respMsg = ProtocolMessage.readFrom(in);
            if (respMsg.getType() == ProtocolHeader.TYPE_255_ERROR) {
                throw new SecurityException("AS protocol error: " + new String(respMsg.getPayload(), StandardCharsets.UTF_8));
            }
            if (respMsg.getType() != ProtocolHeader.TYPE_21_AUTH_PROOF) {
                throw new IOException("Expected TYPE_21_AUTH_PROOF, got " + respMsg.getType());
            }

            Map<String, Object> resp = MiniJson.parseObject(new String(respMsg.getPayload(), StandardCharsets.UTF_8));
            boolean ok = MiniJson.getBoolean(resp, "authenticated");
            if (!ok) {
                // Verify AS signature on error response
                List<X509Certificate> asChain = CertValidator.decodeChainFromPemList(MiniJson.getStringList(resp, "asCertChain"));
                X509Certificate asLeaf = CertValidator.verifyChain(asChain, trustedRoot, "3S-AuthServer");
                Map<String, Object> unsignedErr = new LinkedHashMap<>();
                unsignedErr.put("authenticated", false);
                unsignedErr.put("error", MiniJson.getString(resp, "error"));
                unsignedErr.put("challengeNonce", MiniJson.getString(resp, "challengeNonce"));
                if (!CryptoAsym.ecdsaVerifyB64(asLeaf.getPublicKey(), MiniJson.toCanonicalBytes(unsignedErr),
                        MiniJson.getString(resp, "signature"))) {
                    throw new SecurityException("Invalid AS signature on authentication error");
                }
                throw new SecurityException("Authentication rejected by AS: " + MiniJson.getString(resp, "error"));
            }

            @SuppressWarnings("unchecked")
            Map<String, Object> credMap = (Map<String, Object>) resp.get("credential");
            AuthenticationProofCredential apc = AuthenticationProofCredential.fromJson(MiniJson.toJson(credMap));
            apc.verify(trustedRoot, AuthCredentials.DEFAULT_AUDIENCE, expectedChallengeNonce);
            return apc;
        }
    }
}
