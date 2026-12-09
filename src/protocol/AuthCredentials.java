package protocol;

import crypto.CryptoAsym;
import pki.CertValidator;
import util.MiniJson;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;

/**
 * Credential data structures for the 3S+ Two-Message Authentication Protocol (WA2 Sections 2.1.2.1 - 2.1.2.3):
 * - ClaimingCredential (Proxy -> AS): carries user identity, attributes, one-time challenge nonce,
 *   ECIES-encrypted password proof, 30-150s validity window, user ECDSA public key,
 *   user ECDSA signature covering ALL fields EXCEPT userPublicKey, and Proxy X.509 cert chain + signature.
 * - AuthenticationProofCredential (AS -> Proxy -> StreamServer): JWT-inspired signed token (ES256)
 *   binding user, proxy public key, audience, validity window, and challenge nonce binding,
 *   together with the AS X.509v3 certificate chain.
 */
public final class AuthCredentials {

    public static final long MIN_VALIDITY_SECONDS = 30L;
    public static final long MAX_VALIDITY_SECONDS = 150L;
    public static final String DEFAULT_AUDIENCE = "3S-StreamServer";
    public static final String DEFAULT_ISSUER = "3S-AuthServer";

    private AuthCredentials() {}

    // =========================================================================
    // Claiming Credential (Message 1: Proxy -> Authentication Server)
    // =========================================================================

    public record ClaimingCredential(
            String primaryId,
            List<String> secondaryIds,
            Map<String, String> attributes,
            String challengeNonceB64,
            String encryptedPasswordProofB64,
            long validityStart,
            long validityEnd,
            String proxyId,
            String targetAudience,
            String userPublicKeyB64,
            String userSignatureB64,
            List<String> proxyCertChainPem,
            String proxySignatureB64
    ) {
        public static ClaimingCredential createAndSign(
                String primaryId,
                List<String> secondaryIds,
                Map<String, String> attributes,
                byte[] challengeNonce,
                char[] password,
                long validitySeconds,
                String proxyId,
                String targetAudience,
                PublicKey asPublicKey,
                PublicKey userPublicKey,
                PrivateKey userPrivateKey,
                List<X509Certificate> proxyCertChain,
                PrivateKey proxyPrivateKey) throws GeneralSecurityException {

            long now = Instant.now().getEpochSecond();
            long validStart = now;
            long validEnd = now + validitySeconds;

            String nonceB64 = Base64.getEncoder().encodeToString(challengeNonce);
            Map<String, Object> pwProofMap = new LinkedHashMap<>();
            pwProofMap.put("primaryId", primaryId);
            pwProofMap.put("password", new String(password));
            pwProofMap.put("challengeNonce", nonceB64);
            pwProofMap.put("timestamp", now);
            byte[] encryptedPw = CryptoAsym.eciesEncrypt(asPublicKey, MiniJson.toCanonicalBytes(pwProofMap));
            String encPwB64 = Base64.getEncoder().encodeToString(encryptedPw);

            String userPubB64 = CryptoAsym.encodePublicKeyB64(userPublicKey);
            List<String> chainPem = CertValidator.encodeChainToPemList(proxyCertChain);

            ClaimingCredential unsigned = new ClaimingCredential(
                    primaryId,
                    secondaryIds != null ? List.copyOf(secondaryIds) : List.of(),
                    attributes != null ? new LinkedHashMap<>(attributes) : Map.of(),
                    nonceB64,
                    encPwB64,
                    validStart,
                    validEnd,
                    proxyId,
                    targetAudience != null ? targetAudience : DEFAULT_AUDIENCE,
                    userPubB64,
                    "",
                    chainPem,
                    ""
            );

            String userSig = CryptoAsym.ecdsaSignB64(userPrivateKey, unsigned.canonicalBytesForUserSignature());
            ClaimingCredential withUserSig = new ClaimingCredential(
                    unsigned.primaryId, unsigned.secondaryIds, unsigned.attributes,
                    unsigned.challengeNonceB64, unsigned.encryptedPasswordProofB64,
                    unsigned.validityStart, unsigned.validityEnd,
                    unsigned.proxyId, unsigned.targetAudience,
                    unsigned.userPublicKeyB64, userSig,
                    unsigned.proxyCertChainPem, ""
            );

            String proxySig = CryptoAsym.ecdsaSignB64(proxyPrivateKey, withUserSig.canonicalBytesForProxySignature());
            return new ClaimingCredential(
                    withUserSig.primaryId, withUserSig.secondaryIds, withUserSig.attributes,
                    withUserSig.challengeNonceB64, withUserSig.encryptedPasswordProofB64,
                    withUserSig.validityStart, withUserSig.validityEnd,
                    withUserSig.proxyId, withUserSig.targetAudience,
                    withUserSig.userPublicKeyB64, withUserSig.userSignatureB64,
                    withUserSig.proxyCertChainPem, proxySig
            );
        }

        /**
         * Canonical representation covered by the User's ECDSA signature.
         * Per WA2 Section 2.1.2.1: covers ALL Claiming Credential fields EXCEPT userPublicKey itself
         * (and signature fields).
         */
        public byte[] canonicalBytesForUserSignature() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("primaryId", primaryId);
            m.put("secondaryIds", secondaryIds);
            m.put("attributes", attributes);
            m.put("challengeNonce", challengeNonceB64);
            m.put("encryptedPasswordProof", encryptedPasswordProofB64);
            m.put("validityStart", validityStart);
            m.put("validityEnd", validityEnd);
            m.put("proxyId", proxyId);
            m.put("targetAudience", targetAudience);
            return MiniJson.toCanonicalBytes(m);
        }

        /**
         * Canonical representation covered by the Proxy's ECDSA signature.
         */
        public byte[] canonicalBytesForProxySignature() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("primaryId", primaryId);
            m.put("secondaryIds", secondaryIds);
            m.put("attributes", attributes);
            m.put("challengeNonce", challengeNonceB64);
            m.put("encryptedPasswordProof", encryptedPasswordProofB64);
            m.put("validityStart", validityStart);
            m.put("validityEnd", validityEnd);
            m.put("proxyId", proxyId);
            m.put("targetAudience", targetAudience);
            m.put("userPublicKey", userPublicKeyB64);
            m.put("userSignature", userSignatureB64);
            return MiniJson.toCanonicalBytes(m);
        }

        public String toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("primaryId", primaryId);
            m.put("secondaryIds", secondaryIds);
            m.put("attributes", attributes);
            m.put("challengeNonce", challengeNonceB64);
            m.put("encryptedPasswordProof", encryptedPasswordProofB64);
            m.put("validityStart", validityStart);
            m.put("validityEnd", validityEnd);
            m.put("proxyId", proxyId);
            m.put("targetAudience", targetAudience);
            m.put("userPublicKey", userPublicKeyB64);
            m.put("userSignature", userSignatureB64);
            m.put("proxyCertChain", proxyCertChainPem);
            m.put("proxySignature", proxySignatureB64);
            return MiniJson.toJson(m);
        }

        public static ClaimingCredential fromJson(String json) {
            Map<String, Object> m = MiniJson.parseObject(json);
            return new ClaimingCredential(
                    MiniJson.getString(m, "primaryId"),
                    MiniJson.getStringList(m, "secondaryIds"),
                    MiniJson.getStringMap(m, "attributes"),
                    MiniJson.getString(m, "challengeNonce"),
                    MiniJson.getString(m, "encryptedPasswordProof"),
                    MiniJson.getLong(m, "validityStart"),
                    MiniJson.getLong(m, "validityEnd"),
                    MiniJson.getString(m, "proxyId"),
                    MiniJson.getString(m, "targetAudience"),
                    MiniJson.getString(m, "userPublicKey"),
                    MiniJson.getString(m, "userSignature"),
                    MiniJson.getStringList(m, "proxyCertChain"),
                    MiniJson.getString(m, "proxySignature")
            );
        }
    }

    // =========================================================================
    // Authentication-Proof Credential (JWT-based Ticket: AS -> Proxy -> SS)
    // =========================================================================

    public record VerifiedTokenClaims(
            String jti,
            String issuer,
            String subject,
            String proxyId,
            String proxyPubKeyB64,
            String audience,
            long issuedAt,
            long notBefore,
            long expiresAt,
            String nonceBindingB64,
            Map<String, String> attributes
    ) {}

    public record AuthenticationProofCredential(
            String jwt,
            List<String> asCertChainPem
    ) {
        public static String computeNonceBindingB64(byte[] challengeNonce, String primaryId, String proxyId)
                throws GeneralSecurityException {
            byte[] digest = CryptoAsym.sha256(
                    CryptoAsym.utf8("3S-APC-BIND"),
                    challengeNonce,
                    CryptoAsym.utf8(primaryId),
                    CryptoAsym.utf8(proxyId)
            );
            return Base64.getEncoder().encodeToString(digest);
        }

        public static AuthenticationProofCredential issue(
                String primaryId,
                String proxyId,
                PublicKey proxyLeafPubKey,
                String audience,
                long validityStart,
                long validityEnd,
                byte[] challengeNonce,
                Map<String, String> attributes,
                List<X509Certificate> asCertChain,
                PrivateKey asPrivateKey) throws GeneralSecurityException {

            long now = Instant.now().getEpochSecond();
            String jti = UUID.randomUUID().toString();
            String nonceBinding = computeNonceBindingB64(challengeNonce, primaryId, proxyId);

            Map<String, Object> header = new LinkedHashMap<>();
            header.put("alg", "ES256");
            header.put("typ", "3S-APC+JWT");
            header.put("kid", DEFAULT_ISSUER);

            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("jti", jti);
            payload.put("iss", DEFAULT_ISSUER);
            payload.put("sub", primaryId);
            payload.put("proxyId", proxyId);
            payload.put("proxyPubKey", CryptoAsym.encodePublicKeyB64(proxyLeafPubKey));
            payload.put("aud", audience != null ? audience : DEFAULT_AUDIENCE);
            payload.put("iat", now);
            payload.put("nbf", validityStart);
            payload.put("exp", validityEnd);
            payload.put("nonceBinding", nonceBinding);
            payload.put("attributes", attributes != null ? attributes : Map.of());

            String hdrB64 = CryptoAsym.b64UrlEncode(MiniJson.toCanonicalBytes(header));
            String payB64 = CryptoAsym.b64UrlEncode(MiniJson.toCanonicalBytes(payload));
            String signingInput = hdrB64 + "." + payB64;
            byte[] sig = CryptoAsym.ecdsaSign(asPrivateKey, signingInput.getBytes(StandardCharsets.US_ASCII), "SHA256withECDSA");
            String jwt = signingInput + "." + CryptoAsym.b64UrlEncode(sig);

            return new AuthenticationProofCredential(jwt, CertValidator.encodeChainToPemList(asCertChain));
        }

        public VerifiedTokenClaims verify(X509Certificate trustedRoot,
                                            String expectedAudience,
                                            byte[] expectedChallengeNonceOrNull) throws GeneralSecurityException {
            if (jwt == null || jwt.isBlank()) {
                throw new SecurityException("Missing JWT in Authentication-Proof Credential");
            }
            String[] parts = jwt.split("\\.");
            if (parts.length != 3) {
                throw new SecurityException("Malformed JWT format");
            }

            // 1. Verify AS X.509v3 certificate chain
            List<X509Certificate> asChain = CertValidator.decodeChainFromPemList(asCertChainPem);
            X509Certificate asLeaf = CertValidator.verifyChain(asChain, trustedRoot, DEFAULT_ISSUER);

            // 2. Verify JWT header
            Map<String, Object> hdr = MiniJson.parseObject(new String(CryptoAsym.b64UrlDecode(parts[0]), StandardCharsets.UTF_8));
            if (!"ES256".equals(MiniJson.getString(hdr, "alg"))) {
                throw new SecurityException("Unsupported JWT algorithm: " + hdr.get("alg"));
            }

            // 3. Verify ES256 signature over header.payload
            byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            byte[] sigBytes = CryptoAsym.b64UrlDecode(parts[2]);
            if (!CryptoAsym.ecdsaVerify(asLeaf.getPublicKey(), signingInput, sigBytes, "SHA256withECDSA")) {
                throw new SecurityException("Invalid Authentication Server JWT signature");
            }

            // 4. Parse & validate claims
            Map<String, Object> pay = MiniJson.parseObject(new String(CryptoAsym.b64UrlDecode(parts[1]), StandardCharsets.UTF_8));
            String jti = MiniJson.getString(pay, "jti");
            String iss = MiniJson.getString(pay, "iss");
            String sub = MiniJson.getString(pay, "sub");
            String proxyId = MiniJson.getString(pay, "proxyId");
            String proxyPubKey = MiniJson.getString(pay, "proxyPubKey");
            String aud = MiniJson.getString(pay, "aud");
            long iat = MiniJson.getLong(pay, "iat");
            long nbf = MiniJson.getLong(pay, "nbf");
            long exp = MiniJson.getLong(pay, "exp");
            String nonceBinding = MiniJson.getString(pay, "nonceBinding");
            Map<String, String> attrs = MiniJson.getStringMap(pay, "attributes");

            if (!DEFAULT_ISSUER.equals(iss)) {
                throw new SecurityException("Untrusted token issuer: " + iss);
            }
            if (expectedAudience != null && !expectedAudience.equals(aud)) {
                throw new SecurityException("Token audience mismatch: expected " + expectedAudience + ", got " + aud);
            }

            long now = Instant.now().getEpochSecond();
            if (now + 5 < nbf) {
                throw new SecurityException("Token not yet valid (nbf=" + nbf + ", now=" + now + ")");
            }
            if (now > exp) {
                throw new SecurityException("Token has expired (exp=" + exp + ", now=" + now + ")");
            }
            long span = exp - nbf;
            if (span < MIN_VALIDITY_SECONDS || span > MAX_VALIDITY_SECONDS) {
                throw new SecurityException("Token validity interval outside 30-150s policy: " + span + "s");
            }

            if (expectedChallengeNonceOrNull != null) {
                String expectedBind = computeNonceBindingB64(expectedChallengeNonceOrNull, sub, proxyId);
                if (!expectedBind.equals(nonceBinding)) {
                    throw new SecurityException("Challenge nonce binding mismatch in Authentication-Proof Credential");
                }
            }

            return new VerifiedTokenClaims(jti, iss, sub, proxyId, proxyPubKey, aud, iat, nbf, exp, nonceBinding, attrs);
        }

        public String toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("jwt", jwt);
            m.put("asCertChain", asCertChainPem);
            return MiniJson.toJson(m);
        }

        public static AuthenticationProofCredential fromJson(String json) {
            Map<String, Object> m = MiniJson.parseObject(json);
            return new AuthenticationProofCredential(
                    MiniJson.getString(m, "jwt"),
                    MiniJson.getStringList(m, "asCertChain")
            );
        }
    }
}
