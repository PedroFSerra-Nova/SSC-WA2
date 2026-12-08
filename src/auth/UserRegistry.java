package auth;

import common.CryptoAsym;
import common.MiniJson;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

/**
 * Persistent User Registry for the Authentication Server (WA2 Section 2.1.1).
 *
 * Each registered user record persists:
 * - primaryId (e.g. email)
 * - secondaryIds (usernames / nicknames)
 * - attributes (a1..aN map)
 * - accountStatus (ACTIVE / BLOCKED)
 * - failedAttempts & failedThreshold (lockout policy)
 * - passwordHash (Argon2id), passwordSalt (random 16B), argon2Iterations, argon2MemoryKB, argon2Parallelism
 * - ecdsaPublicKey (Base64 X.509 SPKI)
 * - certChainPath (pointer to X.509v3 certificate chain file)
 */
public class UserRegistry {

    public enum AccountStatus {
        ACTIVE,
        BLOCKED
    }

    public static final class UserRecord {
        public String primaryId;
        public List<String> secondaryIds;
        public Map<String, String> attributes;
        public AccountStatus accountStatus;
        public int failedAttempts;
        public int failedThreshold;
        public String passwordHashB64;
        public String passwordSaltB64;
        public int argon2Iterations;
        public int argon2MemoryKB;
        public int argon2Parallelism;
        public String ecdsaPublicKeyB64;
        public String certChainPath;

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("primaryId", primaryId);
            m.put("secondaryIds", secondaryIds != null ? secondaryIds : List.of());
            m.put("attributes", attributes != null ? attributes : Map.of());
            m.put("accountStatus", accountStatus.name());
            m.put("failedAttempts", failedAttempts);
            m.put("failedThreshold", failedThreshold);
            m.put("passwordHash", passwordHashB64);
            m.put("passwordSalt", passwordSaltB64);
            m.put("argon2Iterations", argon2Iterations);
            m.put("argon2MemoryKB", argon2MemoryKB);
            m.put("argon2Parallelism", argon2Parallelism);
            m.put("ecdsaPublicKey", ecdsaPublicKeyB64);
            m.put("certChainPath", certChainPath);
            return m;
        }

        public static UserRecord fromMap(Map<String, Object> m) {
            UserRecord r = new UserRecord();
            r.primaryId = MiniJson.getString(m, "primaryId");
            r.secondaryIds = new ArrayList<>(MiniJson.getStringList(m, "secondaryIds"));
            r.attributes = new LinkedHashMap<>(MiniJson.getStringMap(m, "attributes"));
            r.accountStatus = AccountStatus.valueOf(MiniJson.getString(m, "accountStatus"));
            r.failedAttempts = (int) MiniJson.getLong(m, "failedAttempts");
            r.failedThreshold = (int) MiniJson.getLong(m, "failedThreshold");
            r.passwordHashB64 = MiniJson.getString(m, "passwordHash");
            r.passwordSaltB64 = MiniJson.getString(m, "passwordSalt");
            r.argon2Iterations = (int) MiniJson.getLong(m, "argon2Iterations");
            r.argon2MemoryKB = (int) MiniJson.getLong(m, "argon2MemoryKB");
            r.argon2Parallelism = (int) MiniJson.getLong(m, "argon2Parallelism");
            r.ecdsaPublicKeyB64 = MiniJson.getString(m, "ecdsaPublicKey");
            r.certChainPath = MiniJson.getString(m, "certChainPath");
            return r;
        }
    }

    private final Path storagePath;
    private final Map<String, UserRecord> users = new LinkedHashMap<>();

    public UserRegistry(Path storagePath) throws IOException {
        this.storagePath = storagePath;
        load();
    }

    public synchronized void load() throws IOException {
        users.clear();
        if (!Files.exists(storagePath)) {
            return;
        }
        String raw = Files.readString(storagePath, StandardCharsets.UTF_8);
        if (raw.isBlank()) return;
        Map<String, Object> root = MiniJson.parseObject(raw);
        Object listObj = root.get("users");
        if (listObj instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> rawMap) {
                    @SuppressWarnings("unchecked")
                    UserRecord rec = UserRecord.fromMap((Map<String, Object>) rawMap);
                    users.put(rec.primaryId, rec);
                }
            }
        }
    }

    private synchronized void persist() throws IOException {
        if (storagePath.getParent() != null) {
            Files.createDirectories(storagePath.getParent());
        }
        List<Map<String, Object>> list = new ArrayList<>(users.size());
        for (UserRecord r : users.values()) {
            list.add(r.toMap());
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("users", list);
        String json = MiniJson.toJson(root);

        Path tmp = storagePath.resolveSibling(storagePath.getFileName().toString() + ".tmp");
        Files.writeString(tmp, json, StandardCharsets.UTF_8);
        Files.move(tmp, storagePath, StandardCopyOption.REPLACE_EXISTING);
    }

    public synchronized void registerUser(
            String primaryId,
            List<String> secondaryIds,
            Map<String, String> attributes,
            char[] password,
            int failedThreshold,
            String ecdsaPublicKeyB64,
            String certChainPath) throws IOException {
        if (primaryId == null || primaryId.isBlank()) {
            throw new IllegalArgumentException("primaryId cannot be empty");
        }
        if (users.containsKey(primaryId)) {
            throw new IllegalStateException("User already registered: " + primaryId);
        }
        if (failedThreshold < 1) {
            throw new IllegalArgumentException("failedThreshold must be >= 1");
        }

        byte[] salt = CryptoAsym.randomBytes(16);
        byte[] hash = CryptoAsym.argon2id(password, salt);

        UserRecord rec = new UserRecord();
        rec.primaryId = primaryId;
        rec.secondaryIds = secondaryIds != null ? new ArrayList<>(secondaryIds) : new ArrayList<>();
        rec.attributes = attributes != null ? new LinkedHashMap<>(attributes) : new LinkedHashMap<>();
        rec.accountStatus = AccountStatus.ACTIVE;
        rec.failedAttempts = 0;
        rec.failedThreshold = failedThreshold;
        rec.passwordHashB64 = Base64.getEncoder().encodeToString(hash);
        rec.passwordSaltB64 = Base64.getEncoder().encodeToString(salt);
        rec.argon2Iterations = CryptoAsym.ARGON2_ITERATIONS;
        rec.argon2MemoryKB = CryptoAsym.ARGON2_MEMORY_KB;
        rec.argon2Parallelism = CryptoAsym.ARGON2_PARALLELISM;
        rec.ecdsaPublicKeyB64 = ecdsaPublicKeyB64;
        rec.certChainPath = certChainPath;

        users.put(primaryId, rec);
        persist();
    }

    public synchronized UserRecord modifyUser(
            String primaryId,
            List<String> newSecondaryIds,
            Map<String, String> newAttributes,
            char[] newPasswordOrNull,
            AccountStatus newStatusOrNull,
            Integer newThresholdOrNull,
            String newPublicKeyB64OrNull,
            String newCertChainPathOrNull) throws IOException {
        UserRecord rec = users.get(primaryId);
        if (rec == null) {
            throw new NoSuchElementException("User not found: " + primaryId);
        }
        if (newSecondaryIds != null) {
            rec.secondaryIds = new ArrayList<>(newSecondaryIds);
        }
        if (newAttributes != null) {
            rec.attributes = new LinkedHashMap<>(newAttributes);
        }
        if (newPasswordOrNull != null && newPasswordOrNull.length > 0) {
            byte[] salt = CryptoAsym.randomBytes(16);
            byte[] hash = CryptoAsym.argon2id(newPasswordOrNull, salt);
            rec.passwordSaltB64 = Base64.getEncoder().encodeToString(salt);
            rec.passwordHashB64 = Base64.getEncoder().encodeToString(hash);
            rec.argon2Iterations = CryptoAsym.ARGON2_ITERATIONS;
            rec.argon2MemoryKB = CryptoAsym.ARGON2_MEMORY_KB;
            rec.argon2Parallelism = CryptoAsym.ARGON2_PARALLELISM;
        }
        if (newStatusOrNull != null) {
            rec.accountStatus = newStatusOrNull;
            if (newStatusOrNull == AccountStatus.ACTIVE) {
                rec.failedAttempts = 0;
            }
        }
        if (newThresholdOrNull != null) {
            if (newThresholdOrNull < 1) throw new IllegalArgumentException("failedThreshold must be >= 1");
            rec.failedThreshold = newThresholdOrNull;
        }
        if (newPublicKeyB64OrNull != null && !newPublicKeyB64OrNull.isBlank()) {
            rec.ecdsaPublicKeyB64 = newPublicKeyB64OrNull;
        }
        if (newCertChainPathOrNull != null && !newCertChainPathOrNull.isBlank()) {
            rec.certChainPath = newCertChainPathOrNull;
        }
        persist();
        return rec;
    }

    public synchronized UserRecord deleteUser(String primaryId) throws IOException {
        UserRecord removed = users.remove(primaryId);
        if (removed == null) {
            throw new NoSuchElementException("User not found: " + primaryId);
        }
        persist();
        return removed;
    }

    public synchronized UserRecord findUser(String primaryId) {
        return users.get(primaryId);
    }

    public synchronized boolean verifyPassword(UserRecord rec, char[] candidatePassword) {
        byte[] salt = Base64.getDecoder().decode(rec.passwordSaltB64);
        byte[] expected = Base64.getDecoder().decode(rec.passwordHashB64);
        byte[] actual = CryptoAsym.argon2id(
                candidatePassword, salt, rec.argon2Iterations, rec.argon2MemoryKB, rec.argon2Parallelism
        );
        return MessageDigest.isEqual(expected, actual);
    }

    public synchronized boolean recordFailedAttempt(String primaryId) throws IOException {
        UserRecord rec = users.get(primaryId);
        if (rec == null) return false;
        rec.failedAttempts++;
        boolean blockedNow = false;
        if (rec.failedAttempts >= rec.failedThreshold) {
            rec.accountStatus = AccountStatus.BLOCKED;
            blockedNow = true;
        }
        persist();
        return blockedNow;
    }

    public synchronized void resetFailedAttempts(String primaryId) throws IOException {
        UserRecord rec = users.get(primaryId);
        if (rec != null && rec.failedAttempts != 0) {
            rec.failedAttempts = 0;
            persist();
        }
    }
}
