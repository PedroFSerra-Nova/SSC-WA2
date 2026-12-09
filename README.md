# 3S+ – Secure Streaming Solution (Part II / WA2)

**Computer Systems Security (CSS) – 2026/2027**  
**NOVA School of Science and Technology (FCT NOVA)**

## Authors
- **Rodrigo Oliveira** – 79869 – [@Rodrigo-Oliveira-NOVA](https://github.com/Rodrigo-Oliveira-NOVA)
- **Pedro Serra** – 79871 – [@PedroFSerra-Nova](https://github.com/PedroFSerra-Nova)

---

## Architecture Overview (`3S+` v2.0)

`3S+` extends WA1's TCP-based MP4 streaming architecture with full authentication, X.509v3 PKI trust, TLS 1.3-inspired ciphersuite negotiation, authenticated ephemeral ECDH key exchange, and AEAD streaming:

1. **Pre-Provisioned 3-Tier X.509v3 PKI (`src/pki/`):**
   - Root CA (`CN=3S-Root-CA`) → Intermediate CA (`CN=3S-Intermediate-CA`) → leaf certificates (`secp256r1`, `SHA256withECDSA`) for `AuthServer`, `StreamServer`, `Proxy`, `Admin`, and enrolled users.
2. **Authentication Server (`src/auth/AuthServer.java`) – Extended Kerberos v5 Model:**
   - **Persistent User Registry (`UserRegistry`):** Stores primary ID (email), secondary IDs, custom attributes, account status (`ACTIVE`/`BLOCKED`), failed-attempt counter & lockout threshold, **Argon2id** password verifier + 16B random salt, ECDSA public key, and user X.509v3 certificate chain path.
   - **`MGMT API` (`TYPE_10` / `TYPE_11`):** ECIES-encrypted + ECDSA-signed `REGISTER`, `MODIFY`, `DELETE`, and `GET` operations.
   - **`AUTH API` (`TYPE_20` / `TYPE_21`):** Strict **2-message** exchange (`ClaimingCredential` → JWT-style `AuthenticationProofCredential` with `ES256` signature, 30–150s validity bounds, challenge nonce binding, replay protection, and automatic account lockout).
3. **Secure Proxy (`src/proxy/ProxySocketServer.java`, `ProxyAuthenticator.java`):**
   - Authenticates users with `AuthServer`, caches/refreshes JWT credentials, runs the 3-step authenticated ECDH handshake with `StreamServer`, decrypts media blocks, verifies monotonic sequence numbers & epoch ratchets, serves MP4 to a local browser (`http://localhost:8080/`), and prints all Section 4 metrics.
4. **Secure Stream Server (`src/server/StreamServer.java`):**
   - Validates JWT `AuthenticationProofCredential` + Proxy X.509v3 chain & ECDSA signature, negotiates policy-compliant ciphersuites with anti-downgrade `transcriptHash`, performs ephemeral ECDH + RFC 5869 HKDF key separation, confirms keys via `Type 3 ClientFinished`, streams AEAD `Type 4` blocks, executes mid-stream `Type 6 REKEY` epoch ratcheting every 256 blocks, and terminates with authenticated `Type 5 END`.
   - **Supported TLS 1.3-Inspired Ciphersuites:**
     - `TLS_AES_128_GCM_SHA256` (`0x1301`) – Mandatory
     - `TLS_AES_256_GCM_SHA384` (`0x1302`) – Recommended
     - `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) – Recommended

---

## Project Structure

```text
SSC-WA2/
├── lib/
│   └── bcprov-jdk18on-1.86.jar   # Bouncy Castle provider (Argon2id, ECIES, ECDSA, X.509v3)
├── media/
│   └── sample.mp4                # Sample MP4 media file for streaming & demos
├── scripts/
│   ├── build.ps1 / build.sh      # Clean build helper scripts (Windows / Linux & macOS)
│   └── run-tests.ps1 / .sh       # Build + run full automated verification & benchmarks
├── src/
│   ├── auth/                     # Authentication Server, MGMT Client, User Registry (MS1, MS2)
│   ├── proxy/                    # Secure Proxy & AS Auth Client (MS3, MS5, MS6)
│   ├── server/                   # Secure Stream Server & policy engine (MS4, MS5, MS7, MS8)
│   ├── pki/                      # 3-tier X.509v3 PKI generator & certificate chain validator
│   ├── crypto/                   # Ciphersuites, ECDH+HKDF key schedule, AEAD, ECIES, ECDSA, Argon2id
│   ├── protocol/                 # 3S+ v2.0 framing, Claiming/Proof Credentials, Handshake payloads
│   ├── util/                     # HTTP line parser & canonical JSON serializer/parser
│   └── tests/                    # Automated security, functional & benchmark suite (ProtocolTest)
├── pki/                          # Runtime-generated certificates & keys (gitignored)
└── data/                         # Runtime-generated user registry (gitignored)
```

---

## Compilation

Run from the repository root (`SSC-WA2/`):

**Quick Script (Windows PowerShell):**
```powershell
.\scripts\build.ps1
```

**Quick Script (Linux / macOS):**
```bash
./scripts/build.sh
```

**Manual `javac` (Windows PowerShell / CMD):**
```powershell
mkdir bin -Force
javac -cp "lib/*" -d bin -sourcepath src src/pki/PkiSetup.java src/auth/AuthServer.java src/auth/MgmtClient.java src/server/StreamServer.java src/proxy/ProxySocketServer.java src/tests/ProtocolTest.java
```

**Manual `javac` (Linux / macOS):**
```bash
mkdir -p bin
javac -cp "lib/*" -d bin -sourcepath src src/pki/PkiSetup.java src/auth/AuthServer.java src/auth/MgmtClient.java src/server/StreamServer.java src/proxy/ProxySocketServer.java src/tests/ProtocolTest.java
```
*(Note: replace `;` with `:` in `-cp "bin;lib/*"` on Linux/macOS.)*

---

## Step-by-Step Execution (Local Demo & Browser Playback)

### 1. Bootstrap PKI (Root CA, Intermediate CA, Entity Chains)
```powershell
java -cp "bin;lib/*" pki.PkiSetup pki
```

### 2. Terminal 1 — Start Authentication Server
```powershell
java -cp "bin;lib/*" auth.AuthServer 8443 pki data/users.json
```

### 3. Terminal 2 — Register / Manage Users via `MgmtClient`
```powershell
# Register user
java -cp "bin;lib/*" auth.MgmtClient localhost 8443 pki register alice@fct.unl.pt "AlicePass!2026" alice role=viewer,tier=hd 3

# Query user status
java -cp "bin;lib/*" auth.MgmtClient localhost 8443 pki get alice@fct.unl.pt

# Modify user (e.g. unblock account or change attributes)
java -cp "bin;lib/*" auth.MgmtClient localhost 8443 pki modify alice@fct.unl.pt --status ACTIVE --attr role=vip

# Delete user
# java -cp "bin;lib/*" auth.MgmtClient localhost 8443 pki delete alice@fct.unl.pt
```

### 4. Terminal 3 — Start Secure Stream Server
```powershell
java -cp "bin;lib/*" server.StreamServer 8081 media pki TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256,TLS_AES_128_GCM_SHA256
```

### 5. Terminal 4 — Start Secure Proxy & Stream in Browser
With pre-authenticated CLI user:
```powershell
java -cp "bin;lib/*" proxy.ProxySocketServer 8080 localhost 8081 localhost 8443 pki alice@fct.unl.pt "AlicePass!2026" alice role=viewer
```
*(Or omit the user arguments to authenticate interactively via the web form at `http://localhost:8080/`.)*

Open **`http://localhost:8080/`** in your browser, enter `sample.mp4`, and click **Stream Video**.  
After playback finishes, the Proxy terminal prints the Section 4 metrics (encrypted blocks received, decrypted blocks forwarded, observed throughput in KB/s & MB/s, and decrypted size vs. original file size).

---

## Automated Verification, Security Tests & Benchmarks

Run the full self-contained test suite (`MS1`–`MS8`, PKI checks, account lockout, replay/downgrade/ECDH MitM/tampering attacks, E2E streaming across all 3 ciphersuites with mid-stream `REKEY`, and performance benchmarks):
```powershell
.\scripts\run-tests.ps1
# or directly:
java -cp "bin;lib/*" -ea tests.ProtocolTest
```

### Live Network Attack Simulator
Against running `AuthServer` (8443) and `StreamServer` (8081):
```powershell
java -cp "bin;lib/*" tests.ProtocolTest attack 127.0.0.1 8081 127.0.0.1 8443 pki
```
