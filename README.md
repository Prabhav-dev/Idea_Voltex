# IDEA_VOLTEX: Multi-Cipher AEAD Encrypted Vault & Transfer System

A Spring Boot 3.4 / Java 21 encrypted digital wallet and ledger application featuring **multi-cipher Authenticated Encryption with Associated Data (AEAD)**, **HMAC-SHA256 blind indexing**, **Argon2id password hashing**, **Spring Security session/CSRF protection**, and an interactive **3D Vault UI**.

## Security Architecture

- **Multi-Cipher AEAD (Bouncy Castle & Java JCA):**
  - `ASCON-128` (Bouncy Castle `AsconAEAD128` — NIST SP 800-232 lightweight AEAD)
  - `AES-256-GCM` (Java JCA — NIST SP 800-38D)
  - `ChaCha20-Poly1305` (Java JCA — RFC 8439)
  - Every encryption operation generates a fresh cryptographically random nonce (`SecureRandom`) and derives domain-separated subkeys via HMAC-SHA256 from `VOLTEX_MASTER_KEY`.
  - Ciphertext hex, nonce length, and authentication tags are strictly validated on decryption, with Associated Data (AAD) binding balances and transfers to their owners.
- **HMAC-SHA256 Blind Indexing:**
  - Normalized email and account identifiers are indexed deterministically using `HmacSHA256` with `VOLTEX_BLIND_INDEX_PEPPER`, enabling O(1) lookups without storing plaintext PII in searchable fields.
- **Authentication & Access Control:**
  - Spring Security form login with Argon2id (`argon2-jvm`) password hashing, dummy hash verification to mitigate timing/enumeration side-channels, strong password policy enforcement, CSRF protection, session fixation migration, secure logout invalidation, and per-IP rate limiting.
- **Transfer Integrity:**
  - Sender identity is derived exclusively from the authenticated Spring Security principal (`@AuthenticationPrincipal`).
  - Monetary amounts and balances use `BigDecimal` (2 decimal places), server-side balance verification, receiver authorization, self-transfer prevention, and optimistic locking (`@Version`) with optional MongoDB multi-document transactions.

## Tech Stack

- **Backend:** Java 21, Spring Boot 3.4.3, Spring Security, Spring Data MongoDB, Bean Validation
- **Cryptography:** Bouncy Castle (`bcprov-jdk18on` 1.80), Java JCA, Argon2id (`argon2-jvm`)
- **Frontend:** Thymeleaf, custom 3D HTML5 Canvas cryptographic lattice, 3D perspective glassmorphic cards
- **Deployment:** Docker, Render Blueprint (`render.yaml`), GitHub Actions CI

## Local Setup

1. Copy `.env.example` to `.env` and set your `MONGODB_URI`, `VOLTEX_MASTER_KEY` (64 hex chars), and `VOLTEX_BLIND_INDEX_PEPPER`.
2. Run tests:
   ```bash
   ./mvnw test
   ```
3. Start the application:
   ```bash
   ./mvnw spring-boot:run
   ```

## Deploying to Render

This repository includes a `Dockerfile` and `render.yaml` Blueprint:
1. Push the repository to GitHub.
2. Create a new **Blueprint** or **Web Service (Docker)** on Render pointing to the repository.
3. Set `MONGODB_URI` (e.g. MongoDB Atlas connection string) and ensure `VOLTEX_ALLOW_DEV_DEFAULTS=false`.
4. Render automatically monitors `/healthz`.
