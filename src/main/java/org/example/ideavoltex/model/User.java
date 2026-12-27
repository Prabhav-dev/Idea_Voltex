package org.example.ideavoltex.model;

import lombok.Data;
import org.example.ideavoltex.crypto.CipherSuite;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.Version;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * MongoDB entity for the 'users' collection.
 * Sensitive PII and financial fields are stored as AEAD-encrypted envelopes;
 * deterministic HMAC-SHA256 blind indexes support O(1) lookups without decryption.
 */
@Data
@Document(collection = "users")
public class User {

    @Id
    private String id;

    @Version
    private Long version;

    /** AEAD-encrypted user full name. */
    private String name;

    /** AEAD-encrypted email address. */
    private String email;

    /** HMAC-SHA256 blind index of the normalized email address. */
    @Indexed(unique = true)
    private String blindIndex;

    /** Argon2id password hash. */
    private String passwordHash;

    /** AEAD-encrypted account number. */
    private String encryptedAccountNumber;

    /** HMAC-SHA256 blind index of the normalized account number. */
    @Indexed(unique = true, sparse = true)
    private String accountBlindIndex;

    /** AEAD-encrypted BigDecimal wallet balance (bound with blindIndex as AAD). */
    private String encryptedBalance;

    /** User's preferred AEAD cipher suite for new encryptions. */
    private CipherSuite preferredCipher = CipherSuite.ASCON_128;

    private Instant createdAt;
}
