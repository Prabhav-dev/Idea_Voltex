package org.example.ideavoltex.model;

import lombok.Data;
import org.example.ideavoltex.crypto.CipherSuite;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * MongoDB entity for the 'transactions' collection.
 * Stores AEAD-encrypted transfer amounts with per-transaction random nonces
 * and explicit cipher suite metadata.
 */
@Data
@Document(collection = "transactions")
public class Transaction {

    @Id
    private String id;

    @Indexed
    private String senderId;

    @Indexed
    private String receiverId;

    /** Hex-encoded AEAD ciphertext + tag of the BigDecimal transfer amount. */
    private String encryptedAmount;

    /** Hex-encoded random nonce unique to this transaction. */
    private String nonce;

    /** AEAD cipher suite used to encrypt this transaction. */
    private CipherSuite cipherSuite;

    /** Optional AEAD-encrypted transfer note/memo. */
    private String encryptedNote;

    private String status;

    private Instant timestamp;
}
