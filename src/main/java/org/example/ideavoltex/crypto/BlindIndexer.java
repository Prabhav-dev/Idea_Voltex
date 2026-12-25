package org.example.ideavoltex.crypto;

import de.mkammerer.argon2.Argon2;
import de.mkammerer.argon2.Argon2Factory;
import org.example.ideavoltex.config.CryptoProperties;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Provides HMAC-SHA256 deterministic blind indexing and Argon2id password hashing.
 */
@Service
public class BlindIndexer {

    private static final HexFormat HEX = HexFormat.of();

    private final CryptoProperties properties;
    private final Argon2 argon2 = Argon2Factory.create(Argon2Factory.Argon2Types.ARGON2id);

    /**
     * Precomputed dummy Argon2id hash used to equalize authentication timing
     * when a user record does not exist.
     */
    private final String dummyHash;

    public BlindIndexer(CryptoProperties properties) {
        this.properties = properties;
        char[] dummy = "voltex-dummy-timing-guard".toCharArray();
        try {
            this.dummyHash = argon2.hash(4, 32768, 1, dummy);
        } finally {
            argon2.wipeArray(dummy);
        }
    }

    /**
     * Generates a deterministic HMAC-SHA256 blind index for normalized identifiers (e.g. email).
     */
    public String generateBlindIndex(String rawIdentifier) {
        if (rawIdentifier == null || rawIdentifier.isBlank()) {
            throw new IllegalArgumentException("Identifier for blind indexing must not be blank.");
        }
        String normalized = rawIdentifier.trim().toLowerCase(Locale.ROOT);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(properties.getBlindIndexPepperBytes(), "HmacSHA256"));
            byte[] digest = mac.doFinal(normalized.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(digest);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 blind indexing failed", e);
        }
    }

    /**
     * Verifies a password against an Argon2id hash and wipes the char array.
     */
    public boolean verifyPassword(String hash, char[] password) {
        try {
            if (hash == null || hash.isBlank() || password == null) {
                argon2.verify(dummyHash, "invalid".toCharArray());
                return false;
            }
            return argon2.verify(hash, password);
        } finally {
            if (password != null) {
                argon2.wipeArray(password);
            }
        }
    }

    /**
     * Performs a dummy Argon2id verification to prevent user enumeration via timing side-channels.
     */
    public void verifyDummy(char[] password) {
        try {
            argon2.verify(dummyHash, password != null ? password : "invalid".toCharArray());
        } finally {
            if (password != null) {
                argon2.wipeArray(password);
            }
        }
    }

    /**
     * Hashes a password with Argon2id (4 iterations, 32 MiB memory, 1 thread) and wipes the char array.
     */
    public String hashPassword(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password must not be empty.");
        }
        try {
            return argon2.hash(4, 32768, 1, password);
        } finally {
            argon2.wipeArray(password);
        }
    }
}
