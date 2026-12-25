package org.example.ideavoltex.crypto;

import lombok.Getter;

import java.util.Arrays;
import java.util.Locale;

/**
 * Supported Authenticated Encryption with Associated Data (AEAD) cipher suites.
 */
@Getter
public enum CipherSuite {

    ASCON_128("ASCON-128", "NIST SP 800-232 Lightweight AEAD (Bouncy Castle)", 16, 16, 16),
    AES_256_GCM("AES-256-GCM", "NIST SP 800-38D Hardware-Accelerated AEAD", 32, 12, 16),
    CHACHA20_POLY1305("ChaCha20-Poly1305", "RFC 8439 Constant-Time Stream AEAD", 32, 12, 16);

    private final String displayName;
    private final String description;
    private final int keyBytes;
    private final int nonceBytes;
    private final int tagBytes;

    CipherSuite(String displayName, String description, int keyBytes, int nonceBytes, int tagBytes) {
        this.displayName = displayName;
        this.description = description;
        this.keyBytes = keyBytes;
        this.nonceBytes = nonceBytes;
        this.tagBytes = tagBytes;
    }

    public static CipherSuite fromString(String value) {
        if (value == null || value.isBlank()) {
            return ASCON_128;
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        return Arrays.stream(values())
                .filter(c -> c.name().equals(normalized) || c.displayName.equalsIgnoreCase(value.trim()))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unsupported cipher suite: " + value));
    }
}
