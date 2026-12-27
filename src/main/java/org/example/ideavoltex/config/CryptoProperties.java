package org.example.ideavoltex.config;

import jakarta.annotation.PostConstruct;
import lombok.Getter;
import lombok.Setter;
import org.example.ideavoltex.crypto.CipherSuite;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Externalized cryptographic configuration loaded from environment variables.
 */
@Getter
@Setter
@Configuration
@ConfigurationProperties(prefix = "voltex.crypto")
public class CryptoProperties {

    private static final Logger log = LoggerFactory.getLogger(CryptoProperties.class);

    /**
     * 256-bit (64 hex chars) master key from VOLTEX_MASTER_KEY.
     */
    private String masterKeyHex;

    /**
     * Dedicated HMAC-SHA256 pepper from VOLTEX_BLIND_INDEX_PEPPER.
     */
    private String blindIndexPepper;

    /**
     * Default AEAD cipher suite when none is specified by the user/request.
     */
    private CipherSuite defaultCipher = CipherSuite.ASCON_128;

    /**
     * Must be false in production so missing/weak keys fail fast on startup.
     */
    private boolean allowDevDefaults = true;

    @PostConstruct
    void validate() {
        if (masterKeyHex == null || masterKeyHex.isBlank()) {
            throw new IllegalStateException("VOLTEX_MASTER_KEY (voltex.crypto.master-key-hex) must be configured.");
        }
        byte[] keyBytes = getMasterKeyBytes();
        if (keyBytes.length < 32) {
            throw new IllegalStateException("VOLTEX_MASTER_KEY must provide at least 32 bytes.");
        }
        if (blindIndexPepper == null || blindIndexPepper.trim().getBytes(StandardCharsets.UTF_8).length < 16) {
            throw new IllegalStateException("VOLTEX_BLIND_INDEX_PEPPER must be at least 16 bytes.");
        }
        if (!allowDevDefaults && masterKeyHex.startsWith("0011223344556677")) {
            throw new IllegalStateException("Refusing to start in production with dev default master key.");
        }
        if (masterKeyHex.startsWith("0011223344556677")) {
            log.warn("Using development default cryptographic keys. Set VOLTEX_MASTER_KEY and VOLTEX_BLIND_INDEX_PEPPER in production!");
        }
    }

    public byte[] getMasterKeyBytes() {
        String trimmed = masterKeyHex.trim();
        if (trimmed.length() >= 64 && trimmed.matches("^[0-9a-fA-F]+$") && (trimmed.length() & 1) == 0) {
            return HexFormat.of().parseHex(trimmed);
        }
        byte[] raw = trimmed.getBytes(StandardCharsets.UTF_8);
        if (raw.length < 16) {
            throw new IllegalStateException("VOLTEX_MASTER_KEY must be at least 64 hex chars or 16+ characters.");
        }
        try {
            return MessageDigest.getInstance("SHA-256").digest(raw);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public byte[] getBlindIndexPepperBytes() {
        return blindIndexPepper.trim().getBytes(StandardCharsets.UTF_8);
    }
}
