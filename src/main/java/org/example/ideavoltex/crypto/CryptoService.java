package org.example.ideavoltex.crypto;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AsconAEAD128;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.example.ideavoltex.config.CryptoProperties;
import org.springframework.stereotype.Service;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Audited multi-cipher AEAD encryption service supporting:
 * - ASCON-128 (Bouncy Castle AsconAEAD128)
 * - AES-256-GCM (Java JCA)
 * - ChaCha20-Poly1305 (Java JCA)
 *
 * Every encryption call generates a fresh cryptographically secure random nonce.
 */
@Service
public class CryptoService {

    private static final String ENVELOPE_VERSION = "v1";
    private static final HexFormat HEX = HexFormat.of();

    private final CryptoProperties properties;
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoService(CryptoProperties properties) {
        this.properties = properties;
    }

    public CipherSuite getDefaultCipher() {
        return properties.getDefaultCipher();
    }

    /**
     * Encrypts plaintext into a self-describing envelope:
     * {@code v1:<CIPHER_SUITE>:<NONCE_HEX>:<CIPHERTEXT_AND_TAG_HEX>}
     */
    public String encryptEnvelope(String plaintext, CipherSuite suite, byte[] aad) {
        EncryptedPayload payload = encrypt(plaintext, suite, aad);
        return ENVELOPE_VERSION + ":" + payload.cipherSuite().name() + ":" + payload.nonceHex() + ":" + payload.ciphertextHex();
    }

    public String encryptEnvelope(String plaintext) {
        return encryptEnvelope(plaintext, properties.getDefaultCipher(), null);
    }

    /**
     * Decrypts a self-describing envelope produced by {@link #encryptEnvelope}.
     */
    public String decryptEnvelope(String envelope, byte[] aad) {
        if (envelope == null || envelope.isBlank()) {
            throw new IllegalArgumentException("Encrypted envelope must not be blank.");
        }
        String[] parts = envelope.split(":", -1);
        if (parts.length != 4 || !ENVELOPE_VERSION.equals(parts[0])) {
            throw new IllegalArgumentException("Malformed encrypted envelope format.");
        }
        CipherSuite suite = CipherSuite.fromString(parts[1]);
        return decrypt(parts[3], parts[2], suite, aad);
    }

    public String decryptEnvelope(String envelope) {
        return decryptEnvelope(envelope, null);
    }

    /**
     * Encrypts plaintext with a fresh random nonce and returns structured parts.
     */
    public EncryptedPayload encrypt(String plaintext, CipherSuite suite, byte[] aad) {
        Objects.requireNonNull(plaintext, "Plaintext must not be null");
        CipherSuite targetSuite = suite != null ? suite : properties.getDefaultCipher();

        byte[] nonce = new byte[targetSuite.getNonceBytes()];
        secureRandom.nextBytes(nonce);

        byte[] key = deriveSubkey(targetSuite);
        byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] associatedData = aad != null ? aad : new byte[0];

        byte[] ciphertext = switch (targetSuite) {
            case ASCON_128 -> encryptAscon(plaintextBytes, key, nonce, associatedData);
            case AES_256_GCM -> encryptJca("AES/GCM/NoPadding", new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(targetSuite.getTagBytes() * 8, nonce), plaintextBytes, associatedData);
            case CHACHA20_POLY1305 -> encryptJca("ChaCha20-Poly1305", new SecretKeySpec(key, "ChaCha20"),
                    new IvParameterSpec(nonce), plaintextBytes, associatedData);
        };

        return new EncryptedPayload(targetSuite, HEX.formatHex(nonce), HEX.formatHex(ciphertext));
    }

    /**
     * Decrypts hex-encoded ciphertext and verifies the AEAD authentication tag.
     * Validates hex encoding, nonce length, and minimum ciphertext length.
     */
    public String decrypt(String ciphertextHex, String nonceHex, CipherSuite suite, byte[] aad) {
        CipherSuite targetSuite = suite != null ? suite : properties.getDefaultCipher();
        byte[] nonce = parseValidatedHex(nonceHex, "nonce");
        if (nonce.length != targetSuite.getNonceBytes()) {
            throw new IllegalArgumentException(
                    "Invalid nonce length for " + targetSuite.name() + ": expected " + targetSuite.getNonceBytes() + " bytes, got " + nonce.length);
        }

        byte[] ciphertext = parseValidatedHex(ciphertextHex, "ciphertext");
        if (ciphertext.length < targetSuite.getTagBytes()) {
            throw new IllegalArgumentException(
                    "Ciphertext too short for " + targetSuite.name() + ": minimum " + targetSuite.getTagBytes() + " bytes required.");
        }

        byte[] key = deriveSubkey(targetSuite);
        byte[] associatedData = aad != null ? aad : new byte[0];

        byte[] plaintext = switch (targetSuite) {
            case ASCON_128 -> decryptAscon(ciphertext, key, nonce, associatedData);
            case AES_256_GCM -> decryptJca("AES/GCM/NoPadding", new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(targetSuite.getTagBytes() * 8, nonce), ciphertext, associatedData);
            case CHACHA20_POLY1305 -> decryptJca("ChaCha20-Poly1305", new SecretKeySpec(key, "ChaCha20"),
                    new IvParameterSpec(nonce), ciphertext, associatedData);
        };

        return new String(plaintext, StandardCharsets.UTF_8);
    }

    private byte[] parseValidatedHex(String hex, String fieldName) {
        if (hex == null || hex.isBlank()) {
            throw new IllegalArgumentException("Missing " + fieldName + " hex input.");
        }
        String trimmed = hex.trim();
        if ((trimmed.length() & 1) != 0) {
            throw new IllegalArgumentException("Malformed " + fieldName + " hex: odd length.");
        }
        try {
            return HEX.parseHex(trimmed);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed " + fieldName + " hex encoding.", e);
        }
    }

    private byte[] deriveSubkey(CipherSuite suite) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(properties.getMasterKeyBytes(), "HmacSHA256"));
            byte[] full = mac.doFinal(("VOLTEX-KEY-DERIVATION:" + suite.name()).getBytes(StandardCharsets.UTF_8));
            return Arrays.copyOf(full, suite.getKeyBytes());
        } catch (Exception e) {
            throw new IllegalStateException("Key derivation failed", e);
        }
    }

    private byte[] encryptAscon(byte[] plaintext, byte[] key, byte[] nonce, byte[] aad) {
        try {
            AsconAEAD128 engine = new AsconAEAD128();
            engine.init(true, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
            byte[] out = new byte[engine.getOutputSize(plaintext.length)];
            int len = engine.processBytes(plaintext, 0, plaintext.length, out, 0);
            len += engine.doFinal(out, len);
            return Arrays.copyOf(out, len);
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException("ASCON-128 encryption failed", e);
        }
    }

    private byte[] decryptAscon(byte[] ciphertext, byte[] key, byte[] nonce, byte[] aad) {
        try {
            AsconAEAD128 engine = new AsconAEAD128();
            engine.init(false, new AEADParameters(new KeyParameter(key), 128, nonce, aad));
            byte[] out = new byte[engine.getOutputSize(ciphertext.length)];
            int len = engine.processBytes(ciphertext, 0, ciphertext.length, out, 0);
            len += engine.doFinal(out, len);
            return Arrays.copyOf(out, len);
        } catch (InvalidCipherTextException e) {
            throw new SecurityException("ASCON-128 authentication tag verification failed.", e);
        }
    }

    private byte[] encryptJca(String transformation, SecretKeySpec keySpec, java.security.spec.AlgorithmParameterSpec spec,
                              byte[] plaintext, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance(transformation);
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec);
            if (aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (Exception e) {
            throw new IllegalStateException(transformation + " encryption failed", e);
        }
    }

    private byte[] decryptJca(String transformation, SecretKeySpec keySpec, java.security.spec.AlgorithmParameterSpec spec,
                              byte[] ciphertext, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance(transformation);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, spec);
            if (aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException e) {
            throw new SecurityException(transformation + " authentication tag verification failed.", e);
        } catch (Exception e) {
            throw new SecurityException(transformation + " decryption failed.", e);
        }
    }

    public record EncryptedPayload(CipherSuite cipherSuite, String nonceHex, String ciphertextHex) {
    }
}
