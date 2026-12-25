package org.example.ideavoltex.crypto;

import org.example.ideavoltex.config.CryptoProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class CryptoServiceTest {

    private CryptoService cryptoService;

    @BeforeEach
    void setUp() {
        CryptoProperties props = new CryptoProperties();
        props.setMasterKeyHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        props.setBlindIndexPepper("test-pepper-at-least-16-bytes");
        props.setDefaultCipher(CipherSuite.ASCON_128);
        cryptoService = new CryptoService(props);
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void roundTripEncryptDecryptWithAad(CipherSuite suite) {
        byte[] aad = "user-blind-index".getBytes(StandardCharsets.UTF_8);
        String plaintext = "1250.75";

        CryptoService.EncryptedPayload payload = cryptoService.encrypt(plaintext, suite, aad);
        assertEquals(suite, payload.cipherSuite());
        assertEquals(suite.getNonceBytes() * 2, payload.nonceHex().length());

        String decrypted = cryptoService.decrypt(payload.ciphertextHex(), payload.nonceHex(), suite, aad);
        assertEquals(plaintext, decrypted);
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void generatesUniqueRandomNonces(CipherSuite suite) {
        CryptoService.EncryptedPayload p1 = cryptoService.encrypt("100.00", suite, null);
        CryptoService.EncryptedPayload p2 = cryptoService.encrypt("100.00", suite, null);

        assertNotEquals(p1.nonceHex(), p2.nonceHex());
        assertNotEquals(p1.ciphertextHex(), p2.ciphertextHex());
    }

    @ParameterizedTest
    @EnumSource(CipherSuite.class)
    void rejectsTamperedCiphertextAndWrongAad(CipherSuite suite) {
        byte[] aad = "context-a".getBytes(StandardCharsets.UTF_8);
        CryptoService.EncryptedPayload payload = cryptoService.encrypt("999.99", suite, aad);

        // Wrong AAD
        assertThrows(SecurityException.class, () ->
                cryptoService.decrypt(payload.ciphertextHex(), payload.nonceHex(), suite,
                        "context-b".getBytes(StandardCharsets.UTF_8)));

        // Flip last hex char of tag
        String ct = payload.ciphertextHex();
        char flipped = ct.charAt(ct.length() - 1) == 'a' ? 'b' : 'a';
        String tampered = ct.substring(0, ct.length() - 1) + flipped;

        assertThrows(SecurityException.class, () ->
                cryptoService.decrypt(tampered, payload.nonceHex(), suite, aad));
    }

    @Test
    void rejectsMalformedHexAndInvalidLengths() {
        assertThrows(IllegalArgumentException.class, () ->
                cryptoService.decrypt("zzzz", "00".repeat(16), CipherSuite.ASCON_128, null));

        assertThrows(IllegalArgumentException.class, () ->
                cryptoService.decrypt("abc", "00".repeat(16), CipherSuite.ASCON_128, null));

        // Too short ciphertext (< 16-byte tag)
        assertThrows(IllegalArgumentException.class, () ->
                cryptoService.decrypt("00112233", "00".repeat(16), CipherSuite.ASCON_128, null));

        // Wrong nonce length for ASCON_128 (expects 16 bytes, given 12)
        assertThrows(IllegalArgumentException.class, () ->
                cryptoService.decrypt("00".repeat(20), "00".repeat(12), CipherSuite.ASCON_128, null));
    }

    @Test
    void envelopeRoundTripAndMalformedRejection() {
        String envelope = cryptoService.encryptEnvelope("Aarav Sharma", CipherSuite.CHACHA20_POLY1305, null);
        assertTrue(envelope.startsWith("v1:CHACHA20_POLY1305:"));
        assertEquals("Aarav Sharma", cryptoService.decryptEnvelope(envelope));

        assertThrows(IllegalArgumentException.class, () -> cryptoService.decryptEnvelope("invalid-envelope"));
    }
}
