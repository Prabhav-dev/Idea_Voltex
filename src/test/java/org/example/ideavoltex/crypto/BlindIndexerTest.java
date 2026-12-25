package org.example.ideavoltex.crypto;

import org.example.ideavoltex.config.CryptoProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BlindIndexerTest {

    private BlindIndexer blindIndexer;

    @BeforeEach
    void setUp() {
        CryptoProperties props = new CryptoProperties();
        props.setMasterKeyHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        props.setBlindIndexPepper("test-hmac-pepper-secret-2026");
        blindIndexer = new BlindIndexer(props);
    }

    @Test
    void hmacBlindIndexIsDeterministicAndNormalized() {
        String h1 = blindIndexer.generateBlindIndex("User@Example.COM ");
        String h2 = blindIndexer.generateBlindIndex("user@example.com");
        String h3 = blindIndexer.generateBlindIndex("other@example.com");

        assertEquals(64, h1.length());
        assertEquals(h1, h2);
        assertNotEquals(h1, h3);
    }

    @Test
    void argon2HashAndVerifyWork() {
        String hash = blindIndexer.hashPassword("Str0ng!Pass".toCharArray());
        assertTrue(blindIndexer.verifyPassword(hash, "Str0ng!Pass".toCharArray()));
        assertFalse(blindIndexer.verifyPassword(hash, "Wrong!Pass".toCharArray()));
    }
}
