package org.example.ideavoltex.security;

import org.example.ideavoltex.crypto.BlindIndexer;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Spring Security PasswordEncoder backed by Argon2id in {@link BlindIndexer}.
 */
@Component
public class Argon2PasswordEncoder implements PasswordEncoder {

    private final BlindIndexer blindIndexer;

    public Argon2PasswordEncoder(BlindIndexer blindIndexer) {
        this.blindIndexer = blindIndexer;
    }

    @Override
    public String encode(CharSequence rawPassword) {
        return blindIndexer.hashPassword(rawPassword.toString().toCharArray());
    }

    @Override
    public boolean matches(CharSequence rawPassword, String encodedPassword) {
        if (rawPassword == null || encodedPassword == null) {
            blindIndexer.verifyDummy(null);
            return false;
        }
        return blindIndexer.verifyPassword(encodedPassword, rawPassword.toString().toCharArray());
    }
}
