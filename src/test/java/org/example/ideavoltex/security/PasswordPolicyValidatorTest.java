package org.example.ideavoltex.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PasswordPolicyValidatorTest {

    private final PasswordPolicyValidator validator = new PasswordPolicyValidator();

    @Test
    void acceptsCompliantPassword() {
        assertTrue(validator.validate("Voltex#2026").isEmpty());
    }

    @Test
    void rejectsWeakPasswords() {
        assertFalse(validator.validate("short").isEmpty());
        assertFalse(validator.validate("alllowercase1!").isEmpty());
        assertFalse(validator.validate("ALLUPPERCASE1!").isEmpty());
        assertFalse(validator.validate("NoDigitsHere!").isEmpty());
        assertFalse(validator.validate("NoSpecialChar1").isEmpty());
    }
}
