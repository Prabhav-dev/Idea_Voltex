package org.example.ideavoltex.dto;

import org.example.ideavoltex.crypto.CipherSuite;

import java.math.BigDecimal;

public record DashboardProfileDto(
        String name,
        String email,
        String accountNumber,
        String maskedAccountNumber,
        BigDecimal balance,
        CipherSuite preferredCipher
) {
}
