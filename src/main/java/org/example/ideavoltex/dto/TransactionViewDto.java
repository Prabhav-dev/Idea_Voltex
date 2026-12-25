package org.example.ideavoltex.dto;

import org.example.ideavoltex.crypto.CipherSuite;

import java.math.BigDecimal;
import java.time.Instant;

public record TransactionViewDto(
        String id,
        String direction,
        String counterparty,
        BigDecimal amount,
        CipherSuite cipherSuite,
        String note,
        String status,
        Instant timestamp
) {
}
