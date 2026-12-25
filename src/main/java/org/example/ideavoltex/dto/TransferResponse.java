package org.example.ideavoltex.dto;

import org.example.ideavoltex.crypto.CipherSuite;

import java.math.BigDecimal;
import java.time.Instant;

public record TransferResponse(
        String transactionId,
        String direction,
        String counterparty,
        BigDecimal amount,
        BigDecimal updatedBalance,
        CipherSuite cipherSuite,
        String status,
        Instant timestamp
) {
}
