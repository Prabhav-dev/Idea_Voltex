package org.example.ideavoltex.dto;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.math.BigDecimal;

@Data
public class TransferRequest {

    @NotBlank(message = "Receiver email or account number is required.")
    private String receiver;

    @NotNull(message = "Transfer amount is required.")
    @DecimalMin(value = "0.01", message = "Transfer amount must be at least 0.01.")
    @DecimalMax(value = "1000000.00", message = "Transfer amount exceeds per-transaction limit.")
    @Digits(integer = 10, fraction = 2, message = "Amount must have at most 2 decimal places.")
    private BigDecimal amount;

    private String cipherSuite;

    @Size(max = 140, message = "Note must be 140 characters or fewer.")
    private String note;
}
