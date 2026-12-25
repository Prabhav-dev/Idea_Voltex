package org.example.ideavoltex.dto;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;
import org.example.ideavoltex.crypto.CipherSuite;

import java.math.BigDecimal;

@Data
public class SignupRequest {

    @NotBlank(message = "Full name is required.")
    @Size(min = 2, max = 80, message = "Name must be between 2 and 80 characters.")
    private String name;

    @NotBlank(message = "Email is required.")
    @Email(message = "Please enter a valid email address.")
    private String email;

    @NotBlank(message = "Password is required.")
    private String password;

    @NotBlank(message = "Account number is required.")
    @Size(min = 6, max = 24, message = "Account number must be 6 to 24 characters.")
    private String accountNumber;

    @DecimalMin(value = "0.00", message = "Initial balance cannot be negative.")
    @DecimalMax(value = "10000000.00", message = "Initial balance exceeds maximum allowed.")
    @Digits(integer = 10, fraction = 2, message = "Balance must have at most 2 decimal places.")
    private BigDecimal walletBalance = BigDecimal.ZERO;

    private CipherSuite preferredCipher = CipherSuite.ASCON_128;
}
