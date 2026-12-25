package org.example.ideavoltex.service;

import org.example.ideavoltex.crypto.BlindIndexer;
import org.example.ideavoltex.crypto.CipherSuite;
import org.example.ideavoltex.crypto.CryptoService;
import org.example.ideavoltex.dto.DashboardProfileDto;
import org.example.ideavoltex.dto.SignupRequest;
import org.example.ideavoltex.model.User;
import org.example.ideavoltex.repository.UserRepository;
import org.example.ideavoltex.security.PasswordPolicyValidator;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

/**
 * Handles user registration, profile decryption, and cipher preference management.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final CryptoService cryptoService;
    private final BlindIndexer blindIndexer;
    private final PasswordPolicyValidator passwordPolicyValidator;

    public AuthService(UserRepository userRepository,
                       CryptoService cryptoService,
                       BlindIndexer blindIndexer,
                       PasswordPolicyValidator passwordPolicyValidator) {
        this.userRepository = userRepository;
        this.cryptoService = cryptoService;
        this.blindIndexer = blindIndexer;
        this.passwordPolicyValidator = passwordPolicyValidator;
    }

    public void registerUser(SignupRequest request) {
        List<String> passwordErrors = passwordPolicyValidator.validate(request.getPassword());
        if (!passwordErrors.isEmpty()) {
            throw new IllegalArgumentException(String.join(" ", passwordErrors));
        }

        String normalizedEmail = request.getEmail().trim().toLowerCase(Locale.ROOT);
        String emailBlindIndex = blindIndexer.generateBlindIndex(normalizedEmail);
        String normalizedAccount = request.getAccountNumber().trim().toUpperCase(Locale.ROOT);
        String accountBlindIndex = blindIndexer.generateBlindIndex("ACCT:" + normalizedAccount);

        if (userRepository.findByBlindIndex(emailBlindIndex).isPresent()
                || userRepository.findByAccountBlindIndex(accountBlindIndex).isPresent()) {
            throw new IllegalArgumentException("Registration could not be completed with the provided details.");
        }

        CipherSuite suite = request.getPreferredCipher() != null
                ? request.getPreferredCipher()
                : cryptoService.getDefaultCipher();

        BigDecimal initialBalance = request.getWalletBalance() != null
                ? request.getWalletBalance().setScale(2, RoundingMode.HALF_UP)
                : BigDecimal.ZERO.setScale(2, RoundingMode.HALF_UP);

        byte[] balanceAad = emailBlindIndex.getBytes(StandardCharsets.UTF_8);

        User user = new User();
        user.setBlindIndex(emailBlindIndex);
        user.setAccountBlindIndex(accountBlindIndex);
        user.setName(cryptoService.encryptEnvelope(request.getName().trim(), suite, null));
        user.setEmail(cryptoService.encryptEnvelope(normalizedEmail, suite, null));
        user.setEncryptedAccountNumber(cryptoService.encryptEnvelope(normalizedAccount, suite, null));
        user.setEncryptedBalance(cryptoService.encryptEnvelope(initialBalance.toPlainString(), suite, balanceAad));
        user.setPasswordHash(blindIndexer.hashPassword(request.getPassword().toCharArray()));
        user.setPreferredCipher(suite);
        user.setCreatedAt(Instant.now());

        userRepository.save(user);
    }

    public DashboardProfileDto getProfile(String blindIndex) {
        User user = userRepository.findByBlindIndex(blindIndex)
                .orElseThrow(() -> new SecurityException("Authenticated user record not found."));

        String name = cryptoService.decryptEnvelope(user.getName());
        String email = cryptoService.decryptEnvelope(user.getEmail());
        String accountNumber = cryptoService.decryptEnvelope(user.getEncryptedAccountNumber());
        BigDecimal balance = decryptBalance(user);

        return new DashboardProfileDto(
                name,
                email,
                accountNumber,
                maskAccountNumber(accountNumber),
                balance,
                user.getPreferredCipher() != null ? user.getPreferredCipher() : cryptoService.getDefaultCipher()
        );
    }

    public BigDecimal decryptBalance(User user) {
        byte[] aad = user.getBlindIndex().getBytes(StandardCharsets.UTF_8);
        String raw = cryptoService.decryptEnvelope(user.getEncryptedBalance(), aad);
        return new BigDecimal(raw).setScale(2, RoundingMode.HALF_UP);
    }

    public String encryptBalance(User user, BigDecimal balance, CipherSuite suite) {
        byte[] aad = user.getBlindIndex().getBytes(StandardCharsets.UTF_8);
        return cryptoService.encryptEnvelope(balance.setScale(2, RoundingMode.HALF_UP).toPlainString(), suite, aad);
    }

    public void updatePreferredCipher(String blindIndex, CipherSuite suite) {
        User user = userRepository.findByBlindIndex(blindIndex)
                .orElseThrow(() -> new SecurityException("Authenticated user record not found."));
        user.setPreferredCipher(suite);
        userRepository.save(user);
    }

    private String maskAccountNumber(String accountNumber) {
        if (accountNumber == null || accountNumber.length() <= 4) {
            return "****";
        }
        return "*".repeat(accountNumber.length() - 4) + accountNumber.substring(accountNumber.length() - 4);
    }
}
