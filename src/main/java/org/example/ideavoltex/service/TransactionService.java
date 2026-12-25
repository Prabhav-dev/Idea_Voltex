package org.example.ideavoltex.service;

import org.example.ideavoltex.crypto.BlindIndexer;
import org.example.ideavoltex.crypto.CipherSuite;
import org.example.ideavoltex.crypto.CryptoService;
import org.example.ideavoltex.dto.TransactionViewDto;
import org.example.ideavoltex.dto.TransferRequest;
import org.example.ideavoltex.dto.TransferResponse;
import org.example.ideavoltex.model.Transaction;
import org.example.ideavoltex.model.User;
import org.example.ideavoltex.repository.TransactionRepository;
import org.example.ideavoltex.repository.UserRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Handles authenticated money transfers with BigDecimal precision,
 * balance checks, receiver authorization, and multi-cipher AEAD encryption.
 */
@Service
public class TransactionService {

    private final TransactionRepository transactionRepository;
    private final UserRepository userRepository;
    private final CryptoService cryptoService;
    private final BlindIndexer blindIndexer;
    private final AuthService authService;

    public TransactionService(TransactionRepository transactionRepository,
                              UserRepository userRepository,
                              CryptoService cryptoService,
                              BlindIndexer blindIndexer,
                              AuthService authService) {
        this.transactionRepository = transactionRepository;
        this.userRepository = userRepository;
        this.cryptoService = cryptoService;
        this.blindIndexer = blindIndexer;
        this.authService = authService;
    }

    @Transactional
    public TransferResponse sendMoneySecurely(String senderBlindIndex, TransferRequest request) {
        if (senderBlindIndex == null || senderBlindIndex.isBlank()) {
            throw new SecurityException("Authenticated sender is required.");
        }
        if (request.getAmount() == null || request.getAmount().compareTo(BigDecimal.ZERO) <= 0) {
            throw new IllegalArgumentException("Transfer amount must be greater than zero.");
        }

        BigDecimal amount = request.getAmount().setScale(2, RoundingMode.HALF_UP);

        User sender = userRepository.findByBlindIndex(senderBlindIndex)
                .orElseThrow(() -> new SecurityException("Sender account not found."));

        User receiver = resolveReceiver(request.getReceiver())
                .orElseThrow(() -> new IllegalArgumentException("Receiver account not found or unauthorized."));

        if (sender.getBlindIndex().equals(receiver.getBlindIndex())) {
            throw new IllegalArgumentException("Cannot transfer funds to your own account.");
        }

        BigDecimal senderBalance = authService.decryptBalance(sender);
        if (senderBalance.compareTo(amount) < 0) {
            throw new IllegalArgumentException("Insufficient wallet balance.");
        }

        BigDecimal receiverBalance = authService.decryptBalance(receiver);
        BigDecimal updatedSenderBalance = senderBalance.subtract(amount);
        BigDecimal updatedReceiverBalance = receiverBalance.add(amount);

        CipherSuite suite = (request.getCipherSuite() != null && !request.getCipherSuite().isBlank())
                ? CipherSuite.fromString(request.getCipherSuite())
                : (sender.getPreferredCipher() != null ? sender.getPreferredCipher() : cryptoService.getDefaultCipher());

        sender.setEncryptedBalance(authService.encryptBalance(sender, updatedSenderBalance, suite));
        receiver.setEncryptedBalance(authService.encryptBalance(
                receiver,
                updatedReceiverBalance,
                receiver.getPreferredCipher() != null ? receiver.getPreferredCipher() : suite));

        userRepository.save(sender);
        userRepository.save(receiver);

        byte[] txAad = (sender.getBlindIndex() + ":" + receiver.getBlindIndex()).getBytes(StandardCharsets.UTF_8);
        CryptoService.EncryptedPayload encryptedAmount = cryptoService.encrypt(amount.toPlainString(), suite, txAad);

        Transaction tx = new Transaction();
        tx.setSenderId(sender.getBlindIndex());
        tx.setReceiverId(receiver.getBlindIndex());
        tx.setEncryptedAmount(encryptedAmount.ciphertextHex());
        tx.setNonce(encryptedAmount.nonceHex());
        tx.setCipherSuite(suite);
        if (request.getNote() != null && !request.getNote().isBlank()) {
            tx.setEncryptedNote(cryptoService.encryptEnvelope(request.getNote().trim(), suite, txAad));
        }
        tx.setStatus("COMPLETED");
        tx.setTimestamp(Instant.now());

        Transaction saved = transactionRepository.save(tx);
        String receiverDisplay = maskEmail(cryptoService.decryptEnvelope(receiver.getEmail()));

        return new TransferResponse(
                saved.getId(),
                "SENT",
                receiverDisplay,
                amount,
                updatedSenderBalance,
                suite,
                saved.getStatus(),
                saved.getTimestamp()
        );
    }

    public List<TransactionViewDto> getHistoryForUser(String userBlindIndex) {
        return transactionRepository
                .findBySenderIdOrReceiverIdOrderByTimestampDesc(userBlindIndex, userBlindIndex)
                .stream()
                .map(tx -> toViewDto(tx, userBlindIndex))
                .toList();
    }

    private Optional<User> resolveReceiver(String rawReceiver) {
        if (rawReceiver == null || rawReceiver.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawReceiver.trim();
        Optional<User> byEmail = userRepository.findByBlindIndex(blindIndexer.generateBlindIndex(trimmed));
        if (byEmail.isPresent()) {
            return byEmail;
        }
        String acctIndex = blindIndexer.generateBlindIndex("ACCT:" + trimmed.toUpperCase(Locale.ROOT));
        return userRepository.findByAccountBlindIndex(acctIndex);
    }

    private TransactionViewDto toViewDto(Transaction tx, String currentUserBlindIndex) {
        boolean isSent = currentUserBlindIndex.equals(tx.getSenderId());
        String direction = isSent ? "SENT" : "RECEIVED";
        String counterpartyIndex = isSent ? tx.getReceiverId() : tx.getSenderId();

        String counterpartyDisplay = userRepository.findByBlindIndex(counterpartyIndex)
                .map(u -> maskEmail(cryptoService.decryptEnvelope(u.getEmail())))
                .orElse("Unknown Vault");

        byte[] txAad = (tx.getSenderId() + ":" + tx.getReceiverId()).getBytes(StandardCharsets.UTF_8);
        CipherSuite suite = tx.getCipherSuite() != null ? tx.getCipherSuite() : CipherSuite.ASCON_128;

        BigDecimal amount = new BigDecimal(
                cryptoService.decrypt(tx.getEncryptedAmount(), tx.getNonce(), suite, txAad)
        ).setScale(2, RoundingMode.HALF_UP);

        String note = null;
        if (tx.getEncryptedNote() != null && !tx.getEncryptedNote().isBlank()) {
            note = cryptoService.decryptEnvelope(tx.getEncryptedNote(), txAad);
        }

        return new TransactionViewDto(
                tx.getId(),
                direction,
                counterpartyDisplay,
                amount,
                suite,
                note,
                tx.getStatus(),
                tx.getTimestamp()
        );
    }

    private String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at - 1);
    }
}
