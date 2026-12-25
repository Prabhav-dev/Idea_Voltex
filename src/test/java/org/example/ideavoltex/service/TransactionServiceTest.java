package org.example.ideavoltex.service;

import org.example.ideavoltex.config.CryptoProperties;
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
import org.example.ideavoltex.security.PasswordPolicyValidator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TransactionServiceTest {

    @Mock
    private TransactionRepository transactionRepository;
    @Mock
    private UserRepository userRepository;

    private CryptoService cryptoService;
    private BlindIndexer blindIndexer;
    private AuthService authService;
    private TransactionService transactionService;

    private User sender;
    private User receiver;

    @BeforeEach
    void setUp() {
        CryptoProperties props = new CryptoProperties();
        props.setMasterKeyHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        props.setBlindIndexPepper("test-hmac-pepper-secret-2026");
        props.setDefaultCipher(CipherSuite.ASCON_128);

        cryptoService = new CryptoService(props);
        blindIndexer = new BlindIndexer(props);
        authService = new AuthService(userRepository, cryptoService, blindIndexer, new PasswordPolicyValidator());
        transactionService = new TransactionService(transactionRepository, userRepository, cryptoService, blindIndexer, authService);

        sender = buildUser("sender@example.com", "VTX1001", new BigDecimal("1000.00"));
        receiver = buildUser("receiver@example.com", "VTX1002", new BigDecimal("250.00"));
    }

    private User buildUser(String email, String acct, BigDecimal balance) {
        User u = new User();
        String bi = blindIndexer.generateBlindIndex(email);
        u.setId("id-" + acct);
        u.setBlindIndex(bi);
        u.setAccountBlindIndex(blindIndexer.generateBlindIndex("ACCT:" + acct));
        u.setEmail(cryptoService.encryptEnvelope(email));
        u.setName(cryptoService.encryptEnvelope("User " + acct));
        u.setEncryptedAccountNumber(cryptoService.encryptEnvelope(acct));
        u.setEncryptedBalance(cryptoService.encryptEnvelope(balance.toPlainString(), CipherSuite.ASCON_128, bi.getBytes(StandardCharsets.UTF_8)));
        u.setPreferredCipher(CipherSuite.ASCON_128);
        return u;
    }

    @Test
    void transfersFundsWithBigDecimalPrecisionAndUpdatesBalances() {
        when(userRepository.findByBlindIndex(sender.getBlindIndex())).thenReturn(Optional.of(sender));
        when(userRepository.findByBlindIndex(receiver.getBlindIndex())).thenReturn(Optional.of(receiver));
        when(transactionRepository.save(any(Transaction.class))).thenAnswer(inv -> {
            Transaction t = inv.getArgument(0);
            t.setId("tx-1");
            return t;
        });

        TransferRequest req = new TransferRequest();
        req.setReceiver("receiver@example.com");
        req.setAmount(new BigDecimal("125.50"));
        req.setCipherSuite("AES_256_GCM");
        req.setNote("Rent split");

        TransferResponse res = transactionService.sendMoneySecurely(sender.getBlindIndex(), req);

        assertEquals("tx-1", res.transactionId());
        assertEquals(new BigDecimal("125.50"), res.amount());
        assertEquals(new BigDecimal("874.50"), res.updatedBalance());
        assertEquals(CipherSuite.AES_256_GCM, res.cipherSuite());
        assertEquals(new BigDecimal("874.50"), authService.decryptBalance(sender));
        assertEquals(new BigDecimal("375.50"), authService.decryptBalance(receiver));
    }

    @Test
    void rejectsInsufficientBalanceAndSelfTransfer() {
        when(userRepository.findByBlindIndex(sender.getBlindIndex())).thenReturn(Optional.of(sender));
        when(userRepository.findByBlindIndex(receiver.getBlindIndex())).thenReturn(Optional.of(receiver));

        TransferRequest overdraw = new TransferRequest();
        overdraw.setReceiver("receiver@example.com");
        overdraw.setAmount(new BigDecimal("5000.00"));
        assertThrows(IllegalArgumentException.class, () ->
                transactionService.sendMoneySecurely(sender.getBlindIndex(), overdraw));

        TransferRequest self = new TransferRequest();
        self.setReceiver("sender@example.com");
        self.setAmount(new BigDecimal("10.00"));
        assertThrows(IllegalArgumentException.class, () ->
                transactionService.sendMoneySecurely(sender.getBlindIndex(), self));
    }

    @Test
    void decryptsTransactionHistoryForSenderAndReceiver() {
        byte[] aad = (sender.getBlindIndex() + ":" + receiver.getBlindIndex()).getBytes(StandardCharsets.UTF_8);
        CryptoService.EncryptedPayload payload = cryptoService.encrypt("42.25", CipherSuite.CHACHA20_POLY1305, aad);

        Transaction tx = new Transaction();
        tx.setId("tx-99");
        tx.setSenderId(sender.getBlindIndex());
        tx.setReceiverId(receiver.getBlindIndex());
        tx.setEncryptedAmount(payload.ciphertextHex());
        tx.setNonce(payload.nonceHex());
        tx.setCipherSuite(CipherSuite.CHACHA20_POLY1305);
        tx.setStatus("COMPLETED");

        when(transactionRepository.findBySenderIdOrReceiverIdOrderByTimestampDesc(receiver.getBlindIndex(), receiver.getBlindIndex()))
                .thenReturn(List.of(tx));
        when(userRepository.findByBlindIndex(sender.getBlindIndex())).thenReturn(Optional.of(sender));

        List<TransactionViewDto> history = transactionService.getHistoryForUser(receiver.getBlindIndex());
        assertEquals(1, history.size());
        assertEquals("RECEIVED", history.get(0).direction());
        assertEquals(new BigDecimal("42.25"), history.get(0).amount());
        assertEquals(CipherSuite.CHACHA20_POLY1305, history.get(0).cipherSuite());
    }
}
