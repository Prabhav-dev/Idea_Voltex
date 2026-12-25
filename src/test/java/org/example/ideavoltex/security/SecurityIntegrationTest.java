package org.example.ideavoltex.security;

import org.example.ideavoltex.controller.TransactionController;
import org.example.ideavoltex.crypto.CipherSuite;
import org.example.ideavoltex.dto.TransferRequest;
import org.example.ideavoltex.dto.TransferResponse;
import org.example.ideavoltex.repository.UserRepository;
import org.example.ideavoltex.service.TransactionService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.math.BigDecimal;
import java.time.Instant;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(controllers = {TransactionController.class, org.example.ideavoltex.controller.HealthController.class})
@Import({
        org.example.ideavoltex.config.SecurityConfig.class,
        org.example.ideavoltex.config.CryptoProperties.class,
        org.example.ideavoltex.crypto.BlindIndexer.class,
        Argon2PasswordEncoder.class,
        VoltexUserDetailsService.class,
        RateLimitingFilter.class
})
class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private TransactionService transactionService;

    @MockitoBean
    private UserRepository userRepository;

    @Test
    void healthzIsPublic() throws Exception {
        mockMvc.perform(get("/healthz"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void unauthenticatedTransferRedirectsToLogin() throws Exception {
        mockMvc.perform(post("/api/transactions/send")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"receiver\":\"b@example.com\",\"amount\":10.00}"))
                .andExpect(status().is3xxRedirection());
    }

    @Test
    void missingCsrfTokenIsForbidden() throws Exception {
        VoltexUserDetails principal = new VoltexUserDetails("id1", "blind-sender", "hash");
        mockMvc.perform(post("/api/transactions/send")
                        .with(user(principal))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"receiver\":\"b@example.com\",\"amount\":10.00}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void authenticatedTransferWithCsrfDerivesSenderFromSession() throws Exception {
        VoltexUserDetails principal = new VoltexUserDetails("id1", "blind-sender", "hash");
        when(transactionService.sendMoneySecurely(eq("blind-sender"), any(TransferRequest.class)))
                .thenReturn(new TransferResponse(
                        "tx-100", "SENT", "b***@example.com",
                        new BigDecimal("50.00"), new BigDecimal("950.00"),
                        CipherSuite.ASCON_128, "COMPLETED", Instant.now()));

        mockMvc.perform(post("/api/transactions/send")
                        .with(user(principal))
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"sender\":\"forged-attacker\",\"receiver\":\"b@example.com\",\"amount\":50.00}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.transactionId").value("tx-100"))
                .andExpect(jsonPath("$.cipherSuite").value("ASCON_128"));
    }
}
