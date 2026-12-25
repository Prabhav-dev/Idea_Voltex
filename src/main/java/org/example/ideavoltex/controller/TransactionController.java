package org.example.ideavoltex.controller;

import jakarta.validation.Valid;
import org.example.ideavoltex.dto.TransactionViewDto;
import org.example.ideavoltex.dto.TransferRequest;
import org.example.ideavoltex.dto.TransferResponse;
import org.example.ideavoltex.security.VoltexUserDetails;
import org.example.ideavoltex.service.TransactionService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * REST API for authenticated, AEAD-encrypted wallet transfers and history.
 * Sender identity is always derived from the authenticated Spring Security principal.
 */
@RestController
@RequestMapping("/api/transactions")
public class TransactionController {

    private final TransactionService transactionService;

    public TransactionController(TransactionService transactionService) {
        this.transactionService = transactionService;
    }

    @GetMapping
    public ResponseEntity<List<TransactionViewDto>> listTransactions(
            @AuthenticationPrincipal VoltexUserDetails principal) {
        return ResponseEntity.ok(transactionService.getHistoryForUser(principal.getBlindIndex()));
    }

    @PostMapping("/send")
    public ResponseEntity<?> send(@Valid @RequestBody TransferRequest request,
                                  BindingResult bindingResult,
                                  @AuthenticationPrincipal VoltexUserDetails principal) {
        if (bindingResult.hasErrors()) {
            String message = bindingResult.getAllErrors().stream()
                    .map(e -> e.getDefaultMessage())
                    .collect(Collectors.joining(" "));
            return ResponseEntity.badRequest().body(Map.of("error", message));
        }

        try {
            TransferResponse response = transactionService.sendMoneySecurely(principal.getBlindIndex(), request);
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (SecurityException e) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("error", e.getMessage()));
        }
    }
}
