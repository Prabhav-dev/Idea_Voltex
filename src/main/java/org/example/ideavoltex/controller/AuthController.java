package org.example.ideavoltex.controller;

import jakarta.validation.Valid;
import org.example.ideavoltex.crypto.CipherSuite;
import org.example.ideavoltex.dto.DashboardProfileDto;
import org.example.ideavoltex.dto.SignupRequest;
import org.example.ideavoltex.dto.TransactionViewDto;
import org.example.ideavoltex.security.VoltexUserDetails;
import org.example.ideavoltex.service.AuthService;
import org.example.ideavoltex.service.TransactionService;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Handles login, registration, and authenticated dashboard rendering.
 */
@Controller
public class AuthController {

    private final AuthService authService;
    private final TransactionService transactionService;

    public AuthController(AuthService authService, TransactionService transactionService) {
        this.authService = authService;
        this.transactionService = transactionService;
    }

    @GetMapping("/")
    public String home(@AuthenticationPrincipal VoltexUserDetails principal) {
        return principal != null ? "redirect:/dashboard" : "redirect:/login";
    }

    @GetMapping("/login")
    public String showLoginPage(@AuthenticationPrincipal VoltexUserDetails principal) {
        if (principal != null) {
            return "redirect:/dashboard";
        }
        return "login";
    }

    @GetMapping("/signup")
    public String showSignupPage(Model model, @AuthenticationPrincipal VoltexUserDetails principal) {
        if (principal != null) {
            return "redirect:/dashboard";
        }
        if (!model.containsAttribute("signupRequest")) {
            model.addAttribute("signupRequest", new SignupRequest());
        }
        model.addAttribute("ciphers", CipherSuite.values());
        return "signup";
    }

    @PostMapping("/signup")
    public String handleRegistration(@Valid @ModelAttribute("signupRequest") SignupRequest signupRequest,
                                     BindingResult bindingResult,
                                     RedirectAttributes redirectAttributes,
                                     Model model) {
        if (bindingResult.hasErrors()) {
            String errors = bindingResult.getAllErrors().stream()
                    .map(e -> e.getDefaultMessage())
                    .collect(Collectors.joining(" "));
            model.addAttribute("errorMessage", errors);
            model.addAttribute("ciphers", CipherSuite.values());
            return "signup";
        }

        try {
            authService.registerUser(signupRequest);
            redirectAttributes.addAttribute("registered", "true");
            return "redirect:/login";
        } catch (IllegalArgumentException e) {
            model.addAttribute("errorMessage", e.getMessage());
            model.addAttribute("ciphers", CipherSuite.values());
            return "signup";
        }
    }

    @GetMapping("/dashboard")
    public String showDashboard(Model model, @AuthenticationPrincipal VoltexUserDetails principal) {
        DashboardProfileDto profile = authService.getProfile(principal.getBlindIndex());
        List<TransactionViewDto> history = transactionService.getHistoryForUser(principal.getBlindIndex());

        model.addAttribute("profile", profile);
        model.addAttribute("transactions", history);
        model.addAttribute("ciphers", CipherSuite.values());
        return "dashboard";
    }

    @PostMapping("/dashboard/cipher")
    public String updateCipherPreference(@RequestParam CipherSuite preferredCipher,
                                         @AuthenticationPrincipal VoltexUserDetails principal,
                                         RedirectAttributes redirectAttributes) {
        authService.updatePreferredCipher(principal.getBlindIndex(), preferredCipher);
        redirectAttributes.addFlashAttribute("cipherUpdated", preferredCipher.getDisplayName());
        return "redirect:/dashboard";
    }
}
