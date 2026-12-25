package org.example.ideavoltex.security;

import org.example.ideavoltex.crypto.BlindIndexer;
import org.example.ideavoltex.model.User;
import org.example.ideavoltex.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Loads authenticated users via HMAC-SHA256 blind index lookup.
 */
@Service
public class VoltexUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;
    private final BlindIndexer blindIndexer;

    public VoltexUserDetailsService(UserRepository userRepository, BlindIndexer blindIndexer) {
        this.userRepository = userRepository;
        this.blindIndexer = blindIndexer;
    }

    @Override
    public UserDetails loadUserByUsername(String rawIdentifier) throws UsernameNotFoundException {
        if (rawIdentifier == null || rawIdentifier.isBlank()) {
            throw new UsernameNotFoundException("Invalid credentials");
        }
        String blindIndex = blindIndexer.generateBlindIndex(rawIdentifier);
        User user = userRepository.findByBlindIndex(blindIndex)
                .orElseThrow(() -> new UsernameNotFoundException("Invalid credentials"));

        return new VoltexUserDetails(user.getId(), user.getBlindIndex(), user.getPasswordHash());
    }
}
