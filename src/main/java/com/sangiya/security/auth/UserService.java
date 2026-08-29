package com.sangiya.security.auth;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages user accounts with both insecure (plaintext) and secure (BCrypt) authentication.
 */
@Service
public class UserService {

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    // Insecure store: username → plaintext password (for demo only)
    private final Map<String, String> insecureStore = new ConcurrentHashMap<>();

    // Secure store: username → BCrypt hash
    private final Map<String, String> secureStore = new ConcurrentHashMap<>();

    public UserService() {
        // Seed demo accounts
        insecureStore.put("alice", "password123");
        insecureStore.put("bob", "secret");

        secureStore.put("alice", encoder.encode("password123"));
        secureStore.put("bob", encoder.encode("secret"));
    }

    /**
     * VULNERABLE: Compares plaintext passwords — insecure authentication.
     */
    public boolean authenticateInsecure(String username, String password) {
        String stored = insecureStore.get(username);
        return stored != null && stored.equals(password);
    }

    /**
     * SECURE: Verifies password against BCrypt hash — timing-safe comparison.
     */
    public boolean authenticateSecure(String username, String password) {
        String hash = secureStore.get(username);
        if (hash == null) {
            return false;
        }
        return encoder.matches(password, hash);
    }

    /**
     * Register a new user with BCrypt-hashed password.
     */
    public void registerSecure(String username, String password) {
        secureStore.put(username, encoder.encode(password));
    }
}
