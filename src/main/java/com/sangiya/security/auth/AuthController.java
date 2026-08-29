package com.sangiya.security.auth;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Demonstrates OWASP A07 — Identification and Authentication Failures.
 *
 * POST /auth/login-insecure — plaintext password comparison (insecure)
 * POST /auth/login-secure   — BCrypt verification (secure)
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserService userService;

    public AuthController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/login-insecure")
    public ResponseEntity<Map<String, String>> loginInsecure(@RequestBody Map<String, String> body) {
        String username = body.getOrDefault("username", "");
        String password = body.getOrDefault("password", "");

        if (userService.authenticateInsecure(username, password)) {
            return ResponseEntity.ok(Map.of(
                    "status", "ok",
                    "message", "Authenticated (insecure plaintext comparison)",
                    "username", username
            ));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("status", "error", "message", "Invalid credentials"));
    }

    @PostMapping("/login-secure")
    public ResponseEntity<Map<String, String>> loginSecure(@RequestBody Map<String, String> body) {
        String username = body.getOrDefault("username", "");
        String password = body.getOrDefault("password", "");

        if (userService.authenticateSecure(username, password)) {
            return ResponseEntity.ok(Map.of(
                    "status", "ok",
                    "message", "Authenticated (BCrypt verification)",
                    "username", username
            ));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("status", "error", "message", "Invalid credentials"));
    }
}
