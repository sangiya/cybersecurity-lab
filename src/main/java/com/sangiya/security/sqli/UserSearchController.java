package com.sangiya.security.sqli;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Demonstrates OWASP A03 — Injection (SQL Injection).
 *
 * GET /sqli/vulnerable?name=  — Uses string concatenation (insecure)
 * GET /sqli/secure?name=      — Uses parameterized query (secure)
 */
@RestController
@RequestMapping("/sqli")
public class UserSearchController {

    private final UserSearchService userSearchService;

    public UserSearchController(UserSearchService userSearchService) {
        this.userSearchService = userSearchService;
    }

    @GetMapping("/vulnerable")
    public ResponseEntity<List<Map<String, Object>>> vulnerable(
            @RequestParam("name") String name) {
        List<Map<String, Object>> results = userSearchService.searchVulnerable(name);
        return ResponseEntity.ok(results);
    }

    @GetMapping("/secure")
    public ResponseEntity<List<Map<String, Object>>> secure(
            @RequestParam("name") String name) {
        List<Map<String, Object>> results = userSearchService.searchSecure(name);
        return ResponseEntity.ok(results);
    }
}
