package com.sangiya.security.idor;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Demonstrates OWASP A01 — Broken Access Control (IDOR).
 *
 * GET /idor/vulnerable/{id} — returns any document without ownership check
 * GET /idor/secure/{id}     — enforces ownership check via X-User-Id header
 */
@RestController
@RequestMapping("/idor")
public class DocumentController {

    // document_id → { owner_id, content }
    private static final Map<Long, Map<String, Object>> DOCUMENTS = new ConcurrentHashMap<>();

    static {
        DOCUMENTS.put(1L, Map.of("owner_id", "user-101", "title", "Q4 Budget Report", "content", "Confidential financial data"));
        DOCUMENTS.put(2L, Map.of("owner_id", "user-102", "title", "HR Policy Update", "content", "Internal HR document"));
        DOCUMENTS.put(3L, Map.of("owner_id", "user-101", "title", "Project Roadmap", "content", "Roadmap for 2025 initiatives"));
    }

    /**
     * VULNERABLE: Returns document by ID without verifying that the requester owns it.
     */
    @GetMapping("/vulnerable/{id}")
    public ResponseEntity<Map<String, Object>> vulnerable(
            @PathVariable("id") Long id) {
        Map<String, Object> doc = DOCUMENTS.get(id);
        if (doc == null) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(doc);
    }

    /**
     * SECURE: Verifies that the requester (identified by X-User-Id header)
     * owns the requested document before returning it.
     */
    @GetMapping("/secure/{id}")
    public ResponseEntity<Map<String, Object>> secure(
            @PathVariable("id") Long id,
            @RequestHeader(value = "X-User-Id", defaultValue = "") String requesterId) {

        Map<String, Object> doc = DOCUMENTS.get(id);
        if (doc == null) {
            return ResponseEntity.notFound().build();
        }

        String ownerId = (String) doc.get("owner_id");
        if (!ownerId.equals(requesterId)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Access denied: you do not own this document"));
        }

        return ResponseEntity.ok(doc);
    }
}
