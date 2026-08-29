package com.sangiya.security.xss;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Demonstrates OWASP A03 — Cross-Site Scripting (XSS).
 *
 * POST /xss/vulnerable  — reflects raw input (insecure)
 * POST /xss/secure      — HTML-encodes input (secure)
 */
@RestController
@RequestMapping("/xss")
public class CommentController {

    private final CommentService commentService;

    public CommentController(CommentService commentService) {
        this.commentService = commentService;
    }

    @PostMapping(value = "/vulnerable", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> vulnerable(@RequestBody Map<String, String> body) {
        String comment = body.getOrDefault("comment", "");
        return ResponseEntity.ok(commentService.processVulnerable(comment));
    }

    @PostMapping(value = "/secure", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> secure(@RequestBody Map<String, String> body) {
        String comment = body.getOrDefault("comment", "");
        return ResponseEntity.ok(commentService.processSecure(comment));
    }
}
