package com.sangiya.security.ratelimit;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Protected resource subject to rate limiting (10 requests / 10 seconds per IP).
 */
@RestController
@RequestMapping("/rate-limited")
public class RateLimitController {

    @GetMapping("/resource")
    public ResponseEntity<Map<String, String>> getResource() {
        return ResponseEntity.ok(Map.of(
                "status", "ok",
                "message", "Rate-limited resource accessed successfully"
        ));
    }
}
