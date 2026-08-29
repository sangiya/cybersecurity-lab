package com.sangiya.security.xss;

import org.springframework.stereotype.Service;

/**
 * Demonstrates OWASP A03 — Cross-Site Scripting (XSS).
 */
@Service
public class CommentService {

    /**
     * VULNERABLE: Returns raw user input without encoding — reflected XSS.
     * For demonstration purposes only. Never use in production.
     */
    public String processVulnerable(String comment) {
        // OWASP A03: Raw reflection of user input enables script injection
        return "<div class=\"comment\">" + comment + "</div>";
    }

    /**
     * SECURE: HTML-encodes user input before reflecting it — prevents XSS.
     */
    public String processSecure(String comment) {
        String encoded = htmlEncode(comment);
        return "<div class=\"comment\">" + encoded + "</div>";
    }

    /**
     * HTML entity encoding: replaces the five dangerous characters with their
     * safe entity equivalents. This is the minimal allowlist needed to prevent
     * HTML injection and reflected XSS.
     */
    static String htmlEncode(String input) {
        if (input == null) {
            return "";
        }
        return input
                .replace("&", "&amp;")   // must be first
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;");
    }
}
