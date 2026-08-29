package com.sangiya.security.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitFilterTest {

    private RateLimitFilter filter;

    @BeforeEach
    void setUp() {
        filter = new RateLimitFilter();
        filter.resetAll();
    }

    private MockHttpServletRequest buildRequest(String ip) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/rate-limited/resource");
        req.setRemoteAddr(ip);
        return req;
    }

    @Test
    void underLimit_allows10Requests() throws Exception {
        String ip = "10.0.0.1";
        for (int i = 0; i < RateLimitFilter.MAX_REQUESTS; i++) {
            MockHttpServletResponse resp = new MockHttpServletResponse();
            filter.doFilterInternal(buildRequest(ip), resp, new MockFilterChain());
            assertThat(resp.getStatus()).isEqualTo(200);
        }
    }

    @Test
    void overLimit_returns429OnEleventhRequest() throws Exception {
        String ip = "10.0.0.2";
        for (int i = 0; i < RateLimitFilter.MAX_REQUESTS; i++) {
            filter.doFilterInternal(buildRequest(ip), new MockHttpServletResponse(), new MockFilterChain());
        }

        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilterInternal(buildRequest(ip), resp, new MockFilterChain());
        assertThat(resp.getStatus()).isEqualTo(429);
    }

    @Test
    void differentIps_haveIndependentLimits() throws Exception {
        String ip1 = "192.168.1.1";
        String ip2 = "192.168.1.2";

        // Exhaust ip1
        for (int i = 0; i < RateLimitFilter.MAX_REQUESTS; i++) {
            filter.doFilterInternal(buildRequest(ip1), new MockHttpServletResponse(), new MockFilterChain());
        }

        // ip2 should still be allowed
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilterInternal(buildRequest(ip2), resp, new MockFilterChain());
        assertThat(resp.getStatus()).isEqualTo(200);
    }

    @Test
    void rateLimitHeaders_presentOnSuccessfulRequest() throws Exception {
        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilterInternal(buildRequest("10.0.0.3"), resp, new MockFilterChain());

        assertThat(resp.getHeader("X-RateLimit-Limit")).isEqualTo("10");
        assertThat(resp.getHeader("X-RateLimit-Window-Ms")).isEqualTo("10000");
    }

    @Test
    void rateLimitBody_contains429Json() throws Exception {
        String ip = "10.0.0.4";
        for (int i = 0; i < RateLimitFilter.MAX_REQUESTS; i++) {
            filter.doFilterInternal(buildRequest(ip), new MockHttpServletResponse(), new MockFilterChain());
        }

        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilterInternal(buildRequest(ip), resp, new MockFilterChain());
        assertThat(resp.getContentAsString()).contains("Too Many Requests");
    }

    @Test
    void nonRateLimitedPath_isNotFiltered() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/health");
        req.setRemoteAddr("10.0.0.5");
        MockHttpServletResponse resp = new MockHttpServletResponse();

        // shouldNotFilter returns true for /health — doFilter would not be called
        assertThat(filter.shouldNotFilter(req)).isTrue();
    }

    @Test
    void xForwardedFor_usedAsClientIp() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/rate-limited/resource");
        req.setRemoteAddr("127.0.0.1");
        req.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.1");

        // Exhaust limit for the forwarded IP
        for (int i = 0; i < RateLimitFilter.MAX_REQUESTS; i++) {
            MockHttpServletRequest r = new MockHttpServletRequest("GET", "/rate-limited/resource");
            r.setRemoteAddr("127.0.0.1");
            r.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.1");
            filter.doFilterInternal(r, new MockHttpServletResponse(), new MockFilterChain());
        }

        MockHttpServletResponse resp = new MockHttpServletResponse();
        filter.doFilterInternal(req, resp, new MockFilterChain());
        assertThat(resp.getStatus()).isEqualTo(429);
    }
}
