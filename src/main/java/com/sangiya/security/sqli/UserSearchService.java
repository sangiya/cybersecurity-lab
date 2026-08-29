package com.sangiya.security.sqli;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

@Service
public class UserSearchService {

    private static final Logger log = LoggerFactory.getLogger(UserSearchService.class);

    private final JdbcTemplate jdbcTemplate;

    public UserSearchService(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * VULNERABLE: Uses string concatenation — susceptible to SQL injection.
     * For demonstration purposes only. Never use in production.
     */
    @SuppressWarnings("SqlSourceToSinkFlow")
    public List<Map<String, Object>> searchVulnerable(String name) {
        // OWASP A03: Injection — string concatenation enables SQL injection
        String sql = "SELECT id, username, role FROM demo_users WHERE username = '" + name + "'";
        log.warn("VULNERABLE SQL executed: {}", sql);
        return jdbcTemplate.queryForList(sql);
    }

    /**
     * SECURE: Uses parameterized query — prevents SQL injection.
     */
    public List<Map<String, Object>> searchSecure(String name) {
        String sql = "SELECT id, username, role FROM demo_users WHERE username = ?";
        return jdbcTemplate.queryForList(sql, name);
    }

    private static final RowMapper<UserRecord> USER_ROW_MAPPER = (rs, rowNum) -> new UserRecord(
            rs.getLong("id"),
            rs.getString("username"),
            rs.getString("role")
    );

    public record UserRecord(Long id, String username, String role) {}
}
