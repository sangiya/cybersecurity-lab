package com.sangiya.security.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthControllerTest {

    private MockMvc mvc;
    private UserService userService;

    @BeforeEach
    void setUp() {
        userService = mock(UserService.class);
        mvc = MockMvcBuilders.standaloneSetup(new AuthController(userService)).build();
    }

    // ── Secure login ──────────────────────────────────────────────────────────

    @Test
    void secureLogin_withValidCredentials_returns200() throws Exception {
        when(userService.authenticateSecure("alice", "password123")).thenReturn(true);

        mvc.perform(post("/auth/login-secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"password123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"))
                .andExpect(jsonPath("$.username").value("alice"));
    }

    @Test
    void secureLogin_withWrongPassword_returns401() throws Exception {
        when(userService.authenticateSecure("alice", "wrong")).thenReturn(false);

        mvc.perform(post("/auth/login-secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value("error"));
    }

    @Test
    void secureLogin_withUnknownUser_returns401() throws Exception {
        when(userService.authenticateSecure("ghost", "any")).thenReturn(false);

        mvc.perform(post("/auth/login-secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ghost\",\"password\":\"any\"}"))
                .andExpect(status().isUnauthorized());
    }

    // ── Insecure login ────────────────────────────────────────────────────────

    @Test
    void insecureLogin_withValidCredentials_returns200() throws Exception {
        when(userService.authenticateInsecure("bob", "secret")).thenReturn(true);

        mvc.perform(post("/auth/login-insecure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"secret\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void insecureLogin_withWrongPassword_returns401() throws Exception {
        when(userService.authenticateInsecure("bob", "bad")).thenReturn(false);

        mvc.perform(post("/auth/login-insecure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"bad\"}"))
                .andExpect(status().isUnauthorized());
    }

    // ── BCrypt verification (using real UserService) ──────────────────────────

    @Test
    void secureLogin_realBcrypt_correctPassword_returns200() throws Exception {
        UserService real = new UserService();
        MockMvc realMvc = MockMvcBuilders.standaloneSetup(new AuthController(real)).build();

        realMvc.perform(post("/auth/login-secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"password123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void secureLogin_realBcrypt_wrongPassword_returns401() throws Exception {
        UserService real = new UserService();
        MockMvc realMvc = MockMvcBuilders.standaloneSetup(new AuthController(real)).build();

        realMvc.perform(post("/auth/login-secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized());
    }
}
