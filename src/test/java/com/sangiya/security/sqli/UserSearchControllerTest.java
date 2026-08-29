package com.sangiya.security.sqli;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class UserSearchControllerTest {

    private MockMvc mvc;
    private UserSearchService userSearchService;

    @BeforeEach
    void setUp() {
        userSearchService = mock(UserSearchService.class);
        mvc = MockMvcBuilders.standaloneSetup(new UserSearchController(userSearchService)).build();
    }

    @Test
    void secureEndpoint_withValidName_returnsUsers() throws Exception {
        when(userSearchService.searchSecure("alice")).thenReturn(
                List.of(Map.of("id", 1L, "username", "alice", "role", "ADMIN"))
        );

        mvc.perform(get("/sqli/secure").param("name", "alice")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value("alice"))
                .andExpect(jsonPath("$[0].role").value("ADMIN"));
    }

    @Test
    void secureEndpoint_withUnknownName_returnsEmptyList() throws Exception {
        when(userSearchService.searchSecure("unknown")).thenReturn(List.of());

        mvc.perform(get("/sqli/secure").param("name", "unknown")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
    }

    @Test
    void vulnerableEndpoint_returnsResponse() throws Exception {
        when(userSearchService.searchVulnerable("' OR 1=1 --")).thenReturn(
                List.of(
                        Map.of("id", 1L, "username", "alice", "role", "ADMIN"),
                        Map.of("id", 2L, "username", "bob", "role", "USER")
                )
        );

        mvc.perform(get("/sqli/vulnerable").param("name", "' OR 1=1 --")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2));
    }

    @Test
    void secureEndpoint_withSqlInjectionInput_returnsEmpty() throws Exception {
        // Parameterized query treats injection as literal string — no results
        when(userSearchService.searchSecure("' OR 1=1 --")).thenReturn(List.of());

        mvc.perform(get("/sqli/secure").param("name", "' OR 1=1 --")
                        .accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
    }
}
