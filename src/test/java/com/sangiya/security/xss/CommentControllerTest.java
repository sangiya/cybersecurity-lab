package com.sangiya.security.xss;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class CommentControllerTest {

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        // Use real service — testing the encoding behavior directly
        mvc = MockMvcBuilders.standaloneSetup(new CommentController(new CommentService())).build();
    }

    @Test
    void secureEndpoint_encodesScriptTag() throws Exception {
        mvc.perform(post("/xss/secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"comment\":\"<script>alert(1)</script>\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("&lt;script&gt;")))
                .andExpect(content().string(org.hamcrest.Matchers.not(
                        org.hamcrest.Matchers.containsString("<script>"))));
    }

    @Test
    void secureEndpoint_encodesAllDangerousChars() throws Exception {
        mvc.perform(post("/xss/secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"comment\":\"<img src=\\\"x\\\" onerror='alert(1)'>\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("&lt;img")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("&quot;")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("&#x27;")));
    }

    @Test
    void secureEndpoint_normalComment_passesThrough() throws Exception {
        mvc.perform(post("/xss/secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"comment\":\"Hello, world!\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Hello, world!")));
    }

    @Test
    void vulnerableEndpoint_reflectsRawScript() throws Exception {
        mvc.perform(post("/xss/vulnerable")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"comment\":\"<script>alert(1)</script>\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("<script>alert(1)</script>")));
    }

    @Test
    void secureEndpoint_ampersandEncoded() throws Exception {
        mvc.perform(post("/xss/secure")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"comment\":\"AT&T and B&W\"}"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("AT&amp;T")));
    }
}
