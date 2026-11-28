package com.urlxplain.api;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.client.ResourceAccessException;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(ApiController.class)
class ApiControllerTest {
    @Autowired MockMvc mvc;
    @MockBean ScanService scans;
    @MockBean ScanRepository repository;
    @MockBean MlClient ml;

    @Test void rejectsMissingUrlWithBadRequest() throws Exception {
        mvc.perform(post("/api/v1/scans").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }
    @Test void mapsMlUnavailableToServiceUnavailable() throws Exception {
        when(scans.scan(any())).thenThrow(new ResourceAccessException("connection refused"));
        mvc.perform(post("/api/v1/scans").contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://example.com\"}"))
                .andExpect(status().isServiceUnavailable());
    }
}
