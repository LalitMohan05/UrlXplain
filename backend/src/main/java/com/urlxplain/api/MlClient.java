package com.urlxplain.api;

import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

@Component
public class MlClient {
    private final RestClient client;
    public MlClient(RestClient.Builder builder, @Value("${ml.service.url}") String baseUrl) {
        client = builder.baseUrl(baseUrl).build();
    }
    @SuppressWarnings("unchecked")
    public Map<String, Object> predict(String url) {
        Map<String, Object> response = client.post().uri("/api/ml/predict")
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("url", url))
            .retrieve().body(Map.class);
        if (response == null) throw new IllegalStateException("ML service returned an empty prediction");
        return response;
    }
    @SuppressWarnings("unchecked")
    public Map<String, Object> evaluation() {
        Map<String, Object> response = client.get().uri("/api/ml/evaluation").retrieve().body(Map.class);
        return response == null ? Map.of() : response;
    }
    public boolean healthy() {
        try {
            Map<?, ?> response = client.get().uri("/api/ml/health").retrieve().body(Map.class);
            return response != null && Boolean.TRUE.equals(response.get("model_ready"));
        } catch (Exception ignored) {
            return false;
        }
    }
}
