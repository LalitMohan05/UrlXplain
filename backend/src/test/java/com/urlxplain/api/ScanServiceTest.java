package com.urlxplain.api;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ScanServiceTest {
    @Test void rejectsMalformedUrlBeforeCallingMl() {
        ScanRepository repository = mock(ScanRepository.class);
        MlClient ml = mock(MlClient.class);
        ScanService service = new ScanService(repository, ml, new ObjectMapper());
        assertThrows(IllegalArgumentException.class, () -> service.scan(new ScanRequest("not a url ???", "WEB_DASHBOARD")));
        verifyNoInteractions(ml);
    }
    @Test void callsMlAndPersistsTheScan() {
        ScanRepository repository = mock(ScanRepository.class);
        MlClient ml = mock(MlClient.class);
        when(ml.predict("https://example.com")).thenReturn(new HashMap<>(Map.of(
                "normalized_url", "https://example.com", "prediction", "Legitimate", "risk_score", 5,
                "risk_level", "Low", "phishing_probability", 0.05, "model_used", "Random Forest",
                "top_indicators", List.of(), "extracted_features", Map.of())));
        when(repository.save(any())).thenAnswer(invocation -> invocation.getArgument(0));
        ScanService service = new ScanService(repository, ml, new ObjectMapper());
        assertEquals("Legitimate", service.scan(new ScanRequest("https://example.com", "WEB_DASHBOARD")).get("prediction"));
        verify(repository).save(any(ScanRecord.class));
    }
    @Test void rejectsUnsupportedSourceBeforeCallingMl() {
        MlClient ml = mock(MlClient.class);
        ScanService service = new ScanService(mock(ScanRepository.class), ml, new ObjectMapper());
        assertThrows(IllegalArgumentException.class, () -> service.scan(new ScanRequest("https://example.com", "OTHER")));
        verifyNoInteractions(ml);
    }
}
