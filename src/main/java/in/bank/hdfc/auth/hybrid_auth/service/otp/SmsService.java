package in.bank.hdfc.auth.hybrid_auth.service.otp;


import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.util.Map;

@Service
public class SmsService {

    private final RestTemplate restTemplate;

    @Value("${fast2sms.api.key}")
    private String apiKey;

    private static final String FAST2SMS_URL =
            "https://www.fast2sms.com/dev/bulkV2";

    public SmsService(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    public void sendOtp(String mobile, String otp) { //Method 'sendOtp(java.lang.String, java.lang.String)' is never used  Parameter 'mobile' is never used

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.set("authorization", apiKey);

        Map<String, Object> body = Map.of(
                "route", "otp",
                "variables_values", otp,
                "numbers", "8638990307"
        );

        HttpEntity<Map<String, Object>> request =
                new HttpEntity<>(body, headers);

        try {

            ResponseEntity<String> response =
                    restTemplate.postForEntity(
                            FAST2SMS_URL,
                            request,
                            String.class
                    );

            if (!response.getStatusCode().is2xxSuccessful()) {
                throw new RuntimeException("SMS provider error");
            }

        } catch (Exception ex) {
            throw new RuntimeException("Failed to send OTP SMS", ex);
        }
    }
}