package in.bank.hdfc.auth.hybrid_auth.controller;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.AuthInitResponse;
import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.util.jwt.JwtUtil;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Locale;
import java.util.UUID;

@Slf4j
@RestController
@RequestMapping("/api/v1/auth")
public class AuthInitController {

    private static final String DEVICE_HEADER = "X-Device-Id";
    private static final String CLIENT_TYPE_HEADER = "X-Client-Type";
    private static final int MAX_DEVICE_ID_LENGTH = 64;

    private final JwtUtil jwtUtil;

    public AuthInitController(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @PostMapping("/init")
    public ResponseEntity<ApiResponse<AuthInitResponse>> init(
            @RequestHeader(value = DEVICE_HEADER, required = false) String deviceId,
            @RequestHeader(value = CLIENT_TYPE_HEADER, defaultValue = "WEB") String clientTypeHeader
    ) {
        log.info("Auth init endpoint hit");
        /* ================= DEVICE ID ================= */

        deviceId = normalizeDeviceId(deviceId);

        /* ================= CLIENT TYPE ================= */

        ClientType clientType = parseClientType(clientTypeHeader);

        if (clientType == ClientType.INTERNAL) {
            throw new AuthSessionException("CLIENT_TYPE_NOT_ALLOWED");
        }

        /* ================= TOKEN GENERATION ================= */

        String token = jwtUtil.generatePreAuthToken(deviceId, clientType);

        log.info("Pre-auth token issued: deviceId={}, clientType={}", deviceId, clientType);

        return ResponseEntity.ok(
                ApiResponse.success(
                        new AuthInitResponse(
                                token,
                                "Bearer",
                                jwtUtil.getPreAuthTtl()
                        )
                )
        );
    }

    /* ============================================================
       HELPERS
       ============================================================ */

    private String normalizeDeviceId(String deviceId) {

        if (deviceId == null || deviceId.isBlank()) {
            return UUID.randomUUID().toString();
        }

        String normalized = deviceId.trim();

        if (normalized.length() > MAX_DEVICE_ID_LENGTH) {
            throw new AuthSessionException("INVALID_DEVICE_ID");
        }

        return normalized;
    }

    private ClientType parseClientType(String header) {

        try {
            return ClientType.valueOf(header.trim().toUpperCase(Locale.ROOT));
        } catch (Exception ex) {
            throw new AuthSessionException("INVALID_CLIENT_TYPE");
        }
    }
}