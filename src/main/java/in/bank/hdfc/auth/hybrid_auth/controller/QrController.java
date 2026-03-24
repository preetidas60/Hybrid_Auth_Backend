package in.bank.hdfc.auth.hybrid_auth.controller;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.qr.QrGenerateRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.qr.QrGenerateResponse;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.qr.QrScanRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.qr.QrValidateRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.entities.qr.QrSession;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.security.SecurityUtil;
import in.bank.hdfc.auth.hybrid_auth.service.qr.QrService;
import in.bank.hdfc.auth.hybrid_auth.util.QrUtil;
import io.jsonwebtoken.Claims;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Slf4j
@RestController
@RequestMapping("/api/v1/auth/qr")
public class QrController {

    private final QrService service;
    private final Clock clock;

    public QrController(QrService service, Clock clock) {
        this.service = service;
        this.clock = clock;
    }

    /* ============================================================
       GENERATE QR (WEB SIDE)
       ============================================================ */

    @PostMapping("/generate")
    public ApiResponse<QrGenerateResponse> generate(
            @Valid @RequestBody QrGenerateRequest request,
            Authentication authentication
    ) throws Exception {

        Claims claims = requireAuth(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);

        UUID sessionId = request.sessionId();

        QrSession qr = service.generate(sessionId, deviceId);

        /* ---------- QR PAYLOAD ---------- */

        String payload = qr.getQrId().toString();

        String encodedQr = QrUtil.generateBase64(payload);

        long expiresIn =
                qr.getExpiresAt().getEpochSecond()
                        - Instant.now(clock).getEpochSecond();

        String deeplink = "hdfc://auth/qr?qrId=" + qr.getQrId();

        log.info("QR generated session={} device={}", sessionId, deviceId);

        return ApiResponse.success(
                new QrGenerateResponse(
                        qr.getQrId(),
                        encodedQr,
                        expiresIn,
                        deeplink
                )
        );
    }

    /* ============================================================
       VALIDATE QR (OPTIONAL)
       ============================================================ */

    @PostMapping("/validate")
    public ApiResponse<Void> validate(
            @Valid @RequestBody QrValidateRequest request
    ) {

        service.validate(request.qrId());

        return ApiResponse.success(null);
    }

    /* ============================================================
       SCAN QR (MOBILE SIDE)
       ============================================================ */

    @PostMapping("/scan")
    public ApiResponse<Void> scan(
            @Valid @RequestBody QrScanRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {

        Claims claims = requireAuth(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);
        ClientType clientType = SecurityUtil.getClientType(claims);

        String userIdStr = claims.get("userId", String.class);

        if (userIdStr == null) {
            throw new AuthSessionException("USER_ID_MISSING_IN_TOKEN");
        }

        UUID userId = UUID.fromString(userIdStr);

        String ipAddress = httpRequest.getRemoteAddr();

        service.scan(
                request.qrId(),
                deviceId,
                ipAddress,
                clientType
        );

        log.info(
                "QR scanned qrId={} device={} user={}",
                request.qrId(),
                deviceId,
                userId
        );

        return ApiResponse.success(null);
    }

    /* ============================================================
       INTERNAL HELPERS
       ============================================================ */

    private Claims requireAuth(Authentication authentication) {

        if (authentication == null || !authentication.isAuthenticated()) {
            throw new AuthSessionException("UNAUTHORIZED");
        }

        return SecurityUtil.getClaims(authentication);
    }
}