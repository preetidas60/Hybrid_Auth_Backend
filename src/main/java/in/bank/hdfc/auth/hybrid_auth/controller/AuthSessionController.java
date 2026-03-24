package in.bank.hdfc.auth.hybrid_auth.controller;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.session.*;
import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.security.SecurityUtil;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import in.bank.hdfc.auth.hybrid_auth.service.qr.QrService;
import in.bank.hdfc.auth.hybrid_auth.repository.UserRepository;
import io.jsonwebtoken.Claims;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Slf4j
@RestController
@RequestMapping("/api/v1/auth/session")
public class AuthSessionController {

    private final AuthSessionService service;
    private final UserRepository userRepository;
    private final Clock clock;
    private final QrService qrService;
    public AuthSessionController(
            AuthSessionService service,
            UserRepository userRepository,
            Clock clock,
            QrService qrService
    ) {
        this.service = service;
        this.userRepository = userRepository;
        this.clock = clock;
        this.qrService = qrService;
    }

    /* ================= INIT ================= */

    @PostMapping("/init")
    public ApiResponse<AuthSessionInitResponse> init(
            @Valid @RequestBody AuthSessionInitRequest request,
            Authentication authentication
    ) {

        Claims claims = getClaims(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);
        ClientType clientType = SecurityUtil.getClientType(claims);

        AuthType authType = parseAuthType(request.getAuthType());

        resolveUser(authType, request);

        AuthSession session =
                service.create(deviceId, clientType, authType);

        long expiresIn = Duration.between(
                Instant.now(clock),
                session.getExpiresAt()
        ).getSeconds();

        return ApiResponse.success(
                new AuthSessionInitResponse(
                        session.getSessionId(),
                        session.getAuthType().name(),
                        session.getStatus().name(),
                        expiresIn
                )
        );
    }

    /* ================= FETCH ================= */

    @PostMapping("/fetch")
    public ApiResponse<AuthSessionFetchResponse> fetch(
            @RequestBody @Valid AuthSessionFetchRequest request,
            Authentication authentication
    ) {

        Claims claims = getClaims(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);
        ClientType clientType = SecurityUtil.getClientType(claims);

        AuthSession session = service.fetch(
                request.sessionId(),
                deviceId,
                clientType
        );

        return ApiResponse.success(
                new AuthSessionFetchResponse(session.getStatus().toString())
        );
    }

    /* ================= APPROVE ================= */

    @PostMapping("/approve")
    public ApiResponse<Void> approve(
            @RequestBody SessionActionRequest request,
            Authentication authentication
    ) {

        Claims claims = getClaims(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);
//        ClientType clientType = SecurityUtil.getClientType(claims);
        UUID userId = SecurityUtil.getUserId(claims);
        qrService.approveQr(
                request.sessionId(),
                deviceId,
                userId
        );

        return ApiResponse.success(null);
    }

    /* ================= REJECT ================= */

    @PostMapping("/reject")
    public ApiResponse<Void> reject(
            @RequestBody SessionActionRequest request,
            Authentication authentication
    ) {

        Claims claims = getClaims(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);

        qrService.rejectQr(request.sessionId(), deviceId);

        return ApiResponse.success(null);
    }

    /* ================= HELPERS ================= */

    private Claims getClaims(Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new AuthSessionException("UNAUTHORIZED");
        }
        return SecurityUtil.getClaims(authentication);
    }

    private AuthType parseAuthType(String authType) {
        try {
            return AuthType.valueOf(authType.toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            throw new AuthSessionException("INVALID_AUTH_TYPE");
        }
    }

    private void resolveUser(AuthType authType, AuthSessionInitRequest request) { //Return value of the method is never used

        if (authType == AuthType.QR) return;

        if (request.getPhoneNumber() != null) {
            userRepository.findByPhoneNumber(request.getPhoneNumber())
                    .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
            return;
        }

        if (request.getPan() != null && request.getDob() != null) {
            userRepository.findByPanAndDob(
                            request.getPan(),
                            request.getDob()
                    )
                    .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
            return;
        }

        throw new AuthSessionException("IDENTIFICATION_REQUIRED");
    }
}