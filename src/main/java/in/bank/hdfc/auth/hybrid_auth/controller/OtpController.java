package in.bank.hdfc.auth.hybrid_auth.controller;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.otp.OtpInitRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.otp.OtpInitResponse;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.otp.OtpValidateRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.entities.OtpSession;
import in.bank.hdfc.auth.hybrid_auth.security.SecurityUtil;
import in.bank.hdfc.auth.hybrid_auth.service.otp.OtpService;
import in.bank.hdfc.auth.hybrid_auth.util.jwt.JwtScopes;
import io.jsonwebtoken.Claims;
import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.time.Instant;

@RestController
@RequestMapping("/api/v1/auth/otp")
public class OtpController {

    private final OtpService service;

    public OtpController(OtpService service) {
        this.service = service;
    }

    @PostMapping("/init")
    public ApiResponse<OtpInitResponse> init(
            @Valid @RequestBody OtpInitRequest request,
            Authentication authentication
    ) {

        Claims claims = SecurityUtil.getClaims(authentication);

        SecurityUtil.requireScope(claims, JwtScopes.PRE_AUTH);

        OtpSession otpSession = service.init(request.getSessionId());

        long expiresIn = Duration.between(
                Instant.now(),
                otpSession.getExpiresAt()
        ).getSeconds();

        return ApiResponse.success(
                new OtpInitResponse(
                        otpSession.getOtpSessionId(),
                        expiresIn
                )
        );
    }

    @PostMapping("/validate")
    public ApiResponse<Void> validate(
            @Valid @RequestBody OtpValidateRequest request,
            Authentication authentication
    ) {

        Claims claims = SecurityUtil.getClaims(authentication);

        String deviceId = SecurityUtil.getDeviceId(claims);

        service.validate(
                request.getOtpSessionId(),
                request.getOtp(),
                deviceId
        );

        return ApiResponse.success(null);
    }
}