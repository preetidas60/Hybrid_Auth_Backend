package in.bank.hdfc.auth.hybrid_auth.controller.dev;


import in.bank.hdfc.auth.hybrid_auth.dto.auth.dev.AppLoginRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.dev.AppLoginResponse;
import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.service.auth.dev.AppAuthService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;
@RestController
@RequestMapping("/api/v1/auth")
public class AppAuthController {

    private final AppAuthService service;

    public AppAuthController(AppAuthService service) {
        this.service = service;
    }

    @PostMapping("/app-login")
    public ResponseEntity<ApiResponse<AppLoginResponse>> login(

            @RequestHeader(value = "X-Device-Id", required = false) String deviceId,
            @RequestBody @Valid AppLoginRequest request
    ) {

        if (deviceId == null || deviceId.isBlank()) {
            deviceId = UUID.randomUUID().toString();
        }

        String token = service.login(deviceId, request.getMobile());

        return ResponseEntity.ok(
                ApiResponse.success(
                        AppLoginResponse.of(token, 600)
                )
        );
    }
}