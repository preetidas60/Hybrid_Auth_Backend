package in.bank.hdfc.auth.hybrid_auth.controller;

import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import in.bank.hdfc.auth.hybrid_auth.dto.user.*;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.User;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.SecurityUtil;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import in.bank.hdfc.auth.hybrid_auth.service.user.UserService;
import in.bank.hdfc.auth.hybrid_auth.util.jwt.JwtScopes;
import io.jsonwebtoken.Claims;
import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/user/details")
public class UserController {

    private final UserService userService;
    private final AuthSessionService authSessionService;

    public UserController(
            UserService userService,
            AuthSessionService authSessionService
    ) {
        this.userService = userService;
        this.authSessionService = authSessionService;
    }

    /* ============================================================
       IDENTIFY USER (PRE_AUTH FLOW)
       ============================================================ */
    @PostMapping("/identify")
    public ApiResponse<UserIdentifyResponse> identify(
            @Valid @RequestBody UserIdentifyRequest request,
            Authentication authentication
    ) {

        Claims claims = SecurityUtil.getClaims(authentication);
        SecurityUtil.requireScope(claims, JwtScopes.PRE_AUTH);

        String deviceId = SecurityUtil.getDeviceId(claims);
//
//        if (request.getSessionId() == null) {
//            throw new IllegalArgumentException("SESSION_ID_REQUIRED");
//        }

        // Validate session ownership + expiry (locked)
        AuthSession session =
                authSessionService.getSessionForUpdate(request.getSessionId());
        if (session.getUser() != null) {
            throw new AuthSessionException("USER_ALREADY_IDENTIFIED");
        }
        session.validateOwnership(deviceId, SecurityUtil.getClientType(claims));

        User user = userService.identify(
                request.getMobile(),
                request.getPan(),
                request.getDob()
        );

        authSessionService.bindUser(session, user);

        return ApiResponse.success(
                new UserIdentifyResponse(
                        user.getUserId(),
                        user.isWhatsappRegistered()
                )
        );
    }

    /* ============================================================
       FETCH USER DETAILS (SECURED)
       ============================================================ */
    @PostMapping("/fetch")
    public ApiResponse<UserDetailsResponse> fetch(
            @Valid @RequestBody UserDetailsRequest request,
            Authentication authentication
    ) {

        Claims claims = SecurityUtil.getClaims(authentication);
        SecurityUtil.requireScope(claims, JwtScopes.USER);

        UUID userIdFromToken = SecurityUtil.getUserId(claims);

        // Prevent horizontal privilege escalation
        if (!userIdFromToken.equals(request.userId())) {
            throw new SecurityException("ACCESS_DENIED");
        }

        User user = userService.getUser(userIdFromToken);

        return ApiResponse.success(
                new UserDetailsResponse(
                        user.getUserId(),
                        user.getName(),
                        user.getPhoneNumber() // ✅ FIXED (use correct entity field)
                )
        );
    }

    /* ============================================================
       CURRENT USER (FROM TOKEN)
       ============================================================ */
    @PostMapping("/me")
    public ApiResponse<UserDetailsResponse> me(
            Authentication authentication
    ) {

        Claims claims = SecurityUtil.getClaims(authentication);
        SecurityUtil.requireScope(claims, JwtScopes.USER);

        UUID userId = SecurityUtil.getUserId(claims);

        User user = userService.getUser(userId);

        return ApiResponse.success(
                new UserDetailsResponse(
                        user.getUserId(),
                        user.getName(),
                        user.getPhoneNumber() // ✅ FIXED
                )
        );
    }
}