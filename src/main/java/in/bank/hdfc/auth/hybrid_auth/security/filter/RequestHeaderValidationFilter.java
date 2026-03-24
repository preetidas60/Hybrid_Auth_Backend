package in.bank.hdfc.auth.hybrid_auth.security.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;


import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;

import org.springframework.lang.NonNull;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Set;

@Slf4j
@Component
public class RequestHeaderValidationFilter extends OncePerRequestFilter {

    private static final String DEVICE_ID = "X-Device-Id";
    private static final String CLIENT_TYPE = "X-Client-Type";

    private static final Set<String> PUBLIC_PATHS = Set.of(
            "/api/v1/auth/init",
            "/api/v1/auth/app-login",
            "/actuator/health"
    );

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();

        return PUBLIC_PATHS.contains(path)
                || path.startsWith("/actuator");
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response, //Not annotated parameter overrides @NonNullApi parameter
                                    @NonNull FilterChain filterChain) //Not annotated parameter overrides @NonNullApi parameter
            throws ServletException, IOException {

        String path = request.getRequestURI();

        try {
            validateHeaders(request, path);
        } catch (InvalidHeaderException ex) {

            log.warn("Header validation failed: path={}, error={}", path, ex.getMessage());

            // Lightweight response (acceptable for now)
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding("UTF-8");
            response.getWriter().write("""
                {
                  "status": {
                    "code": "INVALID_HEADERS",
                    "message": "%s"
                  },
                  "data": null
                }
            """.formatted(ex.getMessage()));

            return;
        }

        filterChain.doFilter(request, response);
    }

    /* ============================================================
       VALIDATION LOGIC
       ============================================================ */

    private void validateHeaders(HttpServletRequest request, String path) {

        String deviceId = request.getHeader(DEVICE_ID);
        String clientType = request.getHeader(CLIENT_TYPE);

        // 🔐 Stage-based validation

        if (isPreAuthFlow(path)) {
            validatePreAuthHeaders(deviceId, clientType);
        } else {
            validateStrictHeaders(deviceId, clientType);
        }
    }

    /* ================= FLOW RULES ================= */

    private boolean isPreAuthFlow(String path) {
        return path.startsWith("/api/v1/auth/session")
                || path.startsWith("/api/v1/auth/otp")
                || path.startsWith("/api/v1/auth/qr")
                || path.startsWith("/api/v1/user");
    }

    /* ================= VALIDATIONS ================= */

    private void validatePreAuthHeaders(String deviceId, String clientType) {

        if (isBlank(deviceId)) {
            throw new InvalidHeaderException("Missing X-Device-Id");
        }

        if (isBlank(clientType)) {
            throw new InvalidHeaderException("Missing X-Client-Type");
        }
    }

    private void validateStrictHeaders(String deviceId, String clientType) {

        if (isBlank(deviceId) || deviceId.length() > 64) {
            throw new InvalidHeaderException("Invalid X-Device-Id");
        }

        if (isBlank(clientType)) {
            throw new InvalidHeaderException("Invalid X-Client-Type");
        }
    }

    /* ================= HELPERS ================= */

    private boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    /* ================= EXCEPTION ================= */

    private static class InvalidHeaderException extends RuntimeException {
        public InvalidHeaderException(String message) {
            super(message);
        }
    }
}