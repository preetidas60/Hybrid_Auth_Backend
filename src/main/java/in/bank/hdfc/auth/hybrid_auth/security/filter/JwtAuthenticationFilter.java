package in.bank.hdfc.auth.hybrid_auth.security.filter;

import in.bank.hdfc.auth.hybrid_auth.security.AuthPrincipal;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.util.jwt.JwtUtil;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.NonNull;
import org.springframework.http.HttpHeaders;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.UUID;
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtUtil jwtUtil;

    public JwtAuthenticationFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain)
            throws ServletException, IOException {

        var existingAuth = SecurityContextHolder.getContext().getAuthentication();

        // ✅ Proper skip logic (avoid skipping for anonymous)
        if (existingAuth != null
                && existingAuth.isAuthenticated()
                && !(existingAuth instanceof org.springframework.security.authentication.AnonymousAuthenticationToken)) {

            filterChain.doFilter(request, response);
            return;
        }

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = authHeader.substring(7);

        try {
            System.out.println("==== JWT FILTER START ====");
            System.out.println("Auth Header: " + authHeader);

            Claims claims = jwtUtil.validate(token);

            System.out.println("JWT VALIDATED");

            String tokenDeviceId = claims.get("deviceId", String.class);
            String requestDeviceId = request.getHeader("X-Device-Id");

            System.out.println("Token Device ID: " + tokenDeviceId);
            System.out.println("Request Device ID: " + requestDeviceId);

            // ✅ Safe device binding

            if (requestDeviceId == null || !requestDeviceId.equals(tokenDeviceId)) {
                throw new AccessDeniedException("DEVICE_MISMATCH");
            }
            AuthPrincipal principal = mapToPrincipal(claims);

            String scope = claims.get("scope", String.class);
            if (scope == null) {
                throw new AccessDeniedException("MISSING_SCOPE");
            }
            var authorities = List.of(
                    new SimpleGrantedAuthority("SCOPE_" + scope)
            );

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(
                            principal,
                            claims,
                            authorities
                    );

            authentication.setDetails(
                    new WebAuthenticationDetailsSource().buildDetails(request)
            );

            SecurityContextHolder.getContext().setAuthentication(authentication);

            System.out.println("AUTHENTICATION SET SUCCESSFULLY");

        } catch (Exception ex) {
            SecurityContextHolder.clearContext();
            System.out.println("JWT ERROR: " + ex.getMessage());
        }

        filterChain.doFilter(request, response);
    }

    private AuthPrincipal mapToPrincipal(Claims claims) {

        String tokenType = claims.get("tokenType", String.class);
        String deviceId = claims.get("deviceId", String.class);
        String clientTypeStr = claims.get("clientType", String.class);
        String scope = claims.get("scope", String.class);

        ClientType clientType = null;
        if (clientTypeStr != null) {
            clientType = ClientType.valueOf(clientTypeStr);
        }

        UUID userId = null;

        if ("USER_AUTH".equals(tokenType)) {
            try {
                userId = UUID.fromString(claims.getSubject());
            } catch (Exception e) {
                throw new AccessDeniedException("INVALID_USER_ID");
            }
        }

        if ("APP_AUTH".equals(tokenType)) {
            String uid = claims.get("userId", String.class);

            if (uid == null) {
                throw new AccessDeniedException("MISSING_USER_ID");
            }

            try {
                userId = UUID.fromString(uid);
            } catch (Exception e) {
                throw new AccessDeniedException("INVALID_USER_ID");
            }
        }

        return new AuthPrincipal(
                userId,
                deviceId,
                clientType,
                scope,
                tokenType
        );
    }
}