package in.bank.hdfc.auth.hybrid_auth.util.jwt;

import in.bank.hdfc.auth.hybrid_auth.dto.common.TokenType;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Component
public final class JwtUtil {

    private final String issuer;
    private final String audience;
    private final String keyId;

    private final PrivateKey privateKey;
    private final JwtKeyStore keyStore;
    private final Clock clock;

    @Getter
    private final long preAuthTtl;
    @Getter
    private final long userAuthTtl;
    @Getter
    private final long appAuthTtl;

    public JwtUtil(
            JwtKeyStore keyStore,
            Clock clock,
            @Value("${jwt.issuer}") String issuer,
            @Value("${jwt.audience}") String audience,
            @Value("${jwt.key-id}") String keyId,
            @Value("${jwt.pre-auth-ttl}") long preAuthTtl,
            @Value("${jwt.user-auth-ttl}") long userAuthTtl,
            @Value("${jwt.app-auth-ttl}") long appAuthTtl
    ) {
        this.keyStore = keyStore;
        this.clock = clock;
        this.issuer = issuer;
        this.audience = audience;
        this.keyId = keyId;
        this.preAuthTtl = preAuthTtl;
        this.userAuthTtl = userAuthTtl;
        this.appAuthTtl = appAuthTtl;

        try {
            this.privateKey = keyStore.getPrivateKey(keyId);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load RSA keys", e);
        }
    }

    // ============================
    // TOKEN GENERATION
    // ============================

    public String generatePreAuthToken(String deviceId, ClientType clientType) {
        return buildToken(
                deviceId,
                TokenType.PRE_AUTH,
                JwtScopes.PRE_AUTH,
                deviceId,
                null,
                clientType,
                preAuthTtl
        );
    }
    public String generateAppToken(UUID userId, String deviceId, ClientType clientType) {
        return buildToken(
                deviceId,            // ✅ SUBJECT = deviceId
                TokenType.APP_AUTH,
                JwtScopes.INTERNAL,
                deviceId,
                userId,
                clientType,
                appAuthTtl
        );
    }

    public String generateUserToken(UUID userId, String deviceId, ClientType clientType) {
        return buildToken(
                userId.toString(),
                TokenType.USER_AUTH,
                JwtScopes.USER,
                deviceId,
                userId,
                clientType,
                userAuthTtl
        );
    }

    private String buildToken(
            String subject,
            TokenType tokenType,
            JwtScopes scope,
            String deviceId,
            UUID userId,
            ClientType clientType,
            long ttl
    ) {
        Instant now = Instant.now(clock);

        var builder = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(subject)
                .issuer(issuer)
                .audience().add(audience).and()
                .claim("scope", scope.name())
                .claim("deviceId", deviceId)
                .claim("clientType", clientType.name())
                .claim("tokenType", tokenType.name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(ttl)))
                .header()
                .keyId(keyId)
                .and();

        if (userId != null) {
            builder.claim("userId", userId.toString());
        }

        return builder
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    // ============================
    // TOKEN VALIDATION
    // ============================
    public Claims validate(String token) {

        try {

        /* -------------------------------------------------
           STEP 1: Decode header manually (no verification)
         ------------------------------------------------- */

            String[] parts = token.split("\\.");

            if (parts.length != 3) {
                throw new SecurityException("INVALID_JWT_FORMAT");
            }

            String headerJson = new String(
                    java.util.Base64.getUrlDecoder().decode(parts[0])
            );

            System.out.println("JWT Header: " + headerJson);

        /* -------------------------------------------------
           STEP 2: Extract kid from header JSON
         ------------------------------------------------- */

            String kid = null;

            if (headerJson.contains("\"kid\":\"rsa-key-1\"")) {
                kid = "rsa-key-1";
            }

            if (kid == null) {
                throw new SecurityException("Missing keyId");
            }

        /* -------------------------------------------------
           STEP 3: Load public key
         ------------------------------------------------- */

            PublicKey publicKey = keyStore.getPublicKey(kid);

        /* -------------------------------------------------
           STEP 4: Verify signature
         ------------------------------------------------- */

            Claims claims = Jwts.parser()
                    .verifyWith(publicKey)
                    .requireIssuer(issuer)
                    .requireAudience(audience)
                    .clockSkewSeconds(30)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            validateClaims(claims);

            return claims;

        } catch (JwtException | IllegalArgumentException e) {
            throw new SecurityException("Invalid JWT", e);
        }
    }

    private void validateClaims(Claims claims) {
        String tokenType = claims.get("tokenType", String.class);
        String scope = claims.get("scope", String.class);
        String deviceId = claims.get("deviceId", String.class);

        if (scope == null) {
            throw new AccessDeniedException("MISSING_SCOPE");
        }
        if (tokenType == null|| deviceId == null) {
            throw new SecurityException("Missing required claims");
        }
        // Validate enum values
        try {
            TokenType.valueOf(tokenType);
            JwtScopes.valueOf(scope);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("Invalid token type or scope");
        }
    }
}