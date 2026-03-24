package in.bank.hdfc.auth.hybrid_auth.security;

import java.util.UUID;

public record AuthPrincipal(
        UUID userId,
        String deviceId,
        ClientType clientType,
        String scope,
        String tokenType
) {}