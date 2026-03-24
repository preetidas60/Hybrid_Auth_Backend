package in.bank.hdfc.auth.hybrid_auth.service.authenticator;

import in.bank.hdfc.auth.hybrid_auth.security.ClientType;

import java.util.UUID;

public record AuthContext(
        UUID sessionId,
        String deviceId,
        ClientType clientType,
        UUID userId,
        Object payload,
        String ipAddress
) {}