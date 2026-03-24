package in.bank.hdfc.auth.hybrid_auth.dto.auth.session;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record AuthSessionFetchRequest(

        @NotNull(message = "sessionId is required")
        UUID sessionId

) {}