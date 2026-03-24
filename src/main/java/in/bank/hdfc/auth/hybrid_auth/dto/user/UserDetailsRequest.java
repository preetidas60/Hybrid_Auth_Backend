package in.bank.hdfc.auth.hybrid_auth.dto.user;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record UserDetailsRequest(

        @NotNull(message = "USER_ID_REQUIRED")
        UUID userId

) {
}