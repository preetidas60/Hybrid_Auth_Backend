package in.bank.hdfc.auth.hybrid_auth.dto.user;

import java.util.UUID;

public record UserDetailsResponse(

        UUID userId,
        String name,
        String mobile

) {}