package in.bank.hdfc.auth.hybrid_auth.dto.auth.token;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.UUID;

@Getter
@Setter
@NoArgsConstructor
public class AuthTokenRequest {
    private UUID sessionId; //Private field 'sessionId' is never assigned
}