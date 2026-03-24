package in.bank.hdfc.auth.hybrid_auth.dto.auth.session;

import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDate;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AuthSessionInitRequest {

    @NotNull(message = "AUTH_TYPE_REQUIRED")
    private String authType;

    private String phoneNumber;

    private String pan;

    private LocalDate dob;

}