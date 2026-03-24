package in.bank.hdfc.auth.hybrid_auth.dto.auth.otp;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.UUID;

@Getter
@Setter
@NoArgsConstructor
public class OtpValidateRequest {

    @NotNull(message = "SESSION_ID_REQUIRED")
    private UUID sessionId;

    @NotNull(message = "OTP_SESSION_REQUIRED")
    private UUID otpSessionId;

    @NotBlank(message = "OTP_REQUIRED")
    @Pattern(regexp = "\\d{6}", message = "INVALID_OTP")
    private String otp;
}