package in.bank.hdfc.auth.hybrid_auth.dto.auth.dev;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
public class AppLoginRequest {

    @NotBlank(message = "MOBILE_REQUIRED")
    @Pattern(regexp = "^[0-9]{10,15}$", message = "INVALID_MOBILE")
    private String mobile;

}