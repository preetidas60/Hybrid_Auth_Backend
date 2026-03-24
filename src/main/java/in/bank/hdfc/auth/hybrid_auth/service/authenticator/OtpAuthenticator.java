package in.bank.hdfc.auth.hybrid_auth.service.authenticator;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.otp.OtpValidateRequest;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.service.otp.OtpService;
import org.springframework.stereotype.Component;

@Component
public class OtpAuthenticator implements Authenticator {

    private final OtpService otpService;

    public OtpAuthenticator(OtpService otpService) {
        this.otpService = otpService;
    }

    @Override
    public AuthType getType() {
        return AuthType.OTP;
    }

    @Override
    public void init(AuthContext context) {
        otpService.init(context.sessionId());
    }

    @Override
    public void validate(AuthContext context) {

        if (!(context.payload() instanceof OtpValidateRequest req)) {
            throw new AuthSessionException("INVALID_PAYLOAD");
        }

        otpService.validate(
                req.getOtpSessionId(),
                req.getOtp(),
                context.deviceId()
        );
    }
}