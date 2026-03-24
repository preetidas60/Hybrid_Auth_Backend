package in.bank.hdfc.auth.hybrid_auth.service.otp;

import in.bank.hdfc.auth.hybrid_auth.entities.*;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.repository.OtpRepository;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;
@Service
@Slf4j
public class OtpService {

    private final OtpRepository repository;
    private final AuthSessionService sessionService;
//    private final SmsService smsService;
    private final long ttl;

    public OtpService(
            OtpRepository repository,
            AuthSessionService sessionService,
//            SmsService smsService,
            @Value("${auth.session.ttl.OTP}") long ttl
    ) {
        this.repository = repository;
        this.sessionService = sessionService;
//        this.smsService = smsService;
        this.ttl = ttl;
    }

    /* ================= INIT OTP ================= */

    @Transactional
    public OtpSession init(UUID sessionId) {

        AuthSession session = sessionService.getSessionForUpdate(sessionId);

        validateSession(session);

        Instant now = Instant.now();

        repository.findActiveForUpdate(sessionId, now)
                .stream()
                .findFirst()
                .ifPresent(o -> {
                    if (!o.isExpired()) {
                        throw new AuthSessionException("OTP_ALREADY_SENT");
                    }
                });

        String otp = generateOtp();

        OtpSession otpSession = OtpSession.create(
                session,
                hash(otp),
                now.plusSeconds(ttl)
        );

        repository.save(otpSession);

        sessionService.markOtpSent(sessionId);
        System.out.println("otp : " + otp);
//        smsService.sendOtp(session.getUser().getPhoneNumber(), otp);

        return otpSession;
    }

    /* ================= VALIDATE OTP ================= */

    @Transactional
    public void validate(UUID otpSessionId, String otp, String deviceId) {

        OtpSession otpSession = repository.findByIdForUpdate(otpSessionId)
                .orElseThrow(() -> new AuthSessionException("OTP_NOT_FOUND"));

        if (otpSession.isConsumed()) {
            throw new AuthSessionException("OTP_USED");
        }

        AuthSession session =
                sessionService.getSessionForUpdate(
                        otpSession.getSession().getSessionId()
                );

        validateSession(session);

        if (!session.getDeviceId().equals(deviceId)) {
            throw new AuthSessionException("DEVICE_MISMATCH");
        }

        if (otpSession.isExpired()) {
            throw new AuthSessionException("OTP_EXPIRED");
        }

        if (!BCrypt.checkpw(otp, otpSession.getOtpHash())) {

            otpSession.incrementAttempts();

            if (otpSession.getAttempts() >= OtpSession.MAX_ATTEMPTS) {
                sessionService.rejectByDevice(
                        session.getSessionId(),
                        session.getDeviceId(),
                        session.getClientType()
                );
                throw new AuthSessionException("MAX_ATTEMPTS");
            }

            throw new AuthSessionException("INVALID_OTP");
        }

        otpSession.markConsumed();

        sessionService.approveOtp(session.getSessionId());
    }

    /* ================= HELPERS ================= */

    private void validateSession(AuthSession session) {

        if (session.getAuthType() != AuthType.OTP) {
            throw new AuthSessionException("INVALID_FLOW");
        }
    }

    private String generateOtp() {

        return String.valueOf(
                ThreadLocalRandom.current().nextInt(100000, 1000000)
        );
    }

    private String hash(String otp) {

        if (otp.length() > 10) {
            throw new IllegalArgumentException("OTP_TOO_LONG");
        }

        return BCrypt.hashpw(otp, BCrypt.gensalt(10)); //Vulnerability found in API call:
    }
}