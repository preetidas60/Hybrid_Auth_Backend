package in.bank.hdfc.auth.hybrid_auth.service.auth;

import in.bank.hdfc.auth.hybrid_auth.entities.*;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.repository.AuthSessionRepository;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import jakarta.transaction.Transactional;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Service
public class AuthSessionService {

    private final AuthSessionRepository repository;
    private final Clock clock;

    public AuthSessionService(
            AuthSessionRepository repository,
            //Parameter 'userRepository' is never used
            Clock clock
    ) {
        this.repository = repository;
        this.clock = clock;
    }

    /* =========================================================
       CREATE SESSION
       ========================================================= */

    @Transactional
    public AuthSession create(String deviceId, ClientType clientType, AuthType type) {

        Instant expiry = Instant.now(clock).plusSeconds(resolveTtl(type));

        AuthSession session = AuthSession.create(
                deviceId,
                type,
                clientType,
                expiry,
                clock
        );


        return repository.save(session);
    }

    /* =========================================================
       FETCH
       ========================================================= */

    @Transactional
    public AuthSession fetch(UUID sessionId, String deviceId, ClientType clientType) {

        AuthSession session = repository.findById(sessionId)
                .orElseThrow(() -> new AuthSessionException("SESSION_NOT_FOUND"));

        session.validateOwnership(deviceId, clientType);
//        session.ensureActive(clock);
//        only expire if needed
        if (session.isExpired(clock)) {
            session.expire(clock);
        }
        return session;
    }

    /* =========================================================
       LOCKED FETCH
       ========================================================= */

    @Transactional
    public AuthSession getSessionForUpdate(UUID sessionId) {

        AuthSession session = repository.findByIdForUpdate(sessionId)
                .orElseThrow(() -> new AuthSessionException("SESSION_NOT_FOUND"));

        session.ensureActive(clock);

        return session;
    }

    /* =========================================================
       USER BINDING
       ========================================================= */

    @Transactional
    public void bindUser(AuthSession session, User user) {
        session.assignUser(user, clock);
    }
    /* =========================================================
       OTP FLOW
       ========================================================= */

    @Transactional
    public void markOtpSent(UUID sessionId) {

        AuthSession session = getSessionForUpdate(sessionId);

        if (session.getAuthType() != AuthType.OTP) {
            throw new AuthSessionException("INVALID_FLOW");
        }

        session.markOtpSent(clock);
    }

    @Transactional
    public void approveOtp(UUID sessionId) {

        AuthSession session = getSessionForUpdate(sessionId);

        if (session.getAuthType() != AuthType.OTP) {
            throw new AuthSessionException("INVALID_FLOW");
        }

        session.approve(clock);
    }

    /* =========================================================
       INTERNAL APPROVAL (QR / WHATSAPP)
       ========================================================= */

    @Transactional
    public void approveInternal(UUID sessionId) {

        AuthSession session = getSessionForUpdate(sessionId);

        if (session.getAuthType() != AuthType.QR &&
                session.getAuthType() != AuthType.WHATSAPP) {

            throw new AuthSessionException("INVALID_FLOW");
        }

        session.approve(clock);
    }

    /* =========================================================
       DEVICE APPROVAL
       ========================================================= */

//    @Transactional
//    public void approveByDevice(UUID sessionId, String deviceId, ClientType clientType) { //Method 'approveByDevice(java.util.UUID, java.lang.String, in.bank.hdfc.auth.hybrid_auth.security.ClientType)' is never used
//
//        AuthSession session = getSessionForUpdate(sessionId);
//
//        session.validateOwnership(deviceId, clientType);
//        session.approve(clock);
//    }

    @Transactional
    public void rejectByDevice(UUID sessionId, String deviceId, ClientType clientType) {

        AuthSession session = getSessionForUpdate(sessionId);

        session.validateOwnership(deviceId, clientType);
        session.reject(clock);
    }

    /* =========================================================
       TOKEN
       ========================================================= */

    @Transactional
    public void markTokenIssued(UUID sessionId) {

        AuthSession session = getSessionForUpdate(sessionId);
        session.markTokenIssued(clock);
    }

    /* =========================================================
       TTL
       ========================================================= */

    private long resolveTtl(AuthType type) {

        return switch (type) {
            case QR -> 180;
            case OTP -> 300;
            case WHATSAPP -> 120;
        };
    }
}