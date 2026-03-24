package in.bank.hdfc.auth.hybrid_auth.service.auth;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.repository.AuthSessionRepository;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import jakarta.transaction.Transactional;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.util.UUID;

@Service
public class AuthTokenService {

    private final AuthSessionRepository repository;
    private final Clock clock;

    public AuthTokenService(AuthSessionRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    @Transactional
    public AuthSession validateAndConsume(
            UUID sessionId,
            String deviceId,
            ClientType clientType
    ) {

        try {

            AuthSession session = repository.findByIdForUpdate(sessionId)
                    .orElseThrow(() -> new AuthSessionException("SESSION_NOT_FOUND"));

            if (deviceId == null || deviceId.isBlank()) {
                throw new AuthSessionException("DEVICE_ID_REQUIRED");
            } //newly added
            session.validateOwnership(deviceId, clientType);

//            if (session.getUser() == null) {
//                throw new AuthSessionException("SESSION_USER_NOT_BOUND");
//            }

            if (!session.isConsumable(clock)) {
                throw new AuthSessionException("SESSION_NOT_CONSUMABLE");
            }

            session.markTokenIssued(clock);

            return session;

        } catch (OptimisticLockingFailureException ex) {
            throw new AuthSessionException("SESSION_CONCURRENT_MODIFICATION");
        }
    }
}