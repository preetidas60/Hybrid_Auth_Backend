package in.bank.hdfc.auth.hybrid_auth.service.qr;

import in.bank.hdfc.auth.hybrid_auth.entities.*;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.entities.qr.QrSession;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.repository.QrRepository;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.service.auth.AuthSessionService;
import in.bank.hdfc.auth.hybrid_auth.repository.UserRepository;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Service
@Slf4j
public class QrService {

    private static final long QR_TTL_SECONDS = 180;

    private final QrRepository repository;
    private final AuthSessionService sessionService;
    private final Clock clock;
    private final UserRepository userRepository;


    public QrService(
            QrRepository repository,
            AuthSessionService sessionService,
            Clock clock, UserRepository userRepository
    ) {
        this.repository = repository;
        this.sessionService = sessionService;
        this.clock = clock;
        this.userRepository = userRepository;
    }

    /* ============================================================
       GENERATE QR
       ============================================================ */

    @Transactional
    public QrSession generate(UUID sessionId, String deviceId) {

        AuthSession session = sessionService.getSessionForUpdate(sessionId);

        session.ensureActive(clock);

        if (session.getAuthType() != AuthType.QR) {
            throw new AuthSessionException("INVALID_SESSION_FOR_QR");
        }

        if (!session.isPending()) {
            throw new AuthSessionException("SESSION_NOT_PENDING");
        }

        Instant now = Instant.now(clock);

        repository.findActiveBySessionId(sessionId, now)
                .ifPresent(q -> {
                    throw new AuthSessionException("QR_ALREADY_EXISTS");
                });

        QrSession qr = QrSession.create(
                UUID.randomUUID(),
                session,
                deviceId,
                now.plusSeconds(QR_TTL_SECONDS),
                clock
        );

        log.info("QR generated session={} device={}", sessionId, deviceId);

        return repository.save(qr);
    }

    /* ============================================================
       SCAN QR
       ============================================================ */

    @Transactional
    public void scan(
            UUID qrId,
            String scanningDeviceId,
            String ipAddress,
            ClientType clientType
    ) {

        QrSession qr = repository.findByIdForUpdate(qrId)
                .orElseThrow(() -> new AuthSessionException("QR_NOT_FOUND"));

        AuthSession session = sessionService.getSessionForUpdate(
                qr.getSession().getSessionId()
        );

        /* ---------- SECURITY ---------- */

        if (clientType != ClientType.MOBILE_APP) {
            throw new AuthSessionException("INVALID_CLIENT_TYPE");
        }

//        if (qr.getDeviceId().equals(scanningDeviceId)) {
//            throw new AuthSessionException("SELF_SCAN_NOT_ALLOWED");
//        }

        if (qr.isExpired(clock)) {
            qr.expire();
            throw new AuthSessionException("QR_EXPIRED");
        }

        if (qr.isTerminal()) {
            throw new AuthSessionException("QR_ALREADY_USED");
        }

        if (!qr.isGenerated()) {
            throw new AuthSessionException("QR_ALREADY_SCANNED");
        }

        session.ensureActive(clock);

        if (session.getAuthType() != AuthType.QR) {
            throw new AuthSessionException("INVALID_SESSION_TYPE");
        }

        if (!session.isPending()) {
            throw new AuthSessionException("SESSION_NOT_PENDING");
        }

        /* ---------- FLOW ---------- */

        qr.markScanned(clock, scanningDeviceId, ipAddress);

        // NEW STATE TRANSITION
//        session.markPendingApproval(clock); //Cannot resolve method 'markPendingApproval' in 'AuthSession'

        log.info("QR scanned → awaiting approval session={}", session.getSessionId());
    }

    /* ============================================================
       VALIDATE QR
       ============================================================ */

    @Transactional
    public QrSession validate(UUID qrId) {

        QrSession qr = repository.findById(qrId)
                .orElseThrow(() -> new AuthSessionException("QR_NOT_FOUND"));

        if (qr.isExpired(clock)) {
            qr.expire();
            throw new AuthSessionException("QR_EXPIRED");
        }

        if (qr.isTerminal()) {
            throw new AuthSessionException("QR_NOT_ACTIVE");
        }

        AuthSession session = qr.getSession();

        if (session.isTerminal()) {
            throw new AuthSessionException("SESSION_ALREADY_COMPLETED");
        }

        return qr;
    }

    @Transactional
    public void approveQr(UUID sessionId, String scanningDeviceId , UUID userId) {

        AuthSession session = sessionService.getSessionForUpdate(sessionId);

        if (session.getAuthType() != AuthType.QR) {
            throw new AuthSessionException("INVALID_FLOW");
        }
        if (!session.isPending()) {
            throw new AuthSessionException("INVALID_SESSION_STATE");
        }
        QrSession qr = repository.findActiveBySessionId(sessionId, Instant.now(clock))
                .orElseThrow(() -> new AuthSessionException("QR_NOT_FOUND"));

        if (session.getUser() != null) {
            throw new AuthSessionException("USER_ALREADY_BOUND");
        }
        if (!qr.isScanned()) {
            throw new AuthSessionException("QR_NOT_SCANNED");
        }
        if (session.getClientType() != ClientType.WEB) {
            throw new AuthSessionException("INVALID_CLIENT_TYPE");
        }
        if (!scanningDeviceId.equals(qr.getScannedByDevice())) {
            throw new AuthSessionException("DEVICE_MISMATCH");
        }

        qr.markUsed(clock, scanningDeviceId);

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));

        sessionService.bindUser(session, user);
        session.approve(clock);


        log.info("QR approved → session {}", sessionId);
    }
    @Transactional
    public void rejectQr(UUID sessionId, String scanningDeviceId) {

        AuthSession session = sessionService.getSessionForUpdate(sessionId);

        QrSession qr = repository.findActiveBySessionId(sessionId, Instant.now(clock))
                .orElseThrow(() -> new AuthSessionException("QR_NOT_FOUND"));


        if (!scanningDeviceId.equals(qr.getScannedByDevice())) {
            throw new AuthSessionException("DEVICE_MISMATCH");
        }

        if (!qr.isScanned()) {
            throw new AuthSessionException("QR_NOT_SCANNED");
        }

        qr.cancel();

        session.reject(clock);

        log.info("QR rejected → session {}", sessionId);
    }
}