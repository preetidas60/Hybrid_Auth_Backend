package in.bank.hdfc.auth.hybrid_auth.repository;

import in.bank.hdfc.auth.hybrid_auth.entities.qr.QrSession;
import in.bank.hdfc.auth.hybrid_auth.entities.qr.QrStatus;
import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface QrRepository extends JpaRepository<QrSession, UUID> {

    /* ============================================================
       LOCKED FETCH (CRITICAL FOR SCAN)
       ============================================================ */

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @QueryHints({
            @QueryHint(name = "jakarta.persistence.lock.timeout", value = "3000")
    })
    @Query("""
        SELECT q FROM QrSession q
        WHERE q.qrId = :qrId
    """)
    Optional<QrSession> findByIdForUpdate(@Param("qrId") UUID qrId);


    /* ============================================================
       ACTIVE QR
       ============================================================ */

    @Query("""
        SELECT q FROM QrSession q
        WHERE q.session.sessionId = :sessionId
        AND q.status IN :statuses
        AND q.expiresAt > :now
        ORDER BY q.createdAt DESC
    """)
    Optional<QrSession> findActive(
            @Param("sessionId") UUID sessionId,
            @Param("statuses") List<QrStatus> statuses,
            @Param("now") Instant now
    );

    default Optional<QrSession> findActiveBySessionId(UUID sessionId, Instant now) {
        return findActive(
                sessionId,
                List.of(QrStatus.GENERATED, QrStatus.SCANNED),
                now
        );
    }
//    @Query("""
//    SELECT q FROM QrSession q
//    WHERE q.session.sessionId = :sessionId
//    AND q.status = 'SCANNED'
//    """)
//    Optional<QrSession> findScannedBySessionId(UUID sessionId); //Method 'findScannedBySessionId(java.util.UUID)' is never used
}