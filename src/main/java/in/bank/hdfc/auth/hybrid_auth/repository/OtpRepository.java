package in.bank.hdfc.auth.hybrid_auth.repository;

import in.bank.hdfc.auth.hybrid_auth.entities.OtpSession;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface OtpRepository extends JpaRepository<OtpSession, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT o FROM OtpSession o
        WHERE o.session.sessionId = :sessionId
        AND o.expiresAt > :now
        AND o.consumed = false
        ORDER BY o.createdAt DESC
    """)
    List<OtpSession> findActiveForUpdate(UUID sessionId, Instant now);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT o FROM OtpSession o
        WHERE o.otpSessionId = :id
    """)
    Optional<OtpSession> findByIdForUpdate(UUID id);
}