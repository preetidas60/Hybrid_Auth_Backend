package in.bank.hdfc.auth.hybrid_auth.entities.auth;

import in.bank.hdfc.auth.hybrid_auth.entities.User;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "auth_session",
        indexes = {
                @Index(name = "idx_auth_session_device", columnList = "device_id"),
                @Index(name = "idx_auth_session_status", columnList = "status"),
                @Index(name = "idx_auth_session_expires", columnList = "expires_at")
        }
)
@Getter
@NoArgsConstructor
public class AuthSession {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID sessionId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User user;

    @Column(nullable = false, length = 100)
    private String deviceId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AuthType authType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ClientType clientType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AuthStatus status;

    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    private Instant completedAt;

    @Column(nullable = false)
    private boolean consumed;

    @Version
    private Long version; //Private field 'version' is never assigned

    /* =========================================================
       FACTORY
       ========================================================= */

    public static AuthSession create(
            String deviceId,
            AuthType authType,
            ClientType clientType,
            Instant expiresAt,
            Clock clock
    ) {

        if (deviceId == null || deviceId.isBlank()) {
            throw new IllegalArgumentException("DEVICE_ID_REQUIRED");
        }

        AuthSession session = new AuthSession();
        session.deviceId = deviceId;
        session.authType = authType;
        session.clientType = clientType;
        session.expiresAt = expiresAt;
        session.status = AuthStatus.PENDING;
        session.createdAt = Instant.now(clock);
        session.consumed = false;

        return session;
    }

    /* =========================================================
       STATE CHECKS
       ========================================================= */

    public boolean isExpired(Clock clock) {
        return Instant.now(clock).isAfter(expiresAt);
    }

    public boolean isTerminal() {
        return status == AuthStatus.REJECTED
                || status == AuthStatus.EXPIRED
                || status == AuthStatus.TOKEN_ISSUED;
    }

    public boolean isApproved() {
        return status == AuthStatus.APPROVED;
    }

    public boolean isConsumable(Clock clock) {
        return isApproved() && !consumed && !isExpired(clock);
    }

    /* =========================================================
       TRANSITIONS
       ========================================================= */

    public void assignUser(User user, Clock clock) {

        ensureActive(clock);
        ensureState(AuthStatus.PENDING);

        if (this.user != null) {
            throw new AuthSessionException("USER_ALREADY_ASSIGNED");
        }

        this.user = user;
        this.status = AuthStatus.IDENTIFIED;
    }

    public void markOtpSent(Clock clock) {

        ensureActive(clock);
        ensureState(AuthStatus.IDENTIFIED);

        if (authType != AuthType.OTP) {
            throw new AuthSessionException("INVALID_AUTH_TYPE");
        }

        this.status = AuthStatus.OTP_SENT;
    }

    public void approve(Clock clock) {

        ensureActive(clock);

        if (user == null) {
            throw new AuthSessionException("USER_NOT_BOUND");
        }

        // QR approval
        if (authType == AuthType.QR) {
            this.status = AuthStatus.APPROVED;
            this.completedAt = Instant.now(clock);
            return;
        }

        // OTP / WhatsApp approval
        if (status != AuthStatus.IDENTIFIED && status != AuthStatus.OTP_SENT) {
            throw new AuthSessionException("INVALID_STATE");
        }

        this.status = AuthStatus.APPROVED;
        this.completedAt = Instant.now(clock);
    }

    public void reject(Clock clock) {

        ensureActive(clock);

        this.status = AuthStatus.REJECTED;
        this.completedAt = Instant.now(clock);
    }

    public void expire(Clock clock) {

        if (isTerminal()) return;

        this.status = AuthStatus.EXPIRED;
        this.completedAt = Instant.now(clock);
    }

    public void markTokenIssued(Clock clock) {

        ensureActive(clock);

        if (status != AuthStatus.APPROVED || consumed) {
            throw new AuthSessionException("INVALID_TOKEN_ISSUE");
        }

        this.status = AuthStatus.TOKEN_ISSUED;
        this.consumed = true;
        this.completedAt = Instant.now(clock);
    }

    /* =========================================================
       SECURITY
       ========================================================= */

    public void validateOwnership(String deviceId, ClientType clientType) {

        // Device must match
        if (!this.deviceId.equals(deviceId)) {
            throw new AuthSessionException("DEVICE_MISMATCH");
        }

        // For non-QR flows enforce client type
        if (authType != AuthType.QR && this.clientType != clientType) {
            throw new AuthSessionException("CLIENT_TYPE_MISMATCH");
        }
    }

    /* =========================================================
       INTERNAL HELPERS
       ========================================================= */

    public void ensureActive(Clock clock) {

        if (isExpired(clock)) {
            expire(clock);
            throw new AuthSessionException("SESSION_EXPIRED");
        }

        if (isTerminal()) {
            throw new AuthSessionException("SESSION_TERMINATED");
        }
    }

    private void ensureState(AuthStatus expected) {

        if (this.status != expected) {
            throw new AuthSessionException("INVALID_STATE");
        }
    }
    public boolean isPending() { //Calls to boolean method 'isPending()' are always inverted
        return status == AuthStatus.PENDING;
    }
}