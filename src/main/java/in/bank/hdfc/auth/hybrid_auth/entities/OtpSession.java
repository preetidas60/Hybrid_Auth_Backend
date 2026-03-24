package in.bank.hdfc.auth.hybrid_auth.entities;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "otp_session",
        indexes = {
                @Index(name = "idx_otp_session_session_id", columnList = "session_id"),
                @Index(name = "idx_otp_session_expires_at", columnList = "expires_at")
        }
)
@Getter
@NoArgsConstructor
public class OtpSession {

    public static final int MAX_ATTEMPTS = 3;

    @Id
    @Column(name = "otp_session_id", nullable = false, updatable = false)
    private UUID otpSessionId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "session_id", nullable = false)
    private AuthSession session;

    @Column(nullable = false)
    private String otpHash;

    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    private int attempts;

    @Column(nullable = false)
    private boolean consumed;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    private Instant updatedAt;

    @Version
    private Long version; //Private field 'version' is never assigned

    public static OtpSession create(AuthSession session, String otpHash, Instant expiresAt) {

        OtpSession o = new OtpSession();
        o.otpSessionId = UUID.randomUUID();
        o.session = session;
        o.otpHash = otpHash;
        o.expiresAt = expiresAt;
        o.attempts = 0;
        o.consumed = false;
        o.createdAt = Instant.now();

        return o;
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

//    public boolean isValid() { //Method 'isValid()' is never used
//        return !consumed && !isExpired();
//    }

    public void incrementAttempts() {

        if (attempts >= MAX_ATTEMPTS) {
            throw new IllegalStateException("OTP_ATTEMPTS_EXCEEDED");
        }

        attempts++;
        updatedAt = Instant.now();
    }

    public void markConsumed() {

        if (consumed) {
            throw new IllegalStateException("OTP_ALREADY_USED");
        }

        if (isExpired()) {
            throw new IllegalStateException("OTP_EXPIRED");
        }

        consumed = true;
        updatedAt = Instant.now();
    }
}