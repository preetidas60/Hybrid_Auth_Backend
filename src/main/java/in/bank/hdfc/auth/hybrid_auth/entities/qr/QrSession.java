package in.bank.hdfc.auth.hybrid_auth.entities.qr;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthSession;
import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Clock;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "qr_session",
        indexes = {
                @Index(name = "idx_qr_session_session", columnList = "session_id"),
                @Index(name = "idx_qr_status", columnList = "status"),
                @Index(name = "idx_qr_expires", columnList = "expires_at")
        }
)
@Getter
@NoArgsConstructor
public class QrSession {

    @Id
    @Column(name = "qr_id", nullable = false, updatable = false)
    private UUID qrId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "session_id", nullable = false)
    private AuthSession session;

    @Column(nullable = false)
    private String deviceId; // web device

    @Column(name = "scanned_by_device")
    private String scannedByDevice;

    @Column(name = "scanned_ip")
    private String scannedIp;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private Instant expiresAt;

    private Instant scannedAt;

    private Instant usedAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private QrStatus status;

    @Version
    private Long version; //Private field 'version' is never assigned

    /* ---------- FACTORY ---------- */

    public static QrSession create(
            UUID qrId,
            AuthSession session,
            String deviceId,
            Instant expiresAt,
            Clock clock
    ) {

        if (qrId == null) throw new IllegalArgumentException("QR_ID_REQUIRED");
        if (session == null) throw new IllegalArgumentException("SESSION_REQUIRED");
        if (deviceId == null || deviceId.isBlank()) throw new IllegalArgumentException("DEVICE_REQUIRED");

        QrSession qr = new QrSession();
        qr.qrId = qrId;
        qr.session = session;
        qr.deviceId = deviceId;
        qr.createdAt = Instant.now(clock);
        qr.expiresAt = expiresAt;
        qr.status = QrStatus.GENERATED;

        return qr;
    }

    /* ---------- STATE ---------- */

    public boolean isExpired(Clock clock) {
        return Instant.now(clock).isAfter(expiresAt);
    }

    public boolean isGenerated() { //Calls to boolean method 'isGenerated()' are always inverted
        return status == QrStatus.GENERATED;
    }

    public boolean isScanned() {
        return status == QrStatus.SCANNED;
    } //Calls to boolean method 'isScanned()' are always inverted

    public boolean isTerminal() {
        return status == QrStatus.USED
                || status == QrStatus.EXPIRED
                || status == QrStatus.CANCELLED;
    }

    /* ---------- TRANSITIONS ---------- */

    public void markScanned(Clock clock, String scanningDeviceId, String ip) {

        ensureActive(clock);
        if (!isGenerated()) {
            throw new IllegalStateException("QR_ALREADY_SCANNED");
        }

        if (deviceId != null && deviceId.equals(scanningDeviceId)) {
            throw new SecurityException("SELF_SCAN_NOT_ALLOWED");
        }

        this.status = QrStatus.SCANNED;
        this.scannedAt = Instant.now(clock);
        this.scannedByDevice = scanningDeviceId;
        this.scannedIp = ip;
    }

    public void markUsed(Clock clock, String scanningDeviceId) {

        if (!isScanned()) {
            throw new IllegalStateException("QR_NOT_SCANNED");
        }

        if (!scanningDeviceId.equals(scannedByDevice)) {
            throw new SecurityException("INVALID_SCAN_DEVICE");
        }

        ensureActive(clock);

        this.status = QrStatus.USED;
        this.usedAt = Instant.now(clock);
    }

    public void expire() {
        if (!isTerminal()) {
            status = QrStatus.EXPIRED;
        }
    }

    private void ensureActive(Clock clock) {

        if (isExpired(clock)) {
            expire();
            throw new IllegalStateException("QR_EXPIRED");
        }

        if (isTerminal()) {
            throw new IllegalStateException("QR_ALREADY_TERMINATED");
        }
    }
    public void cancel() {

        ensureNotTerminal();

        if (!isScanned()) {
            throw new IllegalStateException("QR_NOT_SCANNED");
        }

        this.status = QrStatus.CANCELLED;
    }
    private void ensureNotTerminal() {
        if (isTerminal()) {
            throw new IllegalStateException("QR_ALREADY_TERMINATED");
        }
    }
}