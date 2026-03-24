package in.bank.hdfc.auth.hybrid_auth.entities;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(
        name = "users",
        indexes = {
                @Index(name = "idx_user_phone", columnList = "phone_number"),
                @Index(name = "idx_user_pan", columnList = "pan"),
                @Index(name = "idx_user_phone_pan", columnList = "phone_number,pan")
        }
)
@Getter
@Setter
@NoArgsConstructor
public class User {

    /* ================= ID ================= */

    @Id
    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    /* ================= CORE ================= */

    @Column(nullable = false, length = 100)
    private String name;

    @Column(name = "phone_number", nullable = false, unique = true, length = 15)
    private String phoneNumber;

    @Column(nullable = false, unique = true, length = 10)
    private String pan;

    @Column(nullable = false)
    private LocalDate dob;

    /* ================= FLAGS ================= */

    @Column(name = "whatsapp_registered", nullable = false)
    private boolean whatsappRegistered;

    @Column(name = "mobile_banking_registered", nullable = false)
    private boolean mobileBankingRegistered;

    /* ================= AUDIT ================= */

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at")
    private Instant updatedAt;

    @Version
    private Long version; //Private field 'version' is never assigned

    /* ================= FACTORY ================= */

    public static User create(
            UUID userId,
            String name,
            String phoneNumber,
            String pan,
            LocalDate dob
    ) {

        require(userId != null, "USER_ID_REQUIRED");
        require(valid(name), "NAME_REQUIRED");
        require(valid(phoneNumber), "PHONE_REQUIRED");
        require(valid(pan), "PAN_REQUIRED");
        require(dob != null, "DOB_REQUIRED");

        User user = new User();
        user.userId = userId;
        user.name = name.trim();
        user.phoneNumber = normalizePhone(phoneNumber);
        user.pan = normalizePan(pan);
        user.dob = dob;
        user.whatsappRegistered = false;
        user.mobileBankingRegistered = false;

        return user;
    }

    /* ================= DOMAIN ================= */
    // used during registration flows
    public void enableWhatsApp() { //Method 'enableWhatsApp()' is never used
        this.whatsappRegistered = true;
    }

    public void enableMobileBanking() { //Method 'enableMobileBanking()' is never used
        this.mobileBankingRegistered = true;
    }

    /* ================= LIFECYCLE ================= */

    @PrePersist
    void onCreate() {
        this.createdAt = Instant.now();
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    /* ================= VALIDATION ================= */

    private static void require(boolean condition, String message) {
        if (!condition) throw new IllegalArgumentException(message);
    }

    private static boolean valid(String value) {
        return value != null && !value.isBlank();
    }

    private static String normalizePhone(String phone) {
        return phone.trim();
    }

    private static String normalizePan(String pan) {
        return pan.trim().toUpperCase();
    }
}