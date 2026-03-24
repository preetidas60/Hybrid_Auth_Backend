package in.bank.hdfc.auth.hybrid_auth.entities.auth;

public enum AuthStatus {

    // Initial
    PENDING,

    // User identified (QR scan / mobile login)
    IDENTIFIED,

    // OTP flow
    OTP_SENT,

    // Final decision
    APPROVED,
    REJECTED,

    // Terminal states
    EXPIRED,
    TOKEN_ISSUED
}