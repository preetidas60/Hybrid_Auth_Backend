package in.bank.hdfc.auth.hybrid_auth.service.authenticator;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;

public interface Authenticator {

    /* ============================================================
       TYPE
       ============================================================ */

    AuthType getType();

    /* ============================================================
       INIT (START AUTH FLOW)
       ============================================================ */

    void init(AuthContext context);

    /* ============================================================
       VALIDATE (VERIFY STEP INPUT)
       ============================================================ */

    void validate(AuthContext context);
}