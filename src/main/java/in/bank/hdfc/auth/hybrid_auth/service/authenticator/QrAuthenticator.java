package in.bank.hdfc.auth.hybrid_auth.service.authenticator;

import in.bank.hdfc.auth.hybrid_auth.entities.auth.AuthType;
import in.bank.hdfc.auth.hybrid_auth.entities.qr.QrSession;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.service.qr.QrService;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class QrAuthenticator implements Authenticator {

    private final QrService qrService;

    public QrAuthenticator(QrService qrService) {
        this.qrService = qrService;
    }

    /* ============================================================
       TYPE
       ============================================================ */

    @Override
    public AuthType getType() {
        return AuthType.QR;
    }

    /* ============================================================
       INIT (WEB SIDE → GENERATE QR)
       ============================================================ */

    @Override
    public void init(AuthContext context) {

        validateInitContext(context);
        UUID sessionId = context.sessionId();
        String deviceId = context.deviceId();


        qrService.generate(sessionId, deviceId);
    }

    /* ============================================================
       VALIDATE (OPTIONAL PRE-CHECK)
       ============================================================ */

    @Override
    public void validate(AuthContext context) {

        UUID sessionId = context.sessionId();
        UUID qrId = extractQrId(context.payload());

        QrSession qr = qrService.validate(qrId);

        // 🔐 Ensure QR belongs to correct session
        if (!qr.getSession().getSessionId().equals(sessionId)) {
            throw new AuthSessionException("QR_SESSION_MISMATCH");
        }
    }

    /* ============================================================
       INTERNAL VALIDATION
       ============================================================ */

    private void validateInitContext(AuthContext context) {

        if (context.sessionId() == null) {
            throw new AuthSessionException("SESSION_ID_REQUIRED");
        }


        if (context.deviceId() == null || context.deviceId().isBlank()) {
            throw new AuthSessionException("DEVICE_ID_REQUIRED");
        }

        // 🔐 QR generation should only come from WEB
        if (context.clientType() != ClientType.WEB) {
            throw new AuthSessionException("INVALID_CLIENT_FOR_QR_INIT");
        }
    }

    private UUID extractQrId(Object payload) {

        if (payload == null) { //'if' statement can be replaced with 'switch' statement
            throw new AuthSessionException("QR_ID_REQUIRED");
        }

        if (payload instanceof UUID uuid) {
            return uuid;
        }

        if (payload instanceof String str) {
            try {
                return UUID.fromString(str.trim());
            } catch (Exception e) {
                throw new AuthSessionException("INVALID_QR_ID");
            }
        }

        throw new AuthSessionException("INVALID_PAYLOAD_TYPE");
    }
}