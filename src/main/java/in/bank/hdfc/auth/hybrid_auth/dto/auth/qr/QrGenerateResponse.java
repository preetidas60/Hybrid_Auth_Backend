package in.bank.hdfc.auth.hybrid_auth.dto.auth.qr;

import java.util.UUID;

public record QrGenerateResponse(
        UUID qrId,
        String qrBase64,   // ✅ rename
        long expiresIn,
        String deeplink
) {}