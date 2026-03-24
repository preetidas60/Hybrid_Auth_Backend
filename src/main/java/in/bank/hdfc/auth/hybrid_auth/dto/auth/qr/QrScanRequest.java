package in.bank.hdfc.auth.hybrid_auth.dto.auth.qr;

import java.util.UUID;

public record QrScanRequest(
        UUID qrId
) {}