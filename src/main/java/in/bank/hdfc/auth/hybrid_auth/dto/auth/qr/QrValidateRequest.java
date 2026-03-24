package in.bank.hdfc.auth.hybrid_auth.dto.auth.qr;

import jakarta.validation.constraints.NotNull;

import java.util.UUID;

public record QrValidateRequest(
        @NotNull UUID qrId
) {}