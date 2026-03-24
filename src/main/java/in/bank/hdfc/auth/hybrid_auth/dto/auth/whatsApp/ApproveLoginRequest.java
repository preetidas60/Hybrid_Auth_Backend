package in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp;

import lombok.Data;

@Data
public class ApproveLoginRequest {

    private String sessionId;

    private String deviceToken;

    private Boolean approved;
}
