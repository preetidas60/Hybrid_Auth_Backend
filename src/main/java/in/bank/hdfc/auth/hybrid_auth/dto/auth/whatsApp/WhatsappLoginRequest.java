package in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp;

import lombok.Data;

@Data
public class WhatsappLoginRequest {

    private String mobileNumber;

    private String deviceInfo;
}
