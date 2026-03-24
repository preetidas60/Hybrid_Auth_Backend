package in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class WhatsappHeader {
    private String userAgent;
    private String authorization;
}
