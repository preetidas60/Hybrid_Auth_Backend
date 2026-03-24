package in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp;

import lombok.Data;

@Data
public class RegisterDeviceRequest {

    private String mobileNumber;

    private String deviceId;

    private String deviceModel;
}
