package in.bank.hdfc.auth.hybrid_auth.entities.whatsapp;


import java.util.UUID;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "whatsapp_devices")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class WhatsappDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    private UUID customerId;

    private String deviceId;

    private String deviceToken;

    private String deviceModel;
}
