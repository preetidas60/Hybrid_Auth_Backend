package in.bank.hdfc.auth.hybrid_auth.entities.whatsapp;



import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "whatsapp_login_sessions")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class WhatsappLoginSession {

    @Id
    private String sessionId;

    private UUID customerId;

    private String deviceToken;

    private String status;

    private LocalDateTime createdAt;

    private LocalDateTime expiresAt;
}
