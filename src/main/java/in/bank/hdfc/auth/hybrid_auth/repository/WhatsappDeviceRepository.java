package in.bank.hdfc.auth.hybrid_auth.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import in.bank.hdfc.auth.hybrid_auth.entities.whatsapp.WhatsappDevice;

import java.util.Optional;
import java.util.UUID;

public interface WhatsappDeviceRepository extends JpaRepository<WhatsappDevice, UUID> {

    Optional<WhatsappDevice> findByDeviceToken(String deviceToken);

    Optional<WhatsappDevice> findByCustomerId(UUID customerId);
}
