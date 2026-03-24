package in.bank.hdfc.auth.hybrid_auth.repository;

import org.springframework.data.jpa.repository.JpaRepository;

public interface WhatsappLoginSessionRepository extends JpaRepository<in.bank.hdfc.auth.hybrid_auth.entities.whatsapp.WhatsappLoginSession, String> {
}