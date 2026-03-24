package in.bank.hdfc.auth.hybrid_auth.service.user;

import in.bank.hdfc.auth.hybrid_auth.entities.User;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.repository.UserRepository;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.util.UUID;

@Service
public class UserService {

    private final UserRepository repository;

    public UserService(UserRepository repository) {
        this.repository = repository;
    }

    public User identify(String phoneNumber, String pan, LocalDate dob) {

        phoneNumber = normalize(phoneNumber);
        pan = normalizePan(pan);


        if (phoneNumber != null) {
            return repository
                    .findByPhoneAndDob(phoneNumber, dob)
                    .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
        }

        if (pan != null) {
            return repository
                    .findByPanAndDob(pan, dob)
                    .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
        }

        throw new AuthSessionException("INVALID_IDENTIFY_INPUT");
    }

    public User getUser(UUID userId) {
        return repository.findById(userId)
                .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
    }

    /* ================= HELPERS ================= */

    private String normalize(String value) {
        if (value == null) return null;
        value = value.trim();
        return value.isBlank() ? null : value;
    }

    private String normalizePan(String pan) {
        if (pan == null) return null;
        pan = pan.trim().toUpperCase();
        return pan.isBlank() ? null : pan;
    }
}