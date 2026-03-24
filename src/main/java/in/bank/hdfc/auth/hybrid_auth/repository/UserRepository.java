package in.bank.hdfc.auth.hybrid_auth.repository;

import in.bank.hdfc.auth.hybrid_auth.entities.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.time.LocalDate;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    /* ================= SIMPLE ================= */

    Optional<User> findByPhoneNumber(String phoneNumber);

//    boolean existsByPhoneNumber(String phoneNumber); //Method 'existsByPhoneNumber(java.lang.String)' is never used

    /* ================= SAFE QUERIES ================= */

    @Query("""
        SELECT u FROM User u
        WHERE u.phoneNumber = :phone
        AND u.dob = :dob
    """)
    Optional<User> findByPhoneAndDob(String phone, LocalDate dob);

    @Query("""
        SELECT u FROM User u
        WHERE u.pan = :pan
        AND u.dob = :dob
    """)
    Optional<User> findByPanAndDob(String pan, LocalDate dob);

//    @Query("""
//        SELECT u FROM User u
//        WHERE u.phoneNumber = :phone
//        AND u.pan = :pan
//        AND u.dob = :dob
//    """)
//    Optional<User> findByFullIdentity( // Method 'findByFullIdentity(java.lang.String, java.lang.String, java.time.LocalDate)' is never used
//            String phone,
//            String pan,
//            LocalDate dob
//    );
}