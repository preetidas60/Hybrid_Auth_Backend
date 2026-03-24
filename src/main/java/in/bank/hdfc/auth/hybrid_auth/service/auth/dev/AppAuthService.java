package in.bank.hdfc.auth.hybrid_auth.service.auth.dev;

import in.bank.hdfc.auth.hybrid_auth.entities.User;
import in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException;
import in.bank.hdfc.auth.hybrid_auth.security.ClientType;
import in.bank.hdfc.auth.hybrid_auth.repository.UserRepository;
import in.bank.hdfc.auth.hybrid_auth.util.jwt.JwtUtil;
import org.springframework.stereotype.Service;

@Service
public class AppAuthService {

    private final JwtUtil jwtUtil;
    private final UserRepository userRepository;

    public AppAuthService(JwtUtil jwtUtil,
                          UserRepository userRepository) {
        this.jwtUtil = jwtUtil;
        this.userRepository = userRepository;
    }

    public String login(String deviceId, String mobile) {

        User user = userRepository.findByPhoneNumber(mobile)
                .orElseThrow(() -> new AuthSessionException("USER_NOT_FOUND"));
        if (!user.isMobileBankingRegistered()) {
            throw new AuthSessionException("MOBILE_APP_NOT_REGISTERED");
        }
        return jwtUtil.generateAppToken(
                user.getUserId(),
                deviceId,
                ClientType.MOBILE_APP
        );
    }
}