package in.bank.hdfc.auth.hybrid_auth.service.whatsapp;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.ApproveLoginRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.RegisterDeviceRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.WhatsappHeader;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.WhatsappLoginRequest;
import in.bank.hdfc.auth.hybrid_auth.entities.User;
import in.bank.hdfc.auth.hybrid_auth.entities.whatsapp.WhatsappDevice;
import in.bank.hdfc.auth.hybrid_auth.entities.whatsapp.WhatsappLoginSession;
import in.bank.hdfc.auth.hybrid_auth.repository.UserRepository;
import in.bank.hdfc.auth.hybrid_auth.repository.WhatsappDeviceRepository;
import in.bank.hdfc.auth.hybrid_auth.repository.WhatsappLoginSessionRepository;
import in.bank.hdfc.auth.hybrid_auth.service.websocket.WebSocketSessionStore;
import lombok.AllArgsConstructor;

import org.springframework.stereotype.Service;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.UUID;

@Service
@AllArgsConstructor
public class WhatsAppService {

    private final UserRepository userRepository;

    private final WhatsappDeviceRepository deviceRepository;

    private final WhatsappLoginSessionRepository sessionRepository;

    private final WebSocketSessionStore sessionStore;

    public String registerDevice(WhatsappHeader header, RegisterDeviceRequest request) {

        User user = userRepository
                .findByPhoneNumber(request.getMobileNumber())
                .orElseThrow(() -> new RuntimeException("User not found"));

        String deviceToken = UUID.randomUUID().toString();

        WhatsappDevice device = WhatsappDevice.builder()
                .customerId(user.getUserId())
                .deviceId(request.getDeviceId())
                .deviceToken(deviceToken)
                .deviceModel(request.getDeviceModel())
                .build();

        deviceRepository.save(device);

        user.setWhatsappRegistered(true);

        userRepository.save(user);

        return "Device Token " + deviceToken;
    }

    public String createLoginSession(WhatsappHeader header, WhatsappLoginRequest request) {

        User user = userRepository
                .findByPhoneNumber(request.getMobileNumber())
                .orElseThrow(() -> new RuntimeException("User not found"));

        WhatsappDevice device = deviceRepository
                .findByCustomerId(user.getUserId())
                .orElseThrow(() -> new RuntimeException("Device not found"));

        String sessionId = UUID.randomUUID().toString();

        WhatsappLoginSession session = WhatsappLoginSession.builder()
                .sessionId(sessionId)
                .customerId(user.getUserId())
                .deviceToken(device.getDeviceToken())
                .status("PENDING")
                .createdAt(LocalDateTime.now())
                .expiresAt(LocalDateTime.now().plusSeconds(60))
                .build();

        sessionRepository.save(session);

        WebSocketSession socket = sessionStore.getSession(device.getDeviceToken());

        if (socket != null && socket.isOpen()) {

            String message = """
                    {
                        "type":"LOGIN_REQUEST",
                        "sessionId":"%s",
                        "device":"%s",
                        "location":"Guwahati"
                    }
                    """.formatted(sessionId, request.getDeviceInfo());

            try {
                socket.sendMessage(new TextMessage(message));
            } catch (IOException e) {
                e.printStackTrace();
            }
        }

        return "Session ID: " + sessionId;
    }

    public String approveLogin(WhatsappHeader header, ApproveLoginRequest request) {

        WhatsappLoginSession session = sessionRepository
                .findById(request.getSessionId())
                .orElseThrow(() -> new RuntimeException("Session not found"));

        if (!session.getDeviceToken().equals(request.getDeviceToken()))
            throw new RuntimeException("Invalid device");

        if (request.getApproved())
            session.setStatus("APPROVED");
        else
            session.setStatus("REJECTED");

        sessionRepository.save(session);

        return "Login Status: " + session.getStatus();
    }

    public String getSessionStatus(WhatsappHeader header, String sessionId) {

        WhatsappLoginSession session = sessionRepository
                .findById(sessionId)
                .orElseThrow(() -> new RuntimeException("Session not found"));

        return session.getStatus();
    }
}