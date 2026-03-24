package in.bank.hdfc.auth.hybrid_auth.controller;


import lombok.RequiredArgsConstructor;

import org.springframework.web.bind.annotation.*;

import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.ApproveLoginRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.RegisterDeviceRequest;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.WhatsappHeader;
import in.bank.hdfc.auth.hybrid_auth.dto.auth.whatsApp.WhatsappLoginRequest;
import in.bank.hdfc.auth.hybrid_auth.service.whatsapp.WhatsAppService;

@RestController
@RequestMapping("/api/v1/whatsapp")
@RequiredArgsConstructor
public class WhatsappController {

    private final WhatsAppService whatsappService;

    @PostMapping("/register")
    public String register(@RequestHeader("User-Agent") String userAgent,
            @RequestHeader("Authorization") String authorization,
            @RequestBody RegisterDeviceRequest request) {

        WhatsappHeader header = new WhatsappHeader(userAgent, authorization);

        return whatsappService.registerDevice(header, request);
    }

    @PostMapping("/login")
    public String login(@RequestHeader("User-Agent") String userAgent,
            @RequestHeader("Authorization") String authorization,
            @RequestBody WhatsappLoginRequest request) {

        WhatsappHeader header = new WhatsappHeader(userAgent, authorization);

        return whatsappService.createLoginSession(header, request);
    }

    @PostMapping("/approve")
    public String approve(@RequestHeader("User-Agent") String userAgent,
            @RequestHeader("Authorization") String authorization,
            @RequestBody ApproveLoginRequest request) {

        WhatsappHeader header = new WhatsappHeader(userAgent, authorization);

        return whatsappService.approveLogin(header, request);
    }

    @GetMapping("/status/{sessionId}")
    public String status(
        @RequestHeader("User-Agent") String userAgent,
        @RequestHeader("Authorization") String authorization,
        @PathVariable String sessionId) {

        WhatsappHeader header = new WhatsappHeader(userAgent, authorization);

        return whatsappService.getSessionStatus(header,sessionId);
    }
}
