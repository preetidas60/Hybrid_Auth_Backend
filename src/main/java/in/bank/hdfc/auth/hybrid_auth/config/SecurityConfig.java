
package in.bank.hdfc.auth.hybrid_auth.config;

import in.bank.hdfc.auth.hybrid_auth.security.filter.JwtAuthenticationFilter;
import in.bank.hdfc.auth.hybrid_auth.security.filter.RequestHeaderValidationFilter;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtFilter;
    private final RequestHeaderValidationFilter headerValidationFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtFilter,
                          RequestHeaderValidationFilter headerValidationFilter) {
        this.jwtFilter = jwtFilter;
        this.headerValidationFilter = headerValidationFilter;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {

        return http

                /* ---------- CSRF ---------- */
                .csrf(AbstractHttpConfigurer::disable)

                /* ---------- CORS ---------- */
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                /* ---------- HEADERS ---------- */
                .headers(headers -> headers
                        .httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31536000)
                        )
                        .contentSecurityPolicy(csp ->
                                csp.policyDirectives("default-src 'self'")
                        )
                        .frameOptions(HeadersConfigurer.FrameOptionsConfig::deny)
                        .referrerPolicy(ref ->
                                ref.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)
                        )
                )

                /* ---------- SESSION ---------- */
                .sessionManagement(sm ->
                        sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )

                /* ---------- EXCEPTION HANDLING ---------- */
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint())
                        .accessDeniedHandler(accessDeniedHandler())
                )

                /* ---------- AUTHORIZATION ---------- */
                .authorizeHttpRequests(auth -> auth

                        /* Preflight */
                        .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()

                        /* Public */
                        .requestMatchers(HttpMethod.POST,
                                "/api/v1/auth/init",
                                "/api/v1/auth/app-login"
                        ).permitAll()

                        /* Health */
                        .requestMatchers("/actuator/health").permitAll()

                        /* Secure Actuator */
                        .requestMatchers("/actuator/**").hasAuthority("SCOPE_INTERNAL")

                        /* PRE_AUTH */
                        .requestMatchers(HttpMethod.POST,
                                "/api/v1/auth/session/init",
                                "/api/v1/user/details/identify"
                        ).hasAuthority("SCOPE_PRE_AUTH")

                        .requestMatchers(
                                "/api/v1/auth/session/fetch",
                                "/api/v1/auth/otp/**",
                                "/api/v1/auth/qr/generate",
                                "/api/v1/auth/token"
                        ).hasAuthority("SCOPE_PRE_AUTH")

                        /* INTERNAL */
                        .requestMatchers(
                                "/api/v1/auth/qr/validate",
                                "/api/v1/auth/session/approve",
                                "/api/v1/auth/session/reject"
                        ).hasAuthority("SCOPE_INTERNAL")

                        /* USER */
                        .requestMatchers(
                                "/api/v1/user/details/me"
                        ).hasAuthority("SCOPE_USER")

                        .anyRequest().authenticated()
                )

                /* ---------- FILTER CHAIN ---------- */

                // 🔥 1. Header validation FIRST
                .addFilterBefore(headerValidationFilter, UsernamePasswordAuthenticationFilter.class)

                // 🔥 2. JWT authentication AFTER header validation
                .addFilterAfter(jwtFilter, RequestHeaderValidationFilter.class)

                .build();
    }

    /* ---------- AUTH ENTRY POINT ---------- */
    @Bean
    public AuthenticationEntryPoint authenticationEntryPoint() {
        return (req, res, ex) -> {
            res.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            res.setContentType("application/json");
            res.getWriter().write("""
                {
                  "status": {
                    "code": "AUTH_401",
                    "message": "Unauthorized"
                  },
                  "data": null
                }
            """);
        };
    }

    /* ---------- ACCESS DENIED ---------- */
    @Bean
    public AccessDeniedHandler accessDeniedHandler() {
        return (req, res, ex) -> {
            res.setStatus(HttpServletResponse.SC_FORBIDDEN);
            res.setContentType("application/json");
            res.getWriter().write("""
                {
                  "status": {
                    "code": "AUTH_403",
                    "message": "Access denied"
                  },
                  "data": null
                }
            """);
        };
    }

    /* ---------- CORS CONFIG ---------- */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {

        CorsConfiguration config = new CorsConfiguration();

        config.setAllowedOrigins(List.of(
                "http://localhost:3000",
                "https://yourdomain.com"
        ));

        config.setAllowedMethods(List.of(
                "GET", "POST", "PUT", "DELETE", "OPTIONS"
        ));

        config.setAllowedHeaders(List.of(
                "Authorization",
                "Content-Type",
                "X-Device-Id",
                "X-Client-Type",
                "X-Journey-Name"
        ));

        config.setExposedHeaders(List.of("Authorization"));

        config.setAllowCredentials(true);

        config.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource();

        source.registerCorsConfiguration("/**", config);

        return source;
    }
}