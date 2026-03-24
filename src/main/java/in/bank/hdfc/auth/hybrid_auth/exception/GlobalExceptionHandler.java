package in.bank.hdfc.auth.hybrid_auth.exception;

import in.bank.hdfc.auth.hybrid_auth.dto.common.ApiResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;



@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    /* =========================================================
       AUTH SESSION / BUSINESS ERRORS
       ========================================================= */

    @ExceptionHandler(AuthSessionException.class)
    public ResponseEntity<ApiResponse<Void>> handleAuthSession(AuthSessionException ex) { //Method 'handleAuthSession(in.bank.hdfc.auth.hybrid_auth.exception.AuthSessionException)' is never used

        log.warn("Business exception: ", ex);

        return ResponseEntity
                .badRequest()
                .body(ApiResponse.failure("AUTH_400", ex.getMessage()));
    }

    /* =========================================================
       VALIDATION ERRORS
       ========================================================= */

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiResponse<Void>> handleValidation( //Method 'handleValidation(org.springframework.web.bind.MethodArgumentNotValidException)' is never used
            MethodArgumentNotValidException ex) {

        String message = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .map(err -> err.getDefaultMessage() != null ? err.getDefaultMessage() : "INVALID_REQUEST")
                .findFirst()
                .orElse("INVALID_REQUEST");

        log.warn("Validation error: {}", message);

        return ResponseEntity
                .badRequest()
                .body(ApiResponse.failure("REQ_400", message));
    }

    /* =========================================================
       BAD REQUEST
       ========================================================= */

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ApiResponse<Void>> handleBadRequest(IllegalArgumentException ex) { //Method 'handleBadRequest(java.lang.IllegalArgumentException)' is never used

        log.warn("Bad request: {}", ex.getMessage());

        return ResponseEntity
                .badRequest()
                .body(ApiResponse.failure("REQ_400", ex.getMessage()));
    }

    /* =========================================================
       AUTHENTICATION FAILURE
       ========================================================= */

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ApiResponse<Void>> handleAuthentication(AuthenticationException ex) { //Method 'handleAuthentication(org.springframework.security.core.AuthenticationException)' is never used

        log.warn("Authentication failed: {}", ex.getMessage());

        return ResponseEntity
                .status(HttpStatus.UNAUTHORIZED)
                .body(ApiResponse.failure("AUTH_401", "Unauthorized"));
    }

    /* =========================================================
       ACCESS DENIED
       ========================================================= */

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ApiResponse<Void>> handleAccessDenied(AccessDeniedException ex) { //Method 'handleAccessDenied(org.springframework.security.access.AccessDeniedException)' is never used

        log.warn("Access denied: {}", ex.getMessage());

        return ResponseEntity
                .status(HttpStatus.FORBIDDEN)
                .body(ApiResponse.failure("AUTH_403", "Access denied"));
    }

    /* =========================================================
       SYSTEM / UNKNOWN ERRORS
       ========================================================= */

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ApiResponse<Void>> handleUnknown(Exception ex) { //Method 'handleUnknown(java.lang.Exception)' is never used

        log.error("Unexpected system error", ex);

        return ResponseEntity
                .status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ApiResponse.failure("SYS_500", "Internal server error"));
    }
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ApiResponse<Void>> handleMismatch( //Method 'handleMismatch(org.springframework.web.method.annotation.MethodArgumentTypeMismatchException)' is never used
            MethodArgumentTypeMismatchException ex) {

        log.warn("Invalid parameter type: {}", ex.getMessage());

        return ResponseEntity
                .badRequest()
                .body(ApiResponse.failure("REQ_400", "INVALID_SESSION_ID"));
    }
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiResponse<Void>> handleJsonParse(
            HttpMessageNotReadableException ex) {

        log.warn("Malformed JSON request", ex);

        return ResponseEntity
                .badRequest()
                .body(ApiResponse.failure("REQ_400", "INVALID_JSON"));
    }
}