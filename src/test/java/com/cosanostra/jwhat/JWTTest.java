package com.cosanostra.jwhat;

import com.cosanostra.jwhat.exceptions.ClaimValidationException;
import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import com.cosanostra.jwhat.exceptions.NotBeforeException;
import com.cosanostra.jwhat.exceptions.TokenExpiredException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JWTTest {

    // 32+ bytes, required for HS256 now that weak secrets are rejected instead of padded.
    private static final String SECRET = "correct-horse-battery-staple-32b!";
    private static final String OTHER_SECRET = "a-totally-different-32-byte-key!!";

    private Map<String, Object> payload;

    @BeforeEach
    void setUp() {
        payload = new HashMap<>();
        payload.put("userId", 1);
        payload.put("role", "admin");
    }

    // ── sign/verify happy path ──────────────────────────────────────────

    @Test
    void signProducesThreePartToken() {
        String token = JWT.sign(payload, SECRET);
        assertEquals(3, token.split("\\.").length);
    }

    @Test
    void verifyReturnsOriginalPayload() {
        String token = JWT.sign(payload, SECRET);
        Map<String, Object> verified = JWT.verify(token, SECRET);
        assertEquals(1, verified.get("userId"));
        assertEquals("admin", verified.get("role"));
    }

    @Test
    void verifyIncludesRegisteredClaimsFromOptions() {
        JWTOptions options = JWTOptions.builder()
                .issuer("cosanostra")
                .subject("user123")
                .audience("mobile-app")
                .jwtId("abc-123")
                .build();

        String token = JWT.sign(payload, SECRET, options);
        Map<String, Object> verified = JWT.verify(token, SECRET, options);

        assertEquals("cosanostra", verified.get("iss"));
        assertEquals("user123", verified.get("sub"));
        assertEquals("abc-123", verified.get("jti"));
    }

    @Test
    void noTimestampOmitsIatClaim() {
        JWTOptions options = JWTOptions.builder().noTimestamp(true).build();
        String token = JWT.sign(payload, SECRET, options);
        Map<String, Object> verified = JWT.verify(token, SECRET);
        assertFalse(verified.containsKey("iat"));
    }

    // ── wrong secret / tampering ─────────────────────────────────────────

    @Test
    void verifyWithWrongSecretThrowsInvalidToken() {
        String token = JWT.sign(payload, SECRET);
        assertThrows(InvalidTokenException.class, () -> JWT.verify(token, OTHER_SECRET));
    }

    @Test
    void verifyMalformedTokenThrowsInvalidToken() {
        assertThrows(InvalidTokenException.class, () -> JWT.verify("not.a.jwt", SECRET));
    }

    // ── null checks ──────────────────────────────────────────────────────

    @Test
    void signNullPayloadThrows() {
        assertThrows(InvalidTokenException.class, () -> JWT.sign(null, SECRET));
    }

    @Test
    void signNullSecretThrows() {
        assertThrows(InvalidTokenException.class, () -> JWT.sign(payload, (String) null));
    }

    @Test
    void verifyNullTokenThrows() {
        assertThrows(InvalidTokenException.class, () -> JWT.verify(null, SECRET));
    }

    @Test
    void decodeNullTokenThrows() {
        assertThrows(InvalidTokenException.class, () -> JWT.decode(null));
    }

    // ── BUG FIX regression: weak secrets rejected, not zero-padded ──────

    @Test
    void signWithWeakSecretIsRejectedNotPadded() {
        InvalidTokenException ex = assertThrows(InvalidTokenException.class,
                () -> JWT.sign(payload, "tooShort"));
        assertTrue(ex.getMessage().contains("WeakKeyError"));
    }

    @Test
    void verifyWithWeakSecretIsRejected() {
        assertThrows(InvalidTokenException.class, () -> JWT.verify("a.b.c", "short"));
    }

    // ── expiration ───────────────────────────────────────────────────────

    @Test
    void expiredTokenThrowsTokenExpired() throws InterruptedException {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().expiresIn("1s").build());
        Thread.sleep(1200);
        assertThrows(TokenExpiredException.class, () -> JWT.verify(token, SECRET));
    }

    @Test
    void ignoreExpirationReturnsClaimsAnyway() throws InterruptedException {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().expiresIn("1s").build());
        Thread.sleep(1200);
        Map<String, Object> claims = JWT.verify(token, SECRET,
                JWTOptions.builder().ignoreExpiration(true).build());
        assertEquals("admin", claims.get("role"));
    }

    // ── BUG FIX regression: NotBeforeException now actually thrown ──────

    @Test
    void tokenNotYetValidThrowsNotBeforeException() {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().notBefore("30s").build());
        assertThrows(NotBeforeException.class, () -> JWT.verify(token, SECRET));
    }

    @Test
    void ignoreNotBeforeReturnsClaimsAnyway() {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().notBefore("30s").build());
        Map<String, Object> claims = JWT.verify(token, SECRET,
                JWTOptions.builder().ignoreNotBefore(true).build());
        assertEquals("admin", claims.get("role"));
    }

    @Test
    void leewayToleratesSmallClockSkewOnNotBefore() {
        // nbf 2s in the future, but a 5s leeway should let it pass right away.
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().notBefore("2s").build());
        assertDoesNotThrow(() -> JWT.verify(token, SECRET, JWTOptions.builder().leeway(5).build()));
    }

    // ── claim validation ─────────────────────────────────────────────────

    @Test
    void wrongExpectedIssuerThrowsClaimValidation() {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().issuer("cosanostra").build());
        JWTOptions expectWrongIssuer = JWTOptions.builder().issuer("someone-else").build();
        assertThrows(ClaimValidationException.class, () -> JWT.verify(token, SECRET, expectWrongIssuer));
    }

    @Test
    void wrongExpectedAudienceThrowsClaimValidation() {
        String token = JWT.sign(payload, SECRET, JWTOptions.builder().audience("mobile-app").build());
        JWTOptions expectWrongAudience = JWTOptions.builder().audience("web-app").build();
        assertThrows(ClaimValidationException.class, () -> JWT.verify(token, SECRET, expectWrongAudience));
    }

    // ── algorithms ───────────────────────────────────────────────────────

    @Test
    void hs384CanSignAndVerifyWithMatchingAlgorithm() {
        String longSecret = "this-secret-needs-to-be-at-least-48-bytes-long!!";
        JWTOptions options = JWTOptions.builder().algorithm("HS384").build();
        String token = JWT.sign(payload, longSecret, options);
        Map<String, Object> verified = JWT.verify(token, longSecret, options);
        assertEquals("admin", verified.get("role"));
    }

    @Test
    void hs384KeyTooShortIsRejected() {
        JWTOptions options = JWTOptions.builder().algorithm("HS384").build();
        assertThrows(InvalidTokenException.class, () -> JWT.sign(payload, SECRET, options)); // only 34 bytes, HS384 needs 48
    }

    // ── BUG FIX regression: verify enforces the expected algorithm ──────

    @Test
    void verifyingWithMismatchedAlgorithmIsRejected() {
        String longSecret = "this-secret-needs-to-be-at-least-64-bytes-long-for-hs512-use!!!!";
        String token = JWT.sign(payload, longSecret, JWTOptions.builder().algorithm("HS512").build());
        // secret is long enough for both HS256 and HS512, but the token was signed HS512.
        InvalidTokenException ex = assertThrows(InvalidTokenException.class,
                () -> JWT.verify(token, longSecret, JWTOptions.builder().algorithm("HS256").build()));
        assertTrue(ex.getMessage().contains("unexpected algorithm"));
    }

    @Test
    void unsupportedAlgorithmNameThrows() {
        assertThrows(InvalidTokenException.class,
                () -> JWT.sign(payload, SECRET, JWTOptions.builder().algorithm("RS256").build()));
    }

    // ── decode (no verification) ────────────────────────────────────────

    @Test
    void decodeReturnsPayloadWithoutVerifying() {
        String token = JWT.sign(payload, SECRET);
        Map<String, Object> decoded = JWT.decode(token);
        assertEquals("admin", decoded.get("role"));
    }

    @Test
    void decodeCompleteReturnsHeaderPayloadAndSignature() {
        String token = JWT.sign(payload, SECRET);
        DecodedJWT decoded = JWT.decodeComplete(token);

        assertNotNull(decoded.getHeader());
        assertNotNull(decoded.getPayload());
        assertNotNull(decoded.getSignature());
        assertEquals("admin", decoded.getPayload().get("role"));
        assertEquals("HS256", decoded.getHeader().get("alg"));
    }

    @Test
    void decodeWorksEvenForTamperedTokenSinceItDoesNotVerify() {
        String token = JWT.sign(payload, SECRET);
        String[] parts = token.split("\\.");
        String tampered = parts[0] + "." + parts[1] + ".tamperedSignature";
        assertDoesNotThrow(() -> JWT.decode(tampered));
    }

    // ── verifyAsClaims ───────────────────────────────────────────────────

    @Test
    void verifyAsClaimsWrapsPayloadWithTypedAccessors() {
        JWTOptions options = JWTOptions.builder()
                .issuer("cosanostra")
                .subject("user123")
                .expiresIn("1h")
                .build();
        String token = JWT.sign(payload, SECRET, options);

        Claims claims = JWT.verifyAsClaims(token, SECRET, options);

        assertEquals("cosanostra", claims.getIssuer());
        assertEquals("user123", claims.getSubject());
        assertNotNull(claims.getExpiration());
        assertFalse(claims.isExpired());
        assertEquals("admin", claims.get("role"));
    }
}