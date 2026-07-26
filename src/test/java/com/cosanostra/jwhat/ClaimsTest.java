package com.cosanostra.jwhat;

import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class ClaimsTest {

    @Test
    void readsRegisteredClaimsFromMap() {
        Map<String, Object> data = new HashMap<>();
        data.put("iss", "cosanostra");
        data.put("sub", "user123");
        data.put("aud", "mobile-app");
        data.put("jti", "abc-123");

        Claims claims = Claims.of(data);

        assertEquals("cosanostra", claims.getIssuer());
        assertEquals("user123", claims.getSubject());
        assertEquals("mobile-app", claims.getAudience());
        assertEquals("abc-123", claims.getJwtId());
    }

    @Test
    void convertsNumericDateClaimsFromSecondsEpoch() {
        long nowSeconds = System.currentTimeMillis() / 1000L;
        Map<String, Object> data = new HashMap<>();
        data.put("exp", nowSeconds + 3600);

        Claims claims = Claims.of(data);
        Date exp = claims.getExpiration();

        assertNotNull(exp);
        assertEquals((nowSeconds + 3600) * 1000L, exp.getTime());
    }

    @Test
    void isExpiredTrueWhenExpirationInPast() {
        long pastSeconds = (System.currentTimeMillis() / 1000L) - 3600;
        Claims claims = Claims.of(Map.of("exp", pastSeconds));
        assertTrue(claims.isExpired());
    }

    @Test
    void isExpiredFalseWhenNoExpirationClaim() {
        Claims claims = Claims.of(Map.of("role", "admin"));
        assertFalse(claims.isExpired());
    }

    @Test
    void customClaimAccessByTypeAndKey() {
        Map<String, Object> data = new HashMap<>();
        data.put("role", "admin");
        data.put("loginCount", 7);

        Claims claims = Claims.of(data);

        assertEquals("admin", claims.get("role", String.class));
        assertEquals(7, claims.get("loginCount", Integer.class));
        assertTrue(claims.has("role"));
        assertFalse(claims.has("nonexistent"));
    }

    @Test
    void asMapReturnsUnderlyingData() {
        Map<String, Object> data = Map.of("role", "admin");
        Claims claims = Claims.of(data);
        assertEquals(data, claims.asMap());
    }
}