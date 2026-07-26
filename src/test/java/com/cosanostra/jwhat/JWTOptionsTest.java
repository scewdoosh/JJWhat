package com.cosanostra.jwhat;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class JWTOptionsTest {

    @Test
    void builderSetsAllFields() {
        JWTOptions options = JWTOptions.builder()
                .algorithm("HS384")
                .expiresIn("1h")
                .notBefore("5s")
                .audience("mobile-app")
                .issuer("cosanostra")
                .jwtId("abc-123")
                .subject("user123")
                .noTimestamp(true)
                .leeway(10)
                .ignoreExpiration(true)
                .ignoreNotBefore(true)
                .build();

        assertEquals("HS384", options.getAlgorithm());
        assertEquals("1h", options.getExpiresIn());
        assertEquals("5s", options.getNotBefore());
        assertEquals("mobile-app", options.getAudience());
        assertEquals("cosanostra", options.getIssuer());
        assertEquals("abc-123", options.getJwtId());
        assertEquals("user123", options.getSubject());
        assertTrue(options.isNoTimestamp());
        assertEquals(10, options.getLeeway());
        assertTrue(options.isIgnoreExpiration());
        assertTrue(options.isIgnoreNotBefore());
    }

    @Test
    void defaultsAreEmptyOrFalseOrZero() {
        JWTOptions options = JWTOptions.builder().build();

        assertNull(options.getAlgorithm());
        assertNull(options.getExpiresIn());
        assertNull(options.getNotBefore());
        assertNull(options.getAudience());
        assertNull(options.getIssuer());
        assertNull(options.getJwtId());
        assertNull(options.getSubject());
        assertFalse(options.isNoTimestamp());
        assertEquals(0, options.getLeeway());
        assertFalse(options.isIgnoreExpiration());
        assertFalse(options.isIgnoreNotBefore());
    }

    @Test
    void separateBuildersDoNotShareState() {
        JWTOptions a = JWTOptions.builder().issuer("A").build();
        JWTOptions b = JWTOptions.builder().issuer("B").build();

        assertEquals("A", a.getIssuer());
        assertEquals("B", b.getIssuer());
    }
}