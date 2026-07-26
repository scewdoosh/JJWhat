package com.cosanostra.jwhat;

import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class AlgorithmTest {

    @Test
    void nullDefaultsToHs256() {
        assertEquals(Algorithm.HS256, Algorithm.fromString(null));
    }

    @Test
    void parsesKnownAlgorithmsCaseInsensitively() {
        assertEquals(Algorithm.HS256, Algorithm.fromString("hs256"));
        assertEquals(Algorithm.HS384, Algorithm.fromString("HS384"));
        assertEquals(Algorithm.HS512, Algorithm.fromString("Hs512"));
    }

    @Test
    void unsupportedAlgorithmThrows() {
        assertThrows(InvalidTokenException.class, () -> Algorithm.fromString("RS256"));
        assertThrows(InvalidTokenException.class, () -> Algorithm.fromString("not-real"));
    }

    @Test
    void minKeyBytesMatchesRfc7518() {
        assertEquals(32, Algorithm.HS256.minKeyBytes());
        assertEquals(48, Algorithm.HS384.minKeyBytes());
        assertEquals(64, Algorithm.HS512.minKeyBytes());
    }
}