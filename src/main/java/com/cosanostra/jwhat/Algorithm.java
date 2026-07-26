package com.cosanostra.jwhat;

import com.cosanostra.jwhat.exceptions.InvalidTokenException;

/**
 * Supported signing algorithms.
 * <p>
 * HMAC only for now (matches jsonwebtoken.js's HS256/HS384/HS512).
 * RSA/EC (RS256, ES256, ...) are a planned future addition — see README.
 */
public enum Algorithm {

    HS256(32, "HmacSHA256"),
    HS384(48, "HmacSHA384"),
    HS512(64, "HmacSHA512");

    private final int minKeyBytes;
    private final String jcaName;

    Algorithm(int minKeyBytes, String jcaName) {
        this.minKeyBytes = minKeyBytes;
        this.jcaName = jcaName;
    }

    /** Minimum secret length in bytes required for this algorithm (per RFC 7518 / jjwt). */
    public int minKeyBytes() {
        return minKeyBytes;
    }

    /** The JCA algorithm name used to build the SecretKeySpec, e.g. "HmacSHA256". */
    public String jcaName() {
        return jcaName;
    }

    /**
     * Parses an algorithm name (e.g. "HS256", case-insensitive) into an {@link Algorithm}.
     * Returns {@link #HS256} if name is null (the default, matching jsonwebtoken.js).
     *
     * @throws InvalidTokenException if the name isn't a supported HMAC algorithm.
     */
    public static Algorithm fromString(String name) {
        if (name == null) return HS256;
        try {
            return Algorithm.valueOf(name.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException(
                    "JsonWebTokenError: unsupported algorithm '" + name
                            + "'. Supported: HS256, HS384, HS512");
        }
    }
}