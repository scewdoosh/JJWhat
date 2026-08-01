package com.cosanostra.jwhat.exceptions;

/**
 * Thrown during token verification when a token's "exp" (Expiration Time) claim is in the past.
 */
public class TokenExpiredException extends RuntimeException {

    /**
     * Constructs a new {@code TokenExpiredException} with the specified detail message.
     *
     * @param message The detail message explaining the token expiration.
     */
    public TokenExpiredException(String message) {
        super(message);
    }
}