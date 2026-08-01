package com.cosanostra.jwhat.exceptions;

/**
 * Thrown when a JWT is malformed, has an invalid structure, signature verification fails,
 * or an algorithm mismatch/weak secret key is detected.
 */
public class InvalidTokenException extends RuntimeException {

    /**
     * Constructs a new {@code InvalidTokenException} with the specified detail message.
     *
     * @param message The detail message explaining why the token is invalid.
     */
    public InvalidTokenException(String message) {
        super(message);
    }
}