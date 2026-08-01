package com.cosanostra.jwhat.exceptions;

/**
 * Thrown during token verification when a token is used before its "nbf" (Not Before) time claim.
 */
public class NotBeforeException extends RuntimeException {

    /**
     * Constructs a new {@code NotBeforeException} with the specified detail message.
     *
     * @param message The detail message explaining the not-before violation.
     */
    public NotBeforeException(String message) {
        super(message);
    }
}