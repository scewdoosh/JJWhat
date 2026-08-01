package com.cosanostra.jwhat.exceptions;

/**
 * Thrown during verification when expected claims (such as issuer, audience, or subject)
 * do not match the values present in the JWT payload.
 */
public class ClaimValidationException extends RuntimeException {

    /**
     * Constructs a new {@code ClaimValidationException} with the specified detail message.
     *
     * @param message The detail message explaining which claim validation failed.
     */
    public ClaimValidationException(String message) {
        super(message);
    }
}