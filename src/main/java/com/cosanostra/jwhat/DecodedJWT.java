package com.cosanostra.jwhat;

import java.util.Map;
import java.util.Objects;

/**
 * Result of {@link JWT#decodeComplete(String)} — mirrors what
 * {@code jwt.decode(token, {complete: true})} returns in jsonwebtoken.js:
 * the header, the payload, and the raw (still base64url-encoded) signature.
 * <p>
 * NOTE: decoding does not verify the signature. Never trust the payload
 * from this class for authorization decisions — use {@link JWT#verify}
 * for that.
 */
public class DecodedJWT {

    private final Map<String, Object> header;
    private final Map<String, Object> payload;
    private final String signature;

    public DecodedJWT(Map<String, Object> header, Map<String, Object> payload, String signature) {
        this.header = header;
        this.payload = payload;
        this.signature = signature;
    }

    public Map<String, Object> getHeader() {
        return header;
    }

    public Map<String, Object> getPayload() {
        return payload;
    }

    /** The raw base64url-encoded signature segment (third part of the token). */
    public String getSignature() {
        return signature;
    }

    @Override
    public String toString() {
        return "DecodedJWT{header=" + header + ", payload=" + payload + ", signature='" + signature + "'}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DecodedJWT)) return false;
        DecodedJWT that = (DecodedJWT) o;
        return Objects.equals(header, that.header)
                && Objects.equals(payload, that.payload)
                && Objects.equals(signature, that.signature);
    }

    @Override
    public int hashCode() {
        return Objects.hash(header, payload, signature);
    }
}