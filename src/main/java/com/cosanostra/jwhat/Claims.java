package com.cosanostra.jwhat;

import java.util.Date;
import java.util.Map;

/**
 * Typed, read-only view over a verified/decoded JWT payload.
 * <p>
 * {@code JWT.verify()}/{@code JWT.decode()} return a plain {@code Map<String,Object>}
 * to stay close to jsonwebtoken.js's decoded payload object. {@code Claims} is an
 * optional convenience wrapper on top of that map for when you want typed accessors
 * instead of pulling keys like "iss"/"exp" out by hand.
 *
 * <pre>{@code
 * Claims claims = JWT.verifyAsClaims(token, secret);
 * if (claims.isExpired()) { ... }
 * String role = claims.get("role", String.class);
 * }</pre>
 */
public class Claims {

    private final Map<String, Object> data;

    /**
     * Constructs a new {@code Claims} wrapper around the provided payload map.
     *
     * @param data The payload claims map (can be null or empty).
     */
    public Claims(Map<String, Object> data) {
        this.data = data;
    }

    /**
     * Convenience factory method to wrap a claims map in a {@code Claims} instance.
     *
     * @param data The payload claims map.
     * @return A new {@code Claims} instance wrapping the map.
     */
    public static Claims of(Map<String, Object> data) {
        return new Claims(data);
    }

    /**
     * Returns the "iss" (Issuer) claim value.
     *
     * @return The issuer string, or {@code null} if not present.
     */
    public String getIssuer() {
        return getString("iss");
    }

    /**
     * Returns the "sub" (Subject) claim value.
     *
     * @return The subject string, or {@code null} if not present.
     */
    public String getSubject() {
        return getString("sub");
    }

    /**
     * Returns the "aud" (Audience) claim value.
     *
     * @return The audience string, or {@code null} if not present.
     */
    public String getAudience() {
        return getString("aud");
    }

    /**
     * Returns the "jti" (JWT ID) claim value.
     *
     * @return The JWT ID string, or {@code null} if not present.
     */
    public String getJwtId() {
        return getString("jti");
    }

    /**
     * Returns the "exp" (Expiration Time) claim as a {@link Date}.
     *
     * @return The expiration date, or {@code null} if not present.
     */
    public Date getExpiration() {
        return getDate("exp");
    }

    /**
     * Returns the "nbf" (Not Before) claim as a {@link Date}.
     *
     * @return The not-before date, or {@code null} if not present.
     */
    public Date getNotBefore() {
        return getDate("nbf");
    }

    /**
     * Returns the "iat" (Issued At) claim as a {@link Date}.
     *
     * @return The issued-at date, or {@code null} if not present.
     */
    public Date getIssuedAt() {
        return getDate("iat");
    }

    /** True if this token's "exp" claim is in the past. False if there's no "exp" claim. */
    public boolean isExpired() {
        Date exp = getExpiration();
        return exp != null && exp.before(new Date());
    }

    /** Raw access to any claim, custom or registered. */
    public Object get(String key) {
        return data.get(key);
    }

    /** Typed access to any claim, custom or registered. */
    public <T> T get(String key, Class<T> type) {
        Object value = data.get(key);
        if (value == null) return null;
        return type.cast(value);
    }

    /**
     * Checks if a specific claim key is present in the payload.
     *
     * @param key The claim key name to check.
     * @return {@code true} if the claim key exists, {@code false} otherwise.
     */
    public boolean has(String key) {
        return data.containsKey(key);
    }

    /** Escape hatch back to the underlying map. */
    public Map<String, Object> asMap() {
        return data;
    }

    private String getString(String key) {
        Object v = data.get(key);
        return v == null ? null : v.toString();
    }

    private Date getDate(String key) {
        Object v = data.get(key);
        if (v == null) return null;
        if (v instanceof Date) return (Date) v;
        // JWT numeric dates (exp/nbf/iat) are seconds since epoch.
        if (v instanceof Number) return new Date(((Number) v).longValue() * 1000L);
        return null;
    }

    @Override
    public String toString() {
        return "Claims" + data;
    }
}