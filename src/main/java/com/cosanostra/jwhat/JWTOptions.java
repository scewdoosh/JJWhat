package com.cosanostra.jwhat;

/**
 * Options configuration object for signing and verifying JWT tokens.
 * <p>
 * Supports setting algorithm, claims options (issuer, audience, subject, jwtId, expiresIn, notBefore),
 * timestamp preferences, clock skew leeway, and expiration/nbf override flags during verification.
 */
public class JWTOptions {

    // algorithm used — HS256 (default), HS384, or HS512
    private String algorithm;
    // when the token will get expired
    private String expiresIn;
    // you should not come with the token before this time
    private String notBefore;
    // the audience for which the token is for specifically (Google.com is issuer and gmail can be the audience)
    private String audience;
    // issuer is the one who issued the token (same above example xD)
    private String issuer;
    // unique id
    private String jwtId;
    // subject contains credentials of the user payload username and permissions and all
    private String subject;
    // if set true the token will NOT be issued at the exact time you created it (no "iat" claim)
    private boolean noTimestamp;
    // clock-skew tolerance in seconds when checking exp/nbf during verify (default 0)
    private long leeway;
    // if true, verify() returns claims even if the token is expired (verify-only option)
    private boolean ignoreExpiration;
    // if true, verify() returns claims even if "nbf" is still in the future (verify-only option)
    private boolean ignoreNotBefore;

    /**
     * Creates a new {@link Builder} instance to construct {@link JWTOptions}.
     *
     * @return A new {@code Builder}.
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder class for fluidly constructing {@link JWTOptions} instances.
     */
    public static class Builder {
        private final JWTOptions options = new JWTOptions();

        /**
         * Sets the signing algorithm (e.g., "HS256", "HS384", "HS512").
         *
         * @param algorithm The algorithm string.
         * @return This builder instance.
         */
        public Builder algorithm(String algorithm) {
            options.algorithm = algorithm;
            return this;
        }

        /**
         * Sets the time duration until the token expires (e.g., "1h", "2d", "300s").
         *
         * @param expiresIn The expiration duration string.
         * @return This builder instance.
         */
        public Builder expiresIn(String expiresIn) {
            options.expiresIn = expiresIn;
            return this;
        }

        /**
         * Sets the "not before" time constraint before which the token must not be accepted.
         *
         * @param notBefore The not-before time string.
         * @return This builder instance.
         */
        public Builder notBefore(String notBefore) {
            options.notBefore = notBefore;
            return this;
        }

        /**
         * Sets the intended audience ("aud") for the token.
         *
         * @param audience The audience string.
         * @return This builder instance.
         */
        public Builder audience(String audience) {
            options.audience = audience;
            return this;
        }

        /**
         * Sets the issuer ("iss") that signed and issued the token.
         *
         * @param issuer The issuer string.
         * @return This builder instance.
         */
        public Builder issuer(String issuer) {
            options.issuer = issuer;
            return this;
        }

        /**
         * Sets the unique JWT ID ("jti") for the token.
         *
         * @param jwtId The JWT ID string.
         * @return This builder instance.
         */
        public Builder jwtId(String jwtId) {
            options.jwtId = jwtId;
            return this;
        }

        /**
         * Sets the subject ("sub") claim of the token.
         *
         * @param subject The subject string.
         * @return This builder instance.
         */
        public Builder subject(String subject) {
            options.subject = subject;
            return this;
        }

        /**
         * Sets whether to suppress automatic generation of the "iat" (Issued At) timestamp claim.
         *
         * @param noTimestamp {@code true} to omit the "iat" claim, {@code false} otherwise.
         * @return This builder instance.
         */
        public Builder noTimestamp(boolean noTimestamp) {
            options.noTimestamp = noTimestamp;
            return this;
        }

        /**
         * Sets the clock-skew tolerance in seconds when checking exp/nbf claims during verification.
         *
         * @param leewaySeconds The tolerance window in seconds.
         * @return This builder instance.
         */
        public Builder leeway(long leewaySeconds) {
            options.leeway = leewaySeconds;
            return this;
        }

        /**
         * Sets whether verification should ignore expiration and return claims even if expired.
         *
         * @param ignoreExpiration {@code true} to ignore expiration errors during verification.
         * @return This builder instance.
         */
        public Builder ignoreExpiration(boolean ignoreExpiration) {
            options.ignoreExpiration = ignoreExpiration;
            return this;
        }

        /**
         * Sets whether verification should ignore the "not before" constraint.
         *
         * @param ignoreNotBefore {@code true} to ignore "nbf" errors during verification.
         * @return This builder instance.
         */
        public Builder ignoreNotBefore(boolean ignoreNotBefore) {
            options.ignoreNotBefore = ignoreNotBefore;
            return this;
        }

        /**
         * Constructs and returns the configured {@link JWTOptions} instance.
         *
         * @return The configured {@link JWTOptions}.
         */
        public JWTOptions build() {
            return options;
        }
    }

    /**
     * Returns the algorithm configured for signing or verification.
     *
     * @return The algorithm string.
     */
    public String getAlgorithm() { return algorithm; }

    /**
     * Returns the token expiration duration setting.
     *
     * @return The expiration duration string, or {@code null} if not configured.
     */
    public String getExpiresIn() { return expiresIn; }

    /**
     * Returns the "not before" constraint setting.
     *
     * @return The not-before string, or {@code null} if not configured.
     */
    public String getNotBefore() { return notBefore; }

    /**
     * Returns the expected audience claim.
     *
     * @return The audience string, or {@code null} if not configured.
     */
    public String getAudience() { return audience; }

    /**
     * Returns the expected issuer claim.
     *
     * @return The issuer string, or {@code null} if not configured.
     */
    public String getIssuer() { return issuer; }

    /**
     * Returns the configured JWT ID claim.
     *
     * @return The JWT ID string, or {@code null} if not configured.
     */
    public String getJwtId() { return jwtId; }

    /**
     * Returns the subject claim setting.
     *
     * @return The subject string, or {@code null} if not configured.
     */
    public String getSubject() { return subject; }

    /**
     * Checks if automatic "iat" timestamp inclusion is disabled.
     *
     * @return {@code true} if timestamp generation is omitted, {@code false} otherwise.
     */
    public boolean isNoTimestamp() { return noTimestamp; }

    /**
     * Returns the allowed clock skew leeway in seconds during verification.
     *
     * @return The leeway value in seconds.
     */
    public long getLeeway() { return leeway; }

    /**
     * Checks if token expiration check is ignored during verification.
     *
     * @return {@code true} if expiration check is ignored, {@code false} otherwise.
     */
    public boolean isIgnoreExpiration() { return ignoreExpiration; }

    /**
     * Checks if token "not before" check is ignored during verification.
     *
     * @return {@code true} if "nbf" check is ignored, {@code false} otherwise.
     */
    public boolean isIgnoreNotBefore() { return ignoreNotBefore; }
}