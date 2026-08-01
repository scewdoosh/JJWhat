package com.cosanostra.jwhat;

import com.cosanostra.jwhat.exceptions.ClaimValidationException;
import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import com.cosanostra.jwhat.exceptions.NotBeforeException;
import com.cosanostra.jwhat.exceptions.TokenExpiredException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * jsonwebtoken.js-style facade over jjwt.
 * HMAC only for now (HS256 default, HS384/HS512 via {@link JWTOptions#getAlgorithm()}).
 */
public class JWT {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    // ── SIGN ────────────────────────────────────────────────────────────

    /**
     * Signs the given payload with a String secret using default options (HS256).
     *
     * @param payload The map of claims to include in the token payload.
     * @param secret  The secret key used to sign the token.
     * @return The signed Compact JWT string.
     * @throws InvalidTokenException If payload or secret is null.
     */
    public static String sign(Map<String, Object> payload, String secret) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret.getBytes(), null);
    }

    /**
     * Signs the given payload with a String secret and custom signing options.
     *
     * @param payload The map of claims to include in the token payload.
     * @param secret  The secret key used to sign the token.
     * @param options Additional options (algorithm, issuer, subject, expiration, etc.).
     * @return The signed Compact JWT string.
     * @throws InvalidTokenException If payload or secret is null.
     */
    public static String sign(Map<String, Object> payload, String secret, JWTOptions options) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret.getBytes(), options);
    }

    /**
     * Signs the given payload with a byte-array secret using default options (HS256).
     *
     * @param payload The map of claims to include in the token payload.
     * @param secret  The secret key bytes used to sign the token.
     * @return The signed Compact JWT string.
     * @throws InvalidTokenException If payload or secret is null.
     */
    public static String sign(Map<String, Object> payload, byte[] secret) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret, null);
    }

    /**
     * Signs the given payload with a byte-array secret and custom signing options.
     *
     * @param payload The map of claims to include in the token payload.
     * @param secret  The secret key bytes used to sign the token.
     * @param options Additional options (algorithm, issuer, subject, expiration, etc.).
     * @return The signed Compact JWT string.
     * @throws InvalidTokenException If payload or secret is null.
     */
    public static String sign(Map<String, Object> payload, byte[] secret, JWTOptions options) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");

        Algorithm algorithm = Algorithm.fromString(options != null ? options.getAlgorithm() : null);
        SecretKey key = buildKey(secret, algorithm);

        var builder = Jwts.builder()
                .claims(payload)
                .signWith(key);

        if (options != null) {

            if (options.getIssuer() != null)
                builder.issuer(options.getIssuer());

            if (options.getSubject() != null)
                builder.subject(options.getSubject());

            if (options.getAudience() != null)
                builder.audience().add(options.getAudience());

            if (options.getJwtId() != null)
                builder.id(options.getJwtId());

            if (options.getExpiresIn() != null)
                builder.expiration(parseTime(options.getExpiresIn()));

            if (options.getNotBefore() != null)
                builder.notBefore(parseTime(options.getNotBefore()));

            if (!options.isNoTimestamp())
                builder.issuedAt(new Date());

        } else {
            builder.issuedAt(new Date());
        }

        return builder.compact();
    }

    // ── VERIFY ──────────────────────────────────────────────────────────

    /**
     * Verifies a signed JWT using a String secret and returns its payload claims.
     *
     * @param token  The compact JWT string to verify.
     * @param secret The secret key expected to have signed the token.
     * @return The payload map containing all claims.
     * @throws TokenExpiredException If the token has expired.
     * @throws InvalidTokenException If the signature or structure is invalid.
     */
    public static Map<String, Object> verify(String token, String secret) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret.getBytes(), null);
    }

    /**
     * Verifies a signed JWT using a String secret and options (leeway, required claims, algorithm).
     *
     * @param token   The compact JWT string to verify.
     * @param secret  The secret key expected to have signed the token.
     * @param options Expected requirements (issuer, audience, leeway, ignore expiration).
     * @return The payload map containing all claims.
     * @throws TokenExpiredException     If the token has expired and ignoreExpiration is false.
     * @throws NotBeforeException        If the token is used before its "nbf" time.
     * @throws ClaimValidationException If required claims (issuer, audience, etc.) do not match.
     * @throws InvalidTokenException     If signature, algorithm, or structure is invalid.
     */
    public static Map<String, Object> verify(String token, String secret, JWTOptions options) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret.getBytes(), options);
    }

    /**
     * Verifies a signed JWT using a byte-array secret and returns its payload claims.
     *
     * @param token  The compact JWT string to verify.
     * @param secret The secret key bytes expected to have signed the token.
     * @return The payload map containing all claims.
     * @throws TokenExpiredException If the token has expired.
     * @throws InvalidTokenException If the signature or structure is invalid.
     */
    public static Map<String, Object> verify(String token, byte[] secret) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret, null);
    }

    /**
     * Verifies a signed JWT using a byte-array secret and custom validation options.
     *
     * @param token   The compact JWT string to verify.
     * @param secret  The secret key bytes expected to have signed the token.
     * @param options Expected requirements (issuer, audience, leeway, ignore expiration).
     * @return The payload map containing all claims.
     * @throws TokenExpiredException     If the token has expired and ignoreExpiration is false.
     * @throws NotBeforeException        If the token is used before its "nbf" time.
     * @throws ClaimValidationException If required claims (issuer, audience, etc.) do not match.
     * @throws InvalidTokenException     If signature, algorithm, or structure is invalid.
     */
    public static Map<String, Object> verify(String token, byte[] secret, JWTOptions options) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");

        // NOTE: the algorithm here MUST match what was used to sign the token —
        // just like jsonwebtoken.js, we don't try to auto-detect it from the token
        // itself (trusting the token's own "alg" header is exactly how
        // algorithm-confusion attacks happen).
        Algorithm algorithm = Algorithm.fromString(options != null ? options.getAlgorithm() : null);
        SecretKey key = buildKey(secret, algorithm);

        var parserBuilder = Jwts.parser().verifyWith(key);

        if (options != null) {
            if (options.getIssuer() != null)
                parserBuilder.requireIssuer(options.getIssuer());

            if (options.getAudience() != null)
                parserBuilder.requireAudience(options.getAudience());

            if (options.getSubject() != null)
                parserBuilder.requireSubject(options.getSubject());

            if (options.getLeeway() > 0)
                parserBuilder.clockSkewSeconds(options.getLeeway());
        }

        var parser = parserBuilder.build();

        try {
            var jws = parser.parseSignedClaims(token);
            checkAlgorithm(jws.getHeader().getAlgorithm(), algorithm);
            return jws.getPayload();

        } catch (io.jsonwebtoken.ExpiredJwtException e) {
            if (options != null && options.isIgnoreExpiration()) {
                checkAlgorithm(e.getHeader().getAlgorithm(), algorithm);
                return e.getClaims();
            }
            throw new TokenExpiredException("TokenExpiredError: " + e.getMessage());

        } catch (io.jsonwebtoken.PrematureJwtException e) {
            if (options != null && options.isIgnoreNotBefore()) {
                checkAlgorithm(e.getHeader().getAlgorithm(), algorithm);
                return e.getClaims();
            }
            throw new NotBeforeException("NotBeforeError: " + e.getMessage());

        } catch (io.jsonwebtoken.security.SecurityException |
                 io.jsonwebtoken.MalformedJwtException e) {
            throw new InvalidTokenException("InvalidTokenError: " + e.getMessage());

        } catch (io.jsonwebtoken.MissingClaimException |
                 io.jsonwebtoken.IncorrectClaimException e) {
            throw new ClaimValidationException("ClaimValidationError: " + e.getMessage());

        } catch (InvalidTokenException e) {
            throw e; // e.g. from checkAlgorithm(), don't re-wrap

        } catch (Exception e) {
            throw new InvalidTokenException("JWTError: " + e.getMessage());
        }
    }

    /** Same as {@link #verify(String, String)} but wraps the result in a typed {@link Claims}. */
    public static Claims verifyAsClaims(String token, String secret) {
        return Claims.of(verify(token, secret));
    }

    /** Same as {@link #verify(String, String, JWTOptions)} but wraps the result in a typed {@link Claims}. */
    public static Claims verifyAsClaims(String token, String secret, JWTOptions options) {
        return Claims.of(verify(token, secret, options));
    }

    // ── DECODE (no signature verification) ─────────────────────────────

    /**
     * Decodes and returns the payload claims of a JWT without verifying its signature.
     *
     * @param token The compact JWT string to decode.
     * @return The payload map containing all claims.
     */
    public static Map<String, Object> decode(String token) {
        return decodeComplete(token).getPayload();
    }

    /**
     * Decodes header, payload, and raw signature without verifying anything —
     * equivalent to {@code jwt.decode(token, {complete: true})} in jsonwebtoken.js.
     * Never use this output for auth decisions; use {@link #verify} instead.
     */
    public static DecodedJWT decodeComplete(String token) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (token.isEmpty()) throw new InvalidTokenException("token cannot be empty");

        try {
            String[] parts = token.split("\\.");

            if (parts.length != 3)
                throw new InvalidTokenException("JsonWebTokenError: invalid token structure");

            String headerJson = new String(java.util.Base64.getUrlDecoder().decode(parts[0]));
            String payloadJson = new String(java.util.Base64.getUrlDecoder().decode(parts[1]));

            Map<String, Object> header = MAPPER.readValue(headerJson, new TypeReference<Map<String, Object>>() {});
            Map<String, Object> payload = MAPPER.readValue(payloadJson, new TypeReference<Map<String, Object>>() {});

            return new DecodedJWT(header, payload, parts[2]);

        } catch (InvalidTokenException e) {
            throw e;

        } catch (Exception e) {
            throw new InvalidTokenException("JsonWebTokenError: " + e.getMessage());
        }
    }

    // ── internals ───────────────────────────────────────────────────────

    /**
     * Builds an HMAC key for the given algorithm.
     * <p>
     * BUG FIX: the previous implementation zero-padded secrets shorter than 32
     * bytes to reach a "valid" length. That doesn't add entropy — it silently
     * turns a weak secret into a key that merely passes a length check, which
     * is worse than failing loudly. We now reject secrets that are too short
     * for the chosen algorithm, matching how jsonwebtoken.js / jjwt itself behave.
     */
    private static SecretKey buildKey(byte[] secret, Algorithm algorithm) {
        if (secret.length < algorithm.minKeyBytes()) {
            throw new InvalidTokenException(
                    "WeakKeyError: secret must be at least " + algorithm.minKeyBytes()
                            + " bytes (" + (algorithm.minKeyBytes() * 8) + " bits) for " + algorithm.name()
                            + ", got " + secret.length + " bytes");
        }
        return new SecretKeySpec(secret, algorithm.jcaName());
    }

    /**
     * BUG FIX: previously nothing checked that the token's actual "alg" header
     * matched the algorithm the caller expected — a token signed with a
     * different (but still valid-looking) HMAC variant would silently verify.
     */
    private static void checkAlgorithm(String actualAlg, Algorithm expected) {
        if (actualAlg == null || !actualAlg.equalsIgnoreCase(expected.name())) {
            throw new InvalidTokenException(
                    "JsonWebTokenError: unexpected algorithm '" + actualAlg
                            + "', expected '" + expected.name() + "'");
        }
    }

    private static Date parseTime(String time) {
        long now = System.currentTimeMillis();

        if (time.endsWith("s"))
            return new Date(now + TimeUnit.SECONDS.toMillis(Long.parseLong(time.replace("s", ""))));
        else if (time.endsWith("m"))
            return new Date(now + TimeUnit.MINUTES.toMillis(Long.parseLong(time.replace("m", ""))));
        else if (time.endsWith("h"))
            return new Date(now + TimeUnit.HOURS.toMillis(Long.parseLong(time.replace("h", ""))));
        else if (time.endsWith("d"))
            return new Date(now + TimeUnit.DAYS.toMillis(Long.parseLong(time.replace("d", ""))));
        else
            return new Date(now + TimeUnit.SECONDS.toMillis(Long.parseLong(time)));
    }
}