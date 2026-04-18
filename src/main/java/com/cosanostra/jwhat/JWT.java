package com.cosanostra.jwhat;

import com.cosanostra.jwhat.exceptions.ClaimValidationException;
import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import com.cosanostra.jwhat.exceptions.TokenExpiredException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public class JWT {

    public static String sign(Map<String, Object> payload, String secret) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret.getBytes(), null);
    }

    public static String sign(Map<String, Object> payload, String secret, JWTOptions options) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret.getBytes(), options);
    }

    public static String sign(Map<String, Object> payload, byte[] secret) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return sign(payload, secret, null);
    }

    public static String sign(Map<String, Object> payload, byte[] secret, JWTOptions options) {
        if (payload == null) throw new InvalidTokenException("payload cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");

        SecretKey key = buildKey(secret);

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

    public static Map<String, Object> verify(String token, String secret) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret.getBytes(), null);
    }

    public static Map<String, Object> verify(String token, String secret, JWTOptions options) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret.getBytes(), options);
    }

    public static Map<String, Object> verify(String token, byte[] secret) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");
        return verify(token, secret, null);
    }

    public static Map<String, Object> verify(String token, byte[] secret, JWTOptions options) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (secret == null) throw new InvalidTokenException("secret cannot be null");

        try {
            SecretKey key = buildKey(secret);

            var parser = Jwts.parser()
                    .verifyWith(key);

            if (options != null) {

                if (options.getIssuer() != null)
                    parser.requireIssuer(options.getIssuer());

                if (options.getAudience() != null)
                    parser.requireAudience(options.getAudience());

                if (options.getSubject() != null)
                    parser.requireSubject(options.getSubject());
            }

            return parser.build()
                    .parseSignedClaims(token)
                    .getPayload();

        } catch (io.jsonwebtoken.ExpiredJwtException e) {
            throw new TokenExpiredException("TokenExpiredError: " + e.getMessage());

        } catch (io.jsonwebtoken.security.SecurityException |
                 io.jsonwebtoken.MalformedJwtException e) {
            throw new InvalidTokenException("InvalidTokenError: " + e.getMessage());

        } catch (io.jsonwebtoken.MissingClaimException |
                 io.jsonwebtoken.IncorrectClaimException e) {
            throw new ClaimValidationException("ClaimValidationError: " + e.getMessage());

        } catch (Exception e) {
            throw new InvalidTokenException("JWTError: " + e.getMessage());
        }
    }

    public static Map<String, Object> decode(String token) {
        if (token == null) throw new InvalidTokenException("token cannot be null");
        if (token.isEmpty()) throw new InvalidTokenException("token cannot be empty");

        try {
            String[] parts = token.split("\\.");

            if (parts.length != 3)
                throw new InvalidTokenException("JsonWebTokenError: invalid token structure");

            String payload = new String(
                java.util.Base64.getUrlDecoder().decode(parts[1])
            );

            return new ObjectMapper()
                    .readValue(payload, new TypeReference<Map<String, Object>>() {});

        } catch (InvalidTokenException e) {
            throw e;

        } catch (Exception e) {
            throw new InvalidTokenException("JsonWebTokenError: " + e.getMessage());
        }
    }

    private static SecretKey buildKey(byte[] secret) {
        if (secret.length < 32) {
            byte[] padded = new byte[32];
            System.arraycopy(secret, 0, padded, 0, secret.length);
            return Keys.hmacShaKeyFor(padded);
        }
        return Keys.hmacShaKeyFor(secret);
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