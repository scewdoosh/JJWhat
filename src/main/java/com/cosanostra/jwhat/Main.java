package com.cosanostra.jwhat;

import java.util.HashMap;
import java.util.Map;

import com.cosanostra.jwhat.exceptions.ClaimValidationException;
import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import com.cosanostra.jwhat.exceptions.NotBeforeException;
import com.cosanostra.jwhat.exceptions.TokenExpiredException;

public class Main {

    // HS256 requires >= 32 bytes. This used to be "mySecret" (9 bytes), which
    // the old buildKey() silently zero-padded up to 32 bytes — now that's a
    // WeakKeyError instead, so the demo secret needs to actually be strong.
    private static final String SECRET = "this-is-a-32-byte-or-longer-demo-secret!";

    public static void main(String[] args) {

        System.out.println("=== SIGN ===");

        Map<String, Object> payload = new HashMap<>();
        payload.put("userId", 1);
        payload.put("role", "admin");

        JWTOptions options = JWTOptions.builder()
                .expiresIn("1h")
                .issuer("cosanostra")
                .subject("user123")
                .build();

        String token = JWT.sign(payload, SECRET, options);
        System.out.println("Token: " + token);

        // ─── 2. VERIFY ─────────────────────────────────────────────────────
        System.out.println("\n=== VERIFY ===");

        Map<String, Object> verified = JWT.verify(token, SECRET);
        System.out.println("Verified Payload: " + verified);
        System.out.println("Role: " + verified.get("role"));
        System.out.println("UserId: " + verified.get("userId"));

        // ─── 2b. VERIFY AS CLAIMS (typed accessors) ────────────────────────
        System.out.println("\n=== VERIFY AS CLAIMS ===");

        Claims claims = JWT.verifyAsClaims(token, SECRET);
        System.out.println("Issuer: " + claims.getIssuer());
        System.out.println("Subject: " + claims.getSubject());
        System.out.println("Expiration: " + claims.getExpiration());
        System.out.println("Is expired? " + claims.isExpired());

        // ─── 3. DECODE ─────────────────────────────────────────────────────
        System.out.println("\n=== DECODE ===");

        Map<String, Object> decoded = JWT.decode(token);
        System.out.println("Decoded Payload: " + decoded);

        System.out.println("\n=== DECODE COMPLETE (header + payload + signature) ===");
        DecodedJWT complete = JWT.decodeComplete(token);
        System.out.println("Header: " + complete.getHeader());
        System.out.println("Payload: " + complete.getPayload());
        System.out.println("Signature: " + complete.getSignature());

        // ─── 4. WRONG SECRET ───────────────────────────────────────────────
        System.out.println("\n=== VERIFY WITH WRONG SECRET ===");

        try {
            JWT.verify(token, "a-completely-different-32-byte-secret!!");
        } catch (InvalidTokenException e) {
            System.out.println("Caught InvalidTokenException: " + e.getMessage());
        }

        // ─── 5. WEAK SECRET REJECTED ────────────────────────────────────────
        System.out.println("\n=== SIGN WITH WEAK SECRET (now rejected, not padded) ===");

        try {
            JWT.sign(payload, "tooShort");
        } catch (InvalidTokenException e) {
            System.out.println("Caught InvalidTokenException: " + e.getMessage());
        }

        // ─── 6. EXPIRED TOKEN ──────────────────────────────────────────────
        System.out.println("\n=== EXPIRED TOKEN ===");

        String expiredToken = JWT.sign(payload, SECRET, JWTOptions.builder()
                .expiresIn("1s")
                .build());

        try {
            Thread.sleep(2000); // wait 2 seconds so token expires
            JWT.verify(expiredToken, SECRET);
        } catch (TokenExpiredException e) {
            System.out.println("Caught TokenExpiredException: " + e.getMessage());
        } catch (InterruptedException e) {
            e.printStackTrace();
        }

        // ─── 6b. IGNORE EXPIRATION ──────────────────────────────────────────
        System.out.println("\n=== VERIFY WITH ignoreExpiration ===");

        Map<String, Object> stillReadable = JWT.verify(expiredToken, SECRET,
                JWTOptions.builder().ignoreExpiration(true).build());
        System.out.println("Read expired token anyway: " + stillReadable);

        // ─── 7. NOT BEFORE ──────────────────────────────────────────────────
        System.out.println("\n=== NOT BEFORE (nbf in the future) ===");

        String futureToken = JWT.sign(payload, SECRET, JWTOptions.builder()
                .notBefore("5s")
                .build());

        try {
            JWT.verify(futureToken, SECRET);
        } catch (NotBeforeException e) {
            System.out.println("Caught NotBeforeException: " + e.getMessage());
        }

        // ─── 8. CLAIM VALIDATION ───────────────────────────────────────────
        System.out.println("\n=== CLAIM VALIDATION ===");

        try {
            JWTOptions wrongIssuer = JWTOptions.builder()
                    .issuer("wrongIssuer")
                    .build();
            JWT.verify(token, SECRET, wrongIssuer);
        } catch (ClaimValidationException e) {
            System.out.println("Caught ClaimValidationException: " + e.getMessage());
        }

        // ─── 9. NULL CHECKS ──────────────────────────────────────────────────
        System.out.println("\n=== NULL CHECKS ===");

        try {
            JWT.sign(null, SECRET);
        } catch (InvalidTokenException e) {
            System.out.println("Caught: " + e.getMessage());
        }

        try {
            JWT.verify(null, SECRET);
        } catch (InvalidTokenException e) {
            System.out.println("Caught: " + e.getMessage());
        }

        try {
            JWT.decode(null);
        } catch (InvalidTokenException e) {
            System.out.println("Caught: " + e.getMessage());
        }
    }
}