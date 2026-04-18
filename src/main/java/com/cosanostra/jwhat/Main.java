package com.cosanostra.jwhat;

import java.util.HashMap;
import java.util.Map;

import com.cosanostra.jwhat.exceptions.ClaimValidationException;
import com.cosanostra.jwhat.exceptions.InvalidTokenException;
import com.cosanostra.jwhat.exceptions.TokenExpiredException;

public class Main {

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

        String token = JWT.sign(payload, "mySecret", options);
        System.out.println("Token: " + token);

        // ─── 2. VERIFY ─────────────────────────────────────────────────────
        System.out.println("\n=== VERIFY ===");

        Map<String, Object> verified = JWT.verify(token, "mySecret");
        System.out.println("Verified Payload: " + verified);
        System.out.println("Role: " + verified.get("role"));
        System.out.println("UserId: " + verified.get("userId"));

        // ─── 3. DECODE ─────────────────────────────────────────────────────
        System.out.println("\n=== DECODE ===");

        Map<String, Object> decoded = JWT.decode(token);
        System.out.println("Decoded Payload: " + decoded);

        // ─── 4. WRONG SECRET ───────────────────────────────────────────────
        System.out.println("\n=== VERIFY WITH WRONG SECRET ===");

        try {
            JWT.verify(token, "wrongSecret");
        } catch (InvalidTokenException e) {
            System.out.println("Caught InvalidTokenException: " + e.getMessage());
        }

        // ─── 5. EXPIRED TOKEN ──────────────────────────────────────────────
        System.out.println("\n=== EXPIRED TOKEN ===");

        String expiredToken = JWT.sign(payload, "mySecret", JWTOptions.builder()
                .expiresIn("1s")
                .build());

        try {
            Thread.sleep(2000); // wait 2 seconds so token expires
            JWT.verify(expiredToken, "mySecret");
        } catch (TokenExpiredException e) {
            System.out.println("Caught TokenExpiredException: " + e.getMessage());
        } catch (InterruptedException e) {
            e.printStackTrace();
        }

        // ─── 6. CLAIM VALIDATION ───────────────────────────────────────────
        System.out.println("\n=== CLAIM VALIDATION ===");

        try {
            JWTOptions wrongIssuer = JWTOptions.builder()
                    .issuer("wrongIssuer")
                    .build();
            JWT.verify(token, "mySecret", wrongIssuer);
        } catch (ClaimValidationException e) {
            System.out.println("Caught ClaimValidationException: " + e.getMessage());
        }
        System.out.println("\n=== NULL CHECKS ===");

        try {
            JWT.sign(null, "mySecret");
        } catch (InvalidTokenException e) {
            System.out.println("Caught: " + e.getMessage());
        }

        try {
            JWT.verify(null, "mySecret");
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