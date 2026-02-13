package com.example.security_demo.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JwtService {

    // ============================================================
    // 1) SECRET KEY (used to SIGN and VERIFY tokens)
    // ============================================================
    // This is a symmetric key (same key used for signing + verifying).
    // IMPORTANT:
    // - Keep it long (>= 32 characters for HS256).
    // - Do NOT expose it publicly (later put it in application.properties).
    private static final String SECRET_KEY =
            "d5846ca7e452539003574481edd5f66b2cd14cc57139e5237e93ea227828d7a1";

    // ============================================================
    // 2) TOKEN LIFETIME
    // ============================================================
    // 1000ms * 60 = 1 minute
    // * 60 = 1 hour
    // * 24 = 24 hours
    private static final long EXPIRATION_MS = 1000L * 60 * 60 * 24;

    // ============================================================
    // 3) EXTRACTING INFORMATION FROM THE TOKEN
    // ============================================================

    /**
     * Extract the user's email/username from the token.
     * We store it in the "subject" claim (JWT standard claim: "sub").
     */
    public String extractUserEmail(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    /**
     * Extract the expiration date from the token.
     * JWT standard claim: "exp".
     */
    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    /**
     * Generic helper to extract ANY value from the token's claims.
     *
     * - We parse the token once to get Claims.
     * - Then we apply a function to pick what we want.
     *
     * Example usage:
     * - extractClaim(token, Claims::getSubject) -> email/username
     * - extractClaim(token, Claims::getExpiration) -> expiration date
     */
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    /**
     * Parse and VERIFY the token, then return its payload (Claims).
     *
     * Key idea:
     * - parser() reads the token string.
     * - verifyWith(key) checks the signature is valid (token not modified).
     * - parseSignedClaims(token) validates + decodes.
     * - getPayload() returns the token data (Claims).
     */
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSignInKey())        // verify token signature using our secret key
                .build()                           // build the parser
                .parseSignedClaims(token)          // parse token + validate signature
                .getPayload();                     // payload = claims (data inside token)
    }

    // ============================================================
    // 4) TOKEN VALIDATION
    // ============================================================

    /**
     * Check if the token is valid for this user.
     *
     * We validate by:
     * 1) The username in the token must match the given user's username.
     * 2) Token must NOT be expired.
     */
    public boolean isTokenValid(String token, UserDetails userDetails) {
        final String username = extractUserEmail(token);
        return username.equals(userDetails.getUsername()) && !isTokenExpired(token);
    }

    /**
     * Token is expired if exp < current time.
     */
    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // ============================================================
    // 5) TOKEN GENERATION
    // ============================================================

    /**
     * Generate a token with no extra claims.
     * Calls the "full" method using an empty map.
     */
    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);
    }

    /**
     * Generate a token with extra claims.
     *
     * What gets stored in the token:
     * - claims: extra data you want (role, id, etc.) (optional)
     * - subject: main identity (email/username)
     * - issuedAt: when token was created (iat)
     * - expiration: when token expires (exp)
     * - signature: created using HS256 + your secret key
     *
     * IMPORTANT:
     * - We use HS256 because our key is a shared secret (HMAC).
     * - Do NOT use ES256 here (that needs public/private key pair).
     */
    public String generateToken(Map<String, Object> extraClaims, UserDetails userDetails) {
        long now = System.currentTimeMillis();

        return Jwts.builder()
                .setClaims(extraClaims)                        // put extra fields in payload
                .setSubject(userDetails.getUsername())         // "sub" = email/username
                .setIssuedAt(new Date(now))                    // "iat" = now
                .setExpiration(new Date(now + EXPIRATION_MS))  // "exp" = now + 24h
                .signWith(getSignInKey(), SignatureAlgorithm.HS256) // sign token (prevents tampering)
                .compact();                                    // build final JWT string
    }

    // ============================================================
    // 6) SIGNING KEY
    // ============================================================

    /**
     * Convert our SECRET_KEY string into a cryptographic key for HMAC signing.
     *
     * - Keys.hmacShaKeyFor(...) creates a SecretKey suitable for HS256.
     * - Same key will be used to verify tokens in the parser.
     */
    private SecretKey getSignInKey() {
        return Keys.hmacShaKeyFor(SECRET_KEY.getBytes());
    }
}
