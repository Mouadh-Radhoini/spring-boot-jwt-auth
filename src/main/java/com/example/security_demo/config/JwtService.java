package com.example.security_demo.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.support.StandardServletMultipartResolver;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

@Service
public class JwtService {


    private static final String SECRET_KEY =
            "d5846ca7e452539003574481edd5f66b2cd14cc57139e5237e93ea227828d7a1";
    private final StandardServletMultipartResolver standardServletMultipartResolver;

    public JwtService(StandardServletMultipartResolver standardServletMultipartResolver) {
        this.standardServletMultipartResolver = standardServletMultipartResolver;
    }



    public String extractUserEmail(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractClaims(token);
        return claimsResolver.apply(claims);
    }

    public String generateToken(UserDetails userDetails) {
        return generateToken(new HashMap<>(), userDetails);


    }

    public Boolean validateToken(String token, UserDetails userDetails) {
        final String username = extractUserEmail(token);
        return ( username.equals(userDetails.getUsername()) && !isTokenExpired(token));
    }

    public boolean isTokenExpired(String token) {
        return extractExpration(token).before(new Date()); 
    }

    private Date extractExpration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }


    public String generateToken(Map<String, Object> extractClaims, UserDetails userDetails) {

        return Jwts
                .builder()
                .setClaims(extractClaims)
                .setSubject(userDetails.getUsername())
                .setIssuedAt(new Date(System.currentTimeMillis()))
                .setExpiration(new Date(System.currentTimeMillis() +1000 *60*60*24))
                .signWith(getSignInKey(),SignatureAlgorithm.ES256 )
                .compact();

    }

    private Claims extractClaims(String token) {
        return Jwts.parser()
                .verifyWith((javax.crypto.SecretKey) getSignInKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private Key getSignInKey() {
        // Use raw bytes directly (since SECRET_KEY is not Base64)
        return Keys.hmacShaKeyFor(SECRET_KEY.getBytes());
    }
}
