package dev.kurtis.tokens;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Every check a token must pass. Spelled out rather than left to defaults, so each one is
 * visible, and so each planted bug is the removal or weakening of exactly one check.
 */
@Configuration
public class TokenChecks {

  /** Small, so a token stops working soon after it expires. */
  public static final Duration CLOCK_SKEW = Duration.ofSeconds(5);

  @Bean
  JwtDecoder jwtDecoder(
      @Value("${app.issuer}") String issuer, @Value("${app.audience}") String audience, Bugs bugs) {
    String jwks = issuer + "/protocol/openid-connect/certs";
    // Only RS256, and only the realm's own keys: a token signed any other way is rejected.
    NimbusJwtDecoder decoder =
        NimbusJwtDecoder.withJwkSetUri(jwks).jwsAlgorithm(SignatureAlgorithm.RS256).build();
    OAuth2TokenValidator<Jwt> validator = validator(issuer, audience, bugs);
    decoder.setJwtValidator(validator);
    if (!bugs.on(Bugs.ALG_CONFUSION)) {
      return decoder;
    }
    return token -> confused(token, jwks, validator, decoder);
  }

  static OAuth2TokenValidator<Jwt> validator(String issuer, String audience, Bugs bugs) {
    List<OAuth2TokenValidator<Jwt>> checks = new ArrayList<>();
    checks.add(new JwtTimestampValidator(bugs.on(Bugs.LONG_CLOCK_SKEW) ? Duration.ofDays(1) : CLOCK_SKEW));
    checks.add(new JwtIssuerValidator(issuer));
    if (!bugs.on(Bugs.NO_AUDIENCE)) {
      checks.add(new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(audience)));
    }
    return new DelegatingOAuth2TokenValidator<>(checks);
  }

  /**
   * The planted alg-confusion bug, as it appears in real libraries: trust the token's own "alg"
   * header, and for HS256 use the realm's public key as the HMAC secret. The public key is
   * public, so anyone can mint a token this accepts.
   */
  private static Jwt confused(
      String token, String jwks, OAuth2TokenValidator<Jwt> validator, NimbusJwtDecoder decoder) {
    try {
      SignedJWT jwt = SignedJWT.parse(token);
      if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm())) {
        return decoder.decode(token);
      }
      JWK key = JWKSet.load(URI.create(jwks).toURL()).getKeys().stream()
          .filter(k -> "RSA".equals(k.getKeyType().getValue()))
          .findFirst()
          .orElseThrow();
      byte[] secret = key.toRSAKey().toRSAPublicKey().getEncoded();
      if (!jwt.verify(new MACVerifier(secret))) {
        throw new BadJwtException("bad HMAC");
      }
      Map<String, Object> claims =
          MappedJwtClaimSetConverter.withDefaults(Collections.emptyMap()).convert(jwt.getJWTClaimsSet().getClaims());
      Jwt result =
          Jwt.withTokenValue(token)
              .headers(h -> h.putAll(jwt.getHeader().toJSONObject()))
              .claims(c -> c.putAll(claims))
              .build();
      if (validator.validate(result).hasErrors()) {
        throw new BadJwtException("invalid claims");
      }
      return result;
    } catch (BadJwtException e) {
      throw e;
    } catch (Exception e) {
      throw new BadJwtException("unreadable token: " + e.getMessage(), e);
    }
  }
}
