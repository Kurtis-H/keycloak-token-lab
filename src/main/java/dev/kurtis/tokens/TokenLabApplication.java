package dev.kurtis.tokens;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/** A venue API protected by Keycloak: an OAuth 2.0 resource server that checks every token. */
@SpringBootApplication
public class TokenLabApplication {

  public static void main(String[] args) {
    SpringApplication.run(TokenLabApplication.class, args);
  }
}
