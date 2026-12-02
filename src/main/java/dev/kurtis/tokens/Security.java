package dev.kurtis.tokens;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class Security {

  /**
   * Reading needs the venues:read scope; writing needs venues:write. Anything else is denied,
   * so a new endpoint is closed until someone decides who may use it.
   */
  @Bean
  SecurityFilterChain api(HttpSecurity http, Bugs bugs) throws Exception {
    http.authorizeHttpRequests(
            requests -> {
              requests.requestMatchers(HttpMethod.GET, "/venues", "/venues/**").hasAuthority("SCOPE_venues:read");
              if (bugs.on(Bugs.NO_SCOPE_CHECK)) {
                requests.requestMatchers(HttpMethod.POST, "/venues").authenticated();
              } else {
                requests.requestMatchers(HttpMethod.POST, "/venues").hasAuthority("SCOPE_venues:write");
              }
              requests.anyRequest().denyAll();
            })
        .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()))
        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(csrf -> csrf.disable()); // no cookies or sessions: every request carries a bearer token
    return http.build();
  }
}
