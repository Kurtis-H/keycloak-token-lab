package dev.kurtis.tokens;

import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Planted bugs, switched on with app.bugs (or APP_BUGS). Each is a real-world token-handling
 * mistake, and CI proves each is caught by exactly the tests written for it.
 */
@Component
public class Bugs {

  /** The audience isn't checked, so a token issued for another API is accepted here. */
  public static final String NO_AUDIENCE = "no-audience";

  /** A day of clock skew is allowed, so expired tokens keep working. */
  public static final String LONG_CLOCK_SKEW = "long-clock-skew";

  /** HS256 is accepted, verified with the realm's public key as the HMAC secret. */
  public static final String ALG_CONFUSION = "alg-confusion";

  /** Writes only need a valid token, not the venues:write scope. */
  public static final String NO_SCOPE_CHECK = "no-scope-check";

  /** The web client's redirect URI is a wildcard over the whole site (realm config). */
  public static final String WILDCARD_REDIRECT = "wildcard-redirect";

  public static final Set<String> KNOWN =
      Set.of(NO_AUDIENCE, LONG_CLOCK_SKEW, ALG_CONFUSION, NO_SCOPE_CHECK, WILDCARD_REDIRECT);

  private final Set<String> on;

  public Bugs(@Value("${app.bugs:}") String bugs) {
    on =
        Arrays.stream(bugs.split(","))
            .map(String::trim)
            .filter(name -> !name.isEmpty())
            .collect(Collectors.toUnmodifiableSet());
    for (String name : on) {
      if (!KNOWN.contains(name)) {
        throw new IllegalArgumentException("Unknown bug '" + name + "'. Known: " + KNOWN);
      }
    }
  }

  public boolean on(String name) {
    return on.contains(name);
  }
}
