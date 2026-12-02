package dev.kurtis.tokens;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** A tiny venue API: the point is who may call it, not what it stores. */
@RestController
public class VenueApi {

  public record Venue(long id, String name, String addedBy) {}

  private final List<Venue> venues = new CopyOnWriteArrayList<>();
  private final AtomicLong ids = new AtomicLong();

  @GetMapping("/venues")
  public List<Venue> list() {
    return venues;
  }

  @PostMapping("/venues")
  @ResponseStatus(HttpStatus.CREATED)
  public Venue add(@RequestBody Map<String, String> body, @AuthenticationPrincipal Jwt token) {
    String client = token.getClaimAsString("azp");
    Venue venue = new Venue(ids.incrementAndGet(), body.getOrDefault("name", "unnamed"), client);
    venues.add(venue);
    return venue;
  }
}
