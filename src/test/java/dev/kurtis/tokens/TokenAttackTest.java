package dev.kurtis.tokens;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.equalTo;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import io.restassured.http.ContentType;
import io.restassured.specification.RequestSpecification;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;

/**
 * The API against a real Keycloak (Testcontainers): real tokens must work, and every way of
 * getting in with the wrong token must fail. Attack tokens are made with Nimbus, the same
 * library an attacker would use.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TokenAttackTest {

  static final String BUGS = System.getenv().getOrDefault("APP_BUGS", "");
  static final String CALLBACK = "https://booking.example/callback";

  static final GenericContainer<?> KEYCLOAK =
      new GenericContainer<>("quay.io/keycloak/keycloak:26.8.2")
          .withCommand("start-dev", "--import-realm")
          .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
          .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
          .withCopyToContainer(Transferable.of(realm("booking")), "/opt/keycloak/data/import/booking-realm.json")
          .withCopyToContainer(Transferable.of(realm("elsewhere")), "/opt/keycloak/data/import/elsewhere-realm.json")
          .withExposedPorts(8080)
          .waitingFor(
              Wait.forHttp("/realms/booking/.well-known/openid-configuration")
                  .forPort(8080)
                  .withStartupTimeout(Duration.ofMinutes(3)));

  static {
    KEYCLOAK.start();
  }

  /** The realm file, with the planted wildcard-redirect bug applied if it's switched on. */
  static String realm(String name) {
    try {
      String json = Files.readString(Path.of("keycloak", name + "-realm.json"));
      return BUGS.contains(Bugs.WILDCARD_REDIRECT)
          ? json.replace("\"" + CALLBACK + "\"", "\"https://booking.example/*\"")
          : json;
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String keycloak() {
    return "http://" + KEYCLOAK.getHost() + ":" + KEYCLOAK.getMappedPort(8080);
  }

  @DynamicPropertySource
  static void trustTheBookingRealm(DynamicPropertyRegistry registry) {
    registry.add("app.issuer", () -> keycloak() + "/realms/booking");
  }

  @Value("${local.server.port}")
  int port;

  RequestSpecification api() {
    return given().baseUri("http://localhost").port(port);
  }

  RequestSpecification api(String token) {
    return api().header("Authorization", "Bearer " + token);
  }

  static String token(String realm, String client, String secret) {
    return given()
        .formParam("grant_type", "client_credentials")
        .formParam("client_id", client)
        .formParam("client_secret", secret)
        .post(keycloak() + "/realms/" + realm + "/protocol/openid-connect/token")
        .then()
        .statusCode(200)
        .extract()
        .path("access_token");
  }

  static String admin() {
    return token("booking", "venue-admin", "admin-secret");
  }

  static JWKSet realmKeys() throws Exception {
    return JWKSet.load(URI.create(keycloak() + "/realms/booking/protocol/openid-connect/certs").toURL());
  }

  // Real tokens work.

  @Test
  void anAdminTokenCanReadAndWrite() {
    api(admin()).get("/venues").then().statusCode(200);
    api(admin())
        .contentType(ContentType.JSON)
        .body("{\"name\":\"Delta Center\"}")
        .post("/venues")
        .then()
        .statusCode(201)
        .body("addedBy", equalTo("venue-admin"));
  }

  @Test
  void aReaderTokenCanRead() {
    api(token("booking", "venue-reader", "reader-secret")).get("/venues").then().statusCode(200);
  }

  // No token, or not a token.

  @Test
  void noTokenIsRejected() {
    api().get("/venues").then().statusCode(401);
  }

  @Test
  void garbageIsRejected() {
    api("not.a.token").get("/venues").then().statusCode(401);
  }

  // Tokens that were changed or forged.

  @Test
  void aTokenWithAnEditedPayloadIsRejected() {
    String[] parts = token("booking", "venue-reader", "reader-secret").split("\\.");
    String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
        .replace("venues:read", "venues:read venues:write");
    String edited = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
        .encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];

    api(edited).contentType(ContentType.JSON).body("{}").post("/venues").then().statusCode(401);
  }

  @Test
  void aTokenSignedWithAnotherKeyIsRejected() throws Exception {
    SignedJWT real = SignedJWT.parse(admin());
    // The attacker copies the real claims and even the key id, but signs with their own key.
    RSAKey attacker = new RSAKeyGenerator(2048).keyID(real.getHeader().getKeyID()).generate();
    SignedJWT forged = new SignedJWT(
        new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(attacker.getKeyID()).build(), real.getJWTClaimsSet());
    forged.sign(new RSASSASigner(attacker));

    api(forged.serialize()).get("/venues").then().statusCode(401);
  }

  @Test
  void anUnsignedTokenIsRejected() throws Exception {
    JWTClaimsSet claims = SignedJWT.parse(admin()).getJWTClaimsSet();
    api(new PlainJWT(claims).serialize()).get("/venues").then().statusCode(401); // alg "none"
  }

  @Test
  void anHs256TokenSignedWithThePublicKeyIsRejected() throws Exception {
    // Algorithm confusion: the realm's public key is public, so if a server ever verified
    // HS256 with it as the secret, anyone could mint any token.
    JWTClaimsSet claims = SignedJWT.parse(admin()).getJWTClaimsSet();
    byte[] publicKey = realmKeys().getKeys().stream()
        .filter(k -> "RSA".equals(k.getKeyType().getValue()))
        .findFirst().orElseThrow()
        .toRSAKey().toRSAPublicKey().getEncoded();
    SignedJWT confused = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
    confused.sign(new MACSigner(publicKey));

    api(confused.serialize()).get("/venues").then().statusCode(401);
  }

  // Real tokens, but not for this API.

  @Test
  void aTokenForAnotherApplicationIsRejected() {
    // Same realm, real signature, even the right scope: but issued to another app, so its
    // audience isn't this API. Accepting it lets any app in the realm call this one.
    api(token("booking", "reporting-app", "reporting-secret")).get("/venues").then().statusCode(401);
  }

  @Test
  void aTokenFromAnotherRealmIsRejected() {
    api(token("elsewhere", "venue-admin", "admin-secret")).get("/venues").then().statusCode(401);
  }

  @Test
  void anExpiredTokenIsRejected() throws Exception {
    String token = token("booking", "short-lived", "short-secret"); // lives 1 second
    api(token).get("/venues").then().statusCode(200);

    Thread.sleep(Duration.ofSeconds(1).plus(TokenChecks.CLOCK_SKEW).plusSeconds(2));
    api(token).get("/venues").then().statusCode(401);
  }

  @Test
  void aReadOnlyClientCannotWrite() {
    api(token("booking", "venue-reader", "reader-secret"))
        .contentType(ContentType.JSON)
        .body("{\"name\":\"Sneaky Hall\"}")
        .post("/venues")
        .then()
        .statusCode(403);
  }

  // The sign-in redirect: Keycloak must only ever send a code back to the registered page.

  static final String VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

  static int authorize(String redirect) throws Exception {
    String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
        MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
    return given()
        .redirects().follow(false)
        .queryParam("client_id", "booking-web")
        .queryParam("response_type", "code")
        .queryParam("scope", "openid")
        .queryParam("state", "s1")
        .queryParam("redirect_uri", redirect)
        .queryParam("code_challenge", challenge)
        .queryParam("code_challenge_method", "S256")
        .get(keycloak() + "/realms/booking/protocol/openid-connect/auth")
        .statusCode();
  }

  @Test
  void theRegisteredRedirectIsAccepted() throws Exception {
    assertThat(authorize(CALLBACK)).isEqualTo(200); // the sign-in page
  }

  @Test
  void anotherPageOnTheSameSiteIsRejected() throws Exception {
    // A wildcard would allow this, and any page on the site that redirects onward (or leaks
    // the URL through a Referer) would hand the sign-in code to an attacker.
    assertThat(authorize("https://booking.example/share?next=https://evil.example"))
        .isEqualTo(400);
  }

  @Test
  void anotherSiteIsRejected() throws Exception {
    assertThat(authorize("https://evil.example/callback")).isEqualTo(400);
  }

  @Test
  void aLookalikeHostIsRejected() throws Exception {
    assertThat(authorize("https://booking.example.evil.example/callback")).isEqualTo(400);
  }

  @Test
  void aUserinfoTrickIsRejected() throws Exception {
    assertThat(authorize("https://booking.example@evil.example/callback")).isEqualTo(400);
  }

  @Test
  void plainHttpIsRejected() throws Exception {
    assertThat(authorize("http://booking.example/callback")).isEqualTo(400);
  }
}
