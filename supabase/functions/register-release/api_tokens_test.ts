import { assertEquals } from "jsr:@std/assert@1";
import { extractBearerApiToken } from "./api_tokens.ts";

const token = "ft_live_" + "a".repeat(43);

Deno.test("extracts a correctly formatted FirmwareTrust bearer token", () => {
  assertEquals(extractBearerApiToken("Bearer " + token), token);
});

Deno.test("accepts case-insensitive Bearer scheme and multiple whitespace characters", () => {
  assertEquals(extractBearerApiToken("bearer   " + token), token);
});

Deno.test("rejects malformed, truncated and non-FirmwareTrust bearer tokens", () => {
  assertEquals(extractBearerApiToken("Bearer " + token.slice(0, -1)), null);
  assertEquals(extractBearerApiToken("Bearer ordinary-access-token"), null);
  assertEquals(extractBearerApiToken(token), null);
  assertEquals(extractBearerApiToken("Bearer " + token + " extra"), null);
});
