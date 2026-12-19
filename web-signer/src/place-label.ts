// The coarse "City, Region" label for general and precise posts. The app asks
// the phone's geocoder; a browser has none, so this asks Google's.

import * as Sentry from "@sentry/node";
import type { GpsCoordinates } from "@realreel/c2pa-trust-core/upload";

export const GEOCODER_URL = "https://geocode.googleapis.com/v4/geocode/location";
const TIMEOUT_MS = 5_000;

interface GeocodeResponse {
  results?: { addressComponents?: { longText?: string; types?: string[] }[] }[];
}

/** Null when the place has no name or the lookup fails: the upload then goes
 * out without a label, as in the app. */
export async function placeLabel(
  { latitude, longitude }: GpsCoordinates,
  apiKey: string | undefined,
): Promise<string | null> {
  if (!apiKey) return null;
  const query = new URLSearchParams({
    "location.latitude": String(latitude),
    "location.longitude": String(longitude),
    languageCode: "en",
  });
  try {
    const response = await fetch(`${GEOCODER_URL}?${query}`, {
      headers: { "X-Goog-Api-Key": apiKey, "X-Goog-FieldMask": "results.addressComponents" },
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) throw new Error(`geocoder returned ${response.status}`);
    const { results } = (await response.json()) as GeocodeResponse;
    // Away from roads the first result is often a plus code with no place name.
    for (const { addressComponents: components = [] } of results ?? []) {
      const named = (type: string) => components.find((c) => c.types?.includes(type))?.longText;
      const county = named("administrative_area_level_2");
      const city = named("locality") ?? county;
      const region = named("administrative_area_level_1") ?? county ?? named("country");
      const label = [city, region].filter(Boolean).join(", ");
      if (label) return label;
    }
    return null;
  } catch (e) {
    Sentry.captureMessage("place_label_failed", {
      level: "warning",
      extra: { error: e instanceof Error ? e.message : String(e) },
    });
    return null;
  }
}
