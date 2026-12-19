import { afterEach, expect, it, vi } from "vitest";
import { placeLabel } from "../src/place-label.js";

const AT = { latitude: 40.69, longitude: -74.04 };
const component = (longText: string, type: string) => ({ longText, types: [type, "political"] });

function geocoderReturns(body: object, status = 200) {
  const fetch = vi.fn(async () => Response.json(body, { status }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}
afterEach(() => vi.unstubAllGlobals());

it.each([
  [["New York", "locality"], ["New York County", "administrative_area_level_2"], ["New York", "administrative_area_level_1"], "New York, New York"],
  [["Ventura County", "administrative_area_level_2"], ["California", "administrative_area_level_1"], "Ventura County, California"],
  [["Singapore", "country"], "Singapore"],
] as const)("names the place: %j", async (...row) => {
  const expected = row.at(-1) as string;
  const components = (row.slice(0, -1) as [string, string][]).map(([name, type]) => component(name, type));
  geocoderReturns({ results: [{ addressComponents: components }] });
  expect(await placeLabel(AT, "key")).toBe(expected);
});

it("skips a result that names no place", async () => {
  geocoderReturns({
    results: [
      { addressComponents: [component("8592VF86+2M", "plus_code")] },
      { addressComponents: [component("Mariposa County", "administrative_area_level_2"), component("California", "administrative_area_level_1")] },
    ],
  });
  expect(await placeLabel(AT, "key")).toBe("Mariposa County, California");
});

it("returns no label for an unnamed place, a failed lookup or no key", async () => {
  geocoderReturns({});
  expect(await placeLabel(AT, "key")).toBeNull();
  geocoderReturns({ error: {} }, 403);
  expect(await placeLabel(AT, "key")).toBeNull();
  const fetch = geocoderReturns({});
  expect(await placeLabel(AT, undefined)).toBeNull();
  expect(fetch).not.toHaveBeenCalled();
});
