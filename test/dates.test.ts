import { describe, expect, it } from "vitest";
import { fromGraphDue, toGraphDue } from "../src/dates.js";

describe("toGraphDue", () => {
  it("sends local midnight in Europe/Berlin", () => {
    expect(toGraphDue("2026-12-24")).toEqual({ dateTime: "2026-12-24T00:00:00", timeZone: "Europe/Berlin" });
  });
  it("rejects malformed and impossible dates", () => {
    expect(() => toGraphDue("24.12.2026")).toThrow(/YYYY-MM-DD/);
    expect(() => toGraphDue("2026-02-30")).toThrow(/YYYY-MM-DD/);
  });
});

describe("fromGraphDue", () => {
  it("takes the date part when Graph answers in Berlin time", () => {
    expect(fromGraphDue({ dateTime: "2026-12-24T00:00:00.0000000", timeZone: "Europe/Berlin" })).toBe("2026-12-24");
    expect(fromGraphDue({ dateTime: "2026-12-24T00:00:00.0000000", timeZone: "W. Europe Standard Time" })).toBe("2026-12-24");
  });
  it("converts UTC values to the Berlin date (winter, UTC+1)", () => {
    expect(fromGraphDue({ dateTime: "2026-12-23T23:00:00.0000000", timeZone: "UTC" })).toBe("2026-12-24");
  });
  it("converts UTC values to the Berlin date (summer, UTC+2)", () => {
    expect(fromGraphDue({ dateTime: "2026-07-14T22:00:00.0000000", timeZone: "UTC" })).toBe("2026-07-15");
    expect(fromGraphDue({ dateTime: "2026-07-14T21:59:00.0000000", timeZone: "UTC" })).toBe("2026-07-14");
  });
  it("returns undefined without a due date", () => {
    expect(fromGraphDue(undefined)).toBeUndefined();
    expect(fromGraphDue(null)).toBeUndefined();
  });
});
