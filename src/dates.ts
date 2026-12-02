export const TZ = "Europe/Berlin";
const BERLIN_NAMES = new Set([TZ, "W. Europe Standard Time"]);
const ymd = new Intl.DateTimeFormat("en-CA", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit" });

export type GraphDateTime = { dateTime: string; timeZone: string };

export function toGraphDue(date: string): GraphDateTime {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || new Date(`${date}T00:00:00Z`).toISOString().slice(0, 10) !== date) {
    throw new Error(`Invalid dueDate "${date}", expected YYYY-MM-DD`);
  }
  return { dateTime: `${date}T00:00:00`, timeZone: TZ };
}

export function fromGraphDue(d?: GraphDateTime | null): string | undefined {
  if (!d?.dateTime) return undefined;
  if (BERLIN_NAMES.has(d.timeZone)) return d.dateTime.slice(0, 10);
  if (d.timeZone === "UTC" || d.timeZone === "Etc/UTC") {
    // Graph uses 7 fractional digits, which Date can't parse.
    return ymd.format(new Date(`${d.dateTime.slice(0, 19)}Z`));
  }
  // shortcut: other zones only appear if Graph ignores the Prefer header; convert properly if that happens.
  return d.dateTime.slice(0, 10);
}
