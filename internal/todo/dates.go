package todo

import (
	"fmt"
	"time"
	_ "time/tzdata" // the distroless image ships no zoneinfo
)

// TZ is the zone due dates are read and written in; the graph client asks Graph for it via Prefer.
const TZ = "Europe/Berlin"

var berlin, _ = time.LoadLocation(TZ)

type DateTime struct {
	DateTime string `json:"dateTime"`
	TimeZone string `json:"timeZone"`
}

func toGraphDue(date string) (*DateTime, error) {
	if t, err := time.Parse(time.DateOnly, date); err != nil || t.Format(time.DateOnly) != date {
		return nil, fmt.Errorf("invalid dueDate %q, expected YYYY-MM-DD", date)
	}
	return &DateTime{DateTime: date + "T00:00:00", TimeZone: TZ}, nil
}

func fromGraphDue(d *DateTime) string {
	if d == nil || len(d.DateTime) < 10 {
		return ""
	}
	if d.TimeZone == "UTC" || d.TimeZone == "Etc/UTC" {
		// Graph sends 7 fractional digits; the first 19 characters are enough.
		if t, err := time.Parse("2006-01-02T15:04:05", d.DateTime[:min(19, len(d.DateTime))]); err == nil {
			return t.In(berlin).Format(time.DateOnly)
		}
	}
	// shortcut: zones other than Berlin/UTC only appear if Graph ignores Prefer; convert properly if that happens.
	return d.DateTime[:10]
}
