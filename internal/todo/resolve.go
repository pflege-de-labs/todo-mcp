package todo

import (
	"errors"
	"fmt"
	"strings"
)

// ListRef names a list by id or by name: case-insensitive exact match, else unique prefix.
type ListRef struct {
	ListID   string `json:"listId,omitempty" jsonschema:"Task list id. Pass this or listName."`
	ListName string `json:"listName,omitempty" jsonschema:"Task list name: case-insensitive exact match, else unique prefix. Pass this or listId."`
}

func resolveList(lists []List, ref ListRef) (List, error) {
	if (ref.ListID == "") == (ref.ListName == "") {
		return List{}, errors.New("pass exactly one of listId or listName")
	}
	if ref.ListID != "" {
		for _, l := range lists {
			if l.ID == ref.ListID {
				return l, nil
			}
		}
		return List{}, fmt.Errorf("no list with id %q", ref.ListID)
	}
	q := strings.ToLower(strings.TrimSpace(ref.ListName))
	var exact, prefix []List
	for _, l := range lists {
		n := strings.ToLower(l.DisplayName)
		if n == q {
			exact = append(exact, l)
		}
		if strings.HasPrefix(n, q) {
			prefix = append(prefix, l)
		}
	}
	switch {
	case len(exact) == 1:
		return exact[0], nil
	case len(exact) > 1:
		return List{}, fmt.Errorf("list name %q is ambiguous: %d lists share it, use listId", ref.ListName, len(exact))
	case len(prefix) == 1:
		return prefix[0], nil
	case len(prefix) > 1:
		return List{}, fmt.Errorf("list name %q matches several lists: %s", ref.ListName, names(prefix))
	}
	return List{}, fmt.Errorf("no list matches %q, available: %s", ref.ListName, names(lists))
}

func names(ls []List) string { return quoted(ls, func(l List) string { return l.DisplayName }) }

func quoted[T any](xs []T, name func(T) string) string {
	if len(xs) == 0 {
		return "none"
	}
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = fmt.Sprintf("%q", name(x))
	}
	return strings.Join(q, ", ")
}
