// Package usagemeta carries usage labels and counts across independent plugins.
package usagemeta

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	PluginName    = "o2router.usage"
	SessionHeader = "X-O2Router-Session-Id"
	TagsHeader    = "X-O2Router-Tags"
)

type (
	LabelsKey    struct{}
	MaskCountKey struct{}
)

type Labels struct {
	Session string
	Tags    []string
}

var (
	validSession = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	validTag     = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
)

func Parse(session, tags string) (Labels, error) {
	labels := Labels{Session: strings.TrimSpace(session)}
	if labels.Session != "" && !validSession.MatchString(labels.Session) {
		return Labels{}, errors.New("invalid X-O2Router-Session-Id")
	}
	if tags = strings.TrimSpace(tags); tags == "" {
		return labels, nil
	}
	for s := range strings.SplitSeq(tags, ",") {
		s = strings.TrimSpace(s)
		if !validTag.MatchString(s) {
			return Labels{}, errors.New("invalid X-O2Router-Tags")
		}
		if !slices.Contains(labels.Tags, s) {
			if len(labels.Tags) == 8 {
				return Labels{}, errors.New("at most eight distinct X-O2Router-Tags are allowed")
			}
			labels.Tags = append(labels.Tags, s)
		}
	}
	return labels, nil
}
