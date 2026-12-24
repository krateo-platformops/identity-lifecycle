package idpevents

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvPrefix is the prefix of every setting the reader takes from its environment.
const EnvPrefix = "IDENTITY_LIFECYCLE_EVENTS_"

// RealmConfig is one realm to read: the address of its provider, and the client the reader signs in with.
type RealmConfig struct {
	Realm      string `json:"realm"`
	URL        string `json:"url"`
	ClientID   string `json:"clientId"`
	SecretFile string `json:"secretFile"`
	Insecure   bool   `json:"insecure"`
}

// Config is what the reader is started with.
type Config struct {
	Realms       []RealmConfig
	Settings     Settings
	PositionName string
	LeaseName    string
	Namespace    string
	// CAFile is a PEM bundle of a private CA, trusted in addition to the system roots for the realms whose address is https and not
	// insecure (see RealmOpts). Empty: the system roots only.
	CAFile        string
	Listen        string
	MetricsListen string
	Debug         bool
}

// Limits of the settings. The audit store refuses an insert that touches more than 100 days at once.
const (
	maxBatchDays   = 90
	maxBatchSize   = 2000
	idsInPosition  = 10000
	minOverlap     = time.Minute
	maxOverlap     = time.Hour
	maxPoll        = time.Hour
	minBehindAfter = time.Minute
)

func envDuration(get func(string) string, name string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(get(EnvPrefix + name))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s%s: not a duration such as 30s or 5m", EnvPrefix, name)
	}
	return d, nil
}

func envInt(get func(string) string, name string, def int) (int, error) {
	v := strings.TrimSpace(get(EnvPrefix + name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s%s: not a whole number", EnvPrefix, name)
	}
	return n, nil
}

func envString(get func(string) string, name, def string) string {
	if v := strings.TrimSpace(get(EnvPrefix + name)); v != "" {
		return v
	}
	return def
}

// ConfigFromEnv reads the settings from the process environment.
func ConfigFromEnv() (Config, error) { return ConfigFrom(os.Getenv) }

// ConfigFrom reads the settings through get (os.Getenv in production) and refuses what cannot work: it never prints a
// value it was given beyond the setting's name.
func ConfigFrom(get func(string) string) (Config, error) {
	c := Config{Settings: DefaultSettings()}
	var err error
	if raw := strings.TrimSpace(get(EnvPrefix + "REALMS")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &c.Realms); err != nil {
			return c, fmt.Errorf("%sREALMS: not a JSON list of realms", EnvPrefix)
		}
	}
	if len(c.Realms) == 0 {
		return c, fmt.Errorf("%sREALMS: at least one realm is required", EnvPrefix)
	}
	seen := map[string]bool{}
	for i, r := range c.Realms {
		switch {
		case !ValidRealmKey(r.Realm):
			return c, fmt.Errorf("%sREALMS[%d].realm: letters, digits, '-', '_' and '.' only", EnvPrefix, i)
		case seen[r.Realm]:
			return c, fmt.Errorf("%sREALMS[%d].realm: listed twice", EnvPrefix, i)
		case r.ClientID == "" || r.SecretFile == "":
			return c, fmt.Errorf("%sREALMS[%d]: clientId and secretFile are required", EnvPrefix, i)
		}
		u, perr := url.Parse(r.URL)
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, fmt.Errorf("%sREALMS[%d].url: an http or https address is required", EnvPrefix, i)
		}
		seen[r.Realm] = true
	}

	s := &c.Settings
	if s.Poll, err = envDuration(get, "POLL", s.Poll); err != nil {
		return c, err
	}
	if s.Overlap, err = envDuration(get, "OVERLAP", s.Overlap); err != nil {
		return c, err
	}
	if s.BehindAfter, err = envDuration(get, "BEHIND_AFTER", s.BehindAfter); err != nil {
		return c, err
	}
	if s.BatchSize, err = envInt(get, "BATCH_SIZE", s.BatchSize); err != nil {
		return c, err
	}
	days, err := envInt(get, "MAX_BATCH_DAYS", int(s.MaxBatchSpan/(24*time.Hour)))
	if err != nil {
		return c, err
	}
	age, err := envInt(get, "MAX_AGE_DAYS", 0)
	if err != nil {
		return c, err
	}
	switch {
	case s.Poll < time.Second || s.Poll > maxPoll:
		return c, errors.New(EnvPrefix + "POLL: between 1s and 1h")
	case s.Overlap < minOverlap || s.Overlap > maxOverlap:
		return c, errors.New(EnvPrefix + "OVERLAP: between 1m and 1h")
	case s.BehindAfter < minBehindAfter:
		return c, errors.New(EnvPrefix + "BEHIND_AFTER: at least 1m")
	case s.BatchSize < 1 || s.BatchSize > maxBatchSize:
		return c, fmt.Errorf("%sBATCH_SIZE: between 1 and %d", EnvPrefix, maxBatchSize)
	case days < 1 || days > maxBatchDays:
		return c, fmt.Errorf("%sMAX_BATCH_DAYS: between 1 and %d", EnvPrefix, maxBatchDays)
	case age < 0 || age > 36500:
		return c, errors.New(EnvPrefix + "MAX_AGE_DAYS: 0 (everything the provider holds) or a number of days")
	}
	s.MaxBatchSpan = time.Duration(days) * 24 * time.Hour
	s.MaxAge = time.Duration(age) * 24 * time.Hour
	s.MaxIDs = idsInPosition / len(c.Realms)

	c.PositionName = envString(get, "POSITION_NAME", "")
	c.LeaseName = envString(get, "LEASE_NAME", "")
	c.Namespace = strings.TrimSpace(get("POD_NAMESPACE"))
	c.CAFile = envString(get, "CA_FILE", "")
	c.Listen = envString(get, "LISTEN", ":8092")
	c.MetricsListen = envString(get, "METRICS_LISTEN", ":9092")
	c.Debug = strings.EqualFold(strings.TrimSpace(get(EnvPrefix+"DEBUG")), "true")
	if c.PositionName == "" || c.LeaseName == "" || c.Namespace == "" {
		return c, errors.New("POSITION_NAME, LEASE_NAME and POD_NAMESPACE are required: the chart sets them")
	}
	return c, nil
}
