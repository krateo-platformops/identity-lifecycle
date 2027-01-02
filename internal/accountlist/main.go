package accountlist

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Main is `identity-lifecycle account-list`: it reads the list and prints, as JSON, the last state of every account that has an entry since
// a time. It writes nothing. Its login needs the rights to list the versions of the bucket and to read the objects in every version.
//
// Exit codes: 0 the whole list is printed; 1 nothing is printed, or, with -allow-incomplete, a list that says "complete": false; 2 the
// arguments are wrong.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, os.Stdout, os.Stderr, time.Now)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, now func() time.Time) int {
	var c Config
	var since string
	var partly bool
	f := flag.NewFlagSet("account-list", flag.ContinueOnError)
	f.SetOutput(stderr)
	f.StringVar(&c.Endpoint, "endpoint", "", "the address of the object storage, https://host[:port]")
	f.StringVar(&c.Region, "region", "", "the region of the bucket")
	f.StringVar(&c.Bucket, "bucket", "", "the bucket")
	f.StringVar(&c.Prefix, "prefix", "", "the prefix the entries were written under (userLifecycle.accountList.prefix)")
	f.BoolVar(&c.PathStyle, "path-style", true, "https://host/bucket instead of https://bucket.host")
	f.StringVar(&c.CAFile, "ca-file", "", "a PEM bundle that is trusted in addition to the system's")
	f.StringVar(&c.AccessKeyIDFile, "access-key-id-file", "", "the file with the access key id of the reading login")
	f.StringVar(&c.SecretAccessKeyFile, "secret-access-key-file", "", "the file with its secret key")
	f.StringVar(&since, "since", "", "the time to read from, RFC 3339 (2027-01-31T02:00:00Z); required")
	f.BoolVar(&partly, "allow-incomplete", false, `print a list with "complete": false when an entry cannot be read, instead of none`)
	if err := f.Parse(args); err != nil {
		return 2
	}
	from, err := time.Parse(time.RFC3339, since)
	if err != nil || f.NArg() > 0 {
		fmt.Fprintln(stderr, "account-list: -since is required, as an RFC 3339 time, and nothing may follow the flags")
		return 2
	}
	s, err := New(c)
	if err != nil {
		fmt.Fprintln(stderr, "account-list:", err)
		return 2
	}
	l, err := s.Read(ctx, from, now())
	if err != nil {
		fmt.Fprintln(stderr, "account-list: the list cannot be read:", err)
		return 1
	}
	for _, p := range l.Problems {
		fmt.Fprintln(stderr, "account-list:", p)
	}
	if !l.Complete && !partly {
		fmt.Fprintf(stderr, "account-list: %d problem(s), so no list is printed (-allow-incomplete prints it)\n", len(l.Problems))
		return 1
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(l); err != nil {
		fmt.Fprintln(stderr, "account-list:", err)
		return 1
	}
	if !l.Complete {
		return 1
	}
	return 0
}
