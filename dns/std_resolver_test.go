package dns

import (
	"context"
	"net"
	"reflect"
	"testing"
)

type recordingLookup struct{ names []string }

func (r *recordingLookup) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.names = append(r.names, name)
	return []string{"v=spf1 -all"}, nil
}

func (r *recordingLookup) LookupCNAME(_ context.Context, host string) (string, error) {
	r.names = append(r.names, host)
	return "canonical.example.com.", nil
}

func (r *recordingLookup) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	r.names = append(r.names, host)
	return []net.IP{net.ParseIP("192.0.2.1")}, nil
}

func (r *recordingLookup) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	r.names = append(r.names, name)
	return []*net.MX{{Host: "mx.example.com.", Pref: 10}}, nil
}

func (r *recordingLookup) LookupAddr(_ context.Context, addr string) ([]string, error) {
	r.names = append(r.names, addr)
	return []string{"host.example.com."}, nil
}

// A relative name is tried under the search domains of /etc/resolv.conf before itself when it has
// fewer dots than ndots, and a search domain can answer for it, so every lookup is absolute
// whether or not the caller's name ends in a dot.
func TestStdResolverQueriesAbsoluteNames(t *testing.T) {
	ctx := context.Background()
	lookup := &recordingLookup{}
	resolver := &StdResolver{resolver: lookup}

	for _, name := range []string{"_dmarc.example.com", "_dmarc.example.com."} {
		if _, err := resolver.LookupTXT(ctx, name); err != nil {
			t.Fatalf("LookupTXT(%q) error = %v", name, err)
		}
	}
	if _, err := resolver.LookupCNAME(ctx, "alias.example.com"); err != nil {
		t.Fatalf("LookupCNAME() error = %v", err)
	}
	if _, err := resolver.LookupIP(ctx, "mail.example.com"); err != nil {
		t.Fatalf("LookupIP() error = %v", err)
	}
	if _, err := resolver.LookupMX(ctx, "example.com"); err != nil {
		t.Fatalf("LookupMX() error = %v", err)
	}

	want := []string{"_dmarc.example.com.", "_dmarc.example.com.", "alias.example.com.", "mail.example.com.", "example.com."}
	if !reflect.DeepEqual(lookup.names, want) {
		t.Fatalf("queried names = %q, want %q", lookup.names, want)
	}
}
