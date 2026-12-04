package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// StdResolver implements the Resolver interface using the standard library net package.
// This resolver does not surface AD/EDE DNSSEC status (Authentic will always be false).
// Use DNSResolver when you want to trust a validating recursive resolver.
//
// Every name is queried as an absolute name. The standard library applies the search list of
// /etc/resolv.conf to a relative name with fewer dots than ndots, trying it under each search
// domain before itself, and a search domain can answer for it: in a Kubernetes pod (ndots:5) a
// mail domain's records could come from the cluster's or the cloud provider's search domains.
type StdResolver struct {
	resolver stdLookup
}

// stdLookup is the part of *net.Resolver that StdResolver uses.
type stdLookup interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// NewStdResolver creates a resolver using the standard library.
// This is useful when validating-recursive-resolver DNSSEC status is not required.
func NewStdResolver() *StdResolver {
	return &StdResolver{
		resolver: net.DefaultResolver,
	}
}

// NewStdResolverWithDialer creates a resolver using a custom dialer.
// This allows configuring custom DNS servers while using the stdlib interface.
func NewStdResolverWithDialer(dial func(ctx context.Context, network, address string) (net.Conn, error)) *StdResolver {
	return &StdResolver{
		resolver: &net.Resolver{
			PreferGo: true,
			Dial:     dial,
		},
	}
}

// LookupTXT retrieves TXT records using the standard library.
func (r *StdResolver) LookupTXT(ctx context.Context, name string) (Result[string], error) {
	name = ensureAbsolute(name)

	records, err := r.resolver.LookupTXT(ctx, name)
	if err != nil {
		return Result[string]{}, fmt.Errorf("looking up TXT records for %q: %w", name, convertError(err))
	}

	if len(records) == 0 {
		return Result[string]{}, ErrDNSNotFound
	}

	return Result[string]{Records: records, Authentic: false}, nil
}

// LookupCNAME retrieves explicit CNAME records using the standard library.
func (r *StdResolver) LookupCNAME(ctx context.Context, name string) (Result[string], error) {
	name = ensureAbsolute(name)

	cname, err := r.resolver.LookupCNAME(ctx, name)
	if err != nil {
		return Result[string]{}, fmt.Errorf("looking up CNAME records for %q: %w", name, convertError(err))
	}

	cname = ensureAbsolute(cname)
	if cname == "" || strings.EqualFold(cname, name) {
		return Result[string]{}, ErrDNSNotFound
	}

	return Result[string]{Records: []string{cname}, Authentic: false}, nil
}

// LookupIP retrieves A and AAAA records using the standard library.
func (r *StdResolver) LookupIP(ctx context.Context, domain string) (Result[net.IP], error) {
	domain = ensureAbsolute(domain)

	ips, err := r.resolver.LookupIP(ctx, "ip", domain)
	if err != nil {
		return Result[net.IP]{}, fmt.Errorf("looking up IP records for %q: %w", domain, convertError(err))
	}

	if len(ips) == 0 {
		return Result[net.IP]{}, ErrDNSNotFound
	}

	return Result[net.IP]{Records: ips, Authentic: false}, nil
}

// LookupMX retrieves MX records using the standard library.
func (r *StdResolver) LookupMX(ctx context.Context, name string) (Result[*net.MX], error) {
	name = ensureAbsolute(name)

	records, err := r.resolver.LookupMX(ctx, name)
	if err != nil {
		return Result[*net.MX]{}, fmt.Errorf("looking up MX records for %q: %w", name, convertError(err))
	}

	if len(records) == 0 {
		return Result[*net.MX]{}, ErrDNSNotFound
	}

	return Result[*net.MX]{Records: records, Authentic: false}, nil
}

// LookupAddr performs a reverse DNS lookup using the standard library.
func (r *StdResolver) LookupAddr(ctx context.Context, ip net.IP) (Result[string], error) {
	if ip == nil {
		return Result[string]{}, fmt.Errorf("dns: nil IP address")
	}

	names, err := r.resolver.LookupAddr(ctx, ip.String())
	if err != nil {
		return Result[string]{}, fmt.Errorf("looking up PTR records for %q: %w", ip.String(), convertError(err))
	}

	if len(names) == 0 {
		return Result[string]{}, ErrDNSNotFound
	}

	// Ensure names are absolute (with trailing dot)
	for i, name := range names {
		if !strings.HasSuffix(name, ".") {
			names[i] = name + "."
		}
	}

	return Result[string]{Records: names, Authentic: false}, nil
}

// convertError converts standard library DNS errors to package errors.
func convertError(err error) error {
	if err == nil {
		return nil
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsNotFound {
			return errors.Join(ErrDNSNotFound, err)
		}
		if dnsErr.IsTimeout {
			return errors.Join(ErrDNSTimeout, err)
		}
		if dnsErr.IsTemporary {
			return errors.Join(ErrDNSServFail, err)
		}
	}

	return fmt.Errorf("dns lookup failed: %w", err)
}
