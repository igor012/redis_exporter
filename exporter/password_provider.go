package exporter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// PasswordProvider returns the password to authenticate with. When set in
// Options it replaces Password and PasswordMap, and it's called each time the
// exporter opens a connection, so it can hand out short-lived credentials such
// as GCP IAM access tokens. Implementations must be safe for concurrent use.
type PasswordProvider func() (string, error)

const (
	gcpIAMTokenScope = "https://www.googleapis.com/auth/cloud-platform"

	// gcpIAMTokenEarlyRefresh is how long before expiry a cached token is
	// replaced. The token is fixed when a scrape opens its connection, and in
	// cluster mode it's reused for the connections opened after MOVED/ASK
	// redirects, so it must outlive a whole scrape, not just the dial.
	gcpIAMTokenEarlyRefresh = 2 * time.Minute
)

// GCPIAMPasswordProvider returns a PasswordProvider that authenticates
// with Google Cloud IAM, as Memorystore for Redis Cluster and Memorystore for
// Valkey accept: the password is an OAuth2 access token for the Application
// Default Credentials (GOOGLE_APPLICATION_CREDENTIALS, gcloud's ADC file,
// Workload Identity or the metadata server). Tokens are cached and refreshed
// before they expire.
//
// ctx is used for every token refresh, so it must stay valid as long as the
// provider is in use.
func GCPIAMPasswordProvider(ctx context.Context) (PasswordProvider, error) {
	creds, err := google.FindDefaultCredentialsWithParams(ctx, google.CredentialsParams{
		Scopes:            []string{gcpIAMTokenScope},
		EarlyTokenRefresh: gcpIAMTokenEarlyRefresh,
	})
	if err != nil {
		return nil, fmt.Errorf("couldn't find GCP credentials: %w", err)
	}
	return tokenSourcePasswordProvider(creds.TokenSource), nil
}

func tokenSourcePasswordProvider(ts oauth2.TokenSource) PasswordProvider {
	return func() (string, error) {
		tok, err := ts.Token()
		if err != nil {
			return "", fmt.Errorf("couldn't get GCP IAM access token: %w", err)
		}
		if tok.AccessToken == "" {
			return "", errors.New("couldn't get GCP IAM access token: empty token")
		}
		return tok.AccessToken, nil
	}
}
