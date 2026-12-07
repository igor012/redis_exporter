package exporter

import (
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

type tokenSourceFunc func() (*oauth2.Token, error)

func (f tokenSourceFunc) Token() (*oauth2.Token, error) { return f() }

func TestTokenSourcePasswordProvider(t *testing.T) {
	tsts := []struct {
		name    string
		ts      oauth2.TokenSource
		want    string
		wantErr string
	}{
		{
			name: "token",
			ts:   oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "access-token"}),
			want: "access-token",
		},
		{
			name:    "token source error",
			ts:      tokenSourceFunc(func() (*oauth2.Token, error) { return nil, errors.New("metadata server unreachable") }),
			wantErr: "couldn't get GCP IAM access token: metadata server unreachable",
		},
		{
			name:    "empty token",
			ts:      oauth2.StaticTokenSource(&oauth2.Token{}),
			wantErr: "couldn't get GCP IAM access token: empty token",
		},
	}

	for _, tst := range tsts {
		t.Run(tst.name, func(t *testing.T) {
			got, err := tokenSourcePasswordProvider(tst.ts)()
			if tst.wantErr != "" {
				if err == nil || err.Error() != tst.wantErr {
					t.Fatalf("err = %v, want %q", err, tst.wantErr)
				}
				return
			}
			if err != nil || got != tst.want {
				t.Fatalf("got %q, %v; want %q", got, err, tst.want)
			}
		})
	}
}

func staticPasswordProvider(pwd string, calls *atomic.Int64) PasswordProvider {
	return func() (string, error) {
		if calls != nil {
			calls.Add(1)
		}
		return pwd, nil
	}
}

func TestNewRedisExporterRejectsPasswordWithProvider(t *testing.T) {
	_, err := NewRedisExporter("redis://localhost:6379", Options{
		Password:         "static",
		PasswordProvider: staticPasswordProvider("token", nil),
	})
	if err == nil {
		t.Fatal("NewRedisExporter() err = nil, want an error")
	}
}

// These fail before dialing, so they don't need a Redis instance.
func TestConfigureOptionsPasswordProviderErrors(t *testing.T) {
	var calls atomic.Int64
	tsts := []struct {
		name      string
		addr      string
		provider  PasswordProvider
		wantErr   string
		wantCalls int64
	}{
		{
			name:      "provider error",
			addr:      "redis://localhost:6379",
			provider:  func() (string, error) { calls.Add(1); return "", errors.New("no credentials") },
			wantErr:   "no credentials",
			wantCalls: 1,
		},
		{
			name:      "empty password",
			addr:      "redis://localhost:6379",
			provider:  staticPasswordProvider("", &calls),
			wantErr:   "the password provider returned an empty password",
			wantCalls: 1,
		},
		{
			name:     "password in address",
			addr:     "redis://:secret@localhost:6379",
			provider: staticPasswordProvider("token", &calls),
			wantErr:  "the redis address can't contain credentials when a password provider is used",
		},
		{
			name:     "user in address",
			addr:     "redis://exporter@localhost:6379",
			provider: staticPasswordProvider("token", &calls),
			wantErr:  "the redis address can't contain credentials when a password provider is used",
		},
	}

	for _, tst := range tsts {
		t.Run(tst.name, func(t *testing.T) {
			calls.Store(0)
			e, err := NewRedisExporter(tst.addr, Options{Namespace: "test", PasswordProvider: tst.provider})
			if err != nil {
				t.Fatal(err)
			}

			for _, connect := range []func() error{
				func() error { _, err := e.connectToRedis(); return err },
				func() error { _, err := e.connectToRedisCluster(); return err },
			} {
				err := connect()
				if err == nil || err.Error() != tst.wantErr {
					t.Errorf("err = %v, want %q", err, tst.wantErr)
				}
			}
			if got := calls.Load(); got != 2*tst.wantCalls {
				t.Errorf("provider called %d times, want %d", got, 2*tst.wantCalls)
			}
		})
	}
}

// pwdRedisAddrWithoutCredentials returns TEST_PWD_REDIS_URI, whose instance
// requires "redis-password", with the password removed from the address.
func pwdRedisAddrWithoutCredentials(t *testing.T) string {
	t.Helper()
	uri := os.Getenv("TEST_PWD_REDIS_URI")
	if uri == "" {
		t.Skip("TEST_PWD_REDIS_URI not set")
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	u.User = nil
	return u.String()
}

func TestPasswordProviderAuthenticates(t *testing.T) {
	addr := pwdRedisAddrWithoutCredentials(t)

	tsts := []struct {
		name        string
		pwd         string
		passwordMap map[string]string
		want        string
	}{
		{
			name: "valid password",
			pwd:  "redis-password",
			want: "test_up 1",
		},
		{
			name:        "password map is ignored",
			pwd:         "redis-password",
			passwordMap: map[string]string{addr: "wrong-password"},
			want:        "test_up 1",
		},
		{
			name: "invalid password",
			pwd:  "wrong-password",
			want: `test_exporter_last_scrape_error{err="WRONGPASS invalid username-password pair or user is disabled."} 1`,
		},
	}

	for _, tst := range tsts {
		t.Run(tst.name, func(t *testing.T) {
			var calls atomic.Int64
			e, err := NewRedisExporter(addr, Options{
				Namespace:          "test",
				ConnectionTimeouts: time.Second,
				PasswordMap:        tst.passwordMap,
				PasswordProvider:   staticPasswordProvider(tst.pwd, &calls),
			})
			if err != nil {
				t.Fatal(err)
			}
			ts := httptest.NewServer(e)
			defer ts.Close()

			for i := 1; i <= 2; i++ {
				if body := downloadURL(t, ts.URL+"/metrics"); !strings.Contains(body, tst.want) {
					t.Fatalf("scrape %d: metrics missing %q:\n%s", i, tst.want, body)
				}
				// The provider is asked again for every scrape, so a rotated token is picked up.
				if got := calls.Load(); got != int64(i) {
					t.Fatalf("after scrape %d, provider called %d times", i, got)
				}
			}
		})
	}
}

func TestPasswordProviderScrapeEndpoint(t *testing.T) {
	addr := pwdRedisAddrWithoutCredentials(t)

	e, err := NewRedisExporter("", Options{
		Namespace:          "test",
		ConnectionTimeouts: time.Second,
		PasswordProvider:   staticPasswordProvider("redis-password", nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(e)
	defer ts.Close()

	body := downloadURL(t, ts.URL+"/scrape?target="+url.QueryEscape(addr))
	if !strings.Contains(body, "test_up 1") {
		t.Fatalf("metrics missing %q:\n%s", "test_up 1", body)
	}
}

func TestPasswordProviderCluster(t *testing.T) {
	uri := os.Getenv("TEST_VALKEY_CLUSTER_PASSWORD_URI")
	if uri == "" {
		t.Skip("TEST_VALKEY_CLUSTER_PASSWORD_URI not set")
	}

	var calls atomic.Int64
	e, err := NewRedisExporter(uri, Options{
		Namespace:        "test",
		IsCluster:        true,
		PasswordProvider: staticPasswordProvider("redis-password", &calls),
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := e.connectToRedisCluster()
	if err != nil {
		t.Fatalf("connectToRedisCluster(): %v", err)
	}
	defer c.Close()

	// The key's slot (12182, from the {foo} hash tag) isn't served by the
	// startup node, so this dials another node. That dial reuses the options
	// built for this connection: one token serves the whole connection.
	if _, err := c.Do("GET", "{foo}password-provider-test"); err != nil {
		t.Fatalf("GET: %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("provider called %d times, want 1", got)
	}
}
