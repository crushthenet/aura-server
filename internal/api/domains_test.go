package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/domains"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/state"
	"github.com/crushthenet/aura-server/pkg/client"
)

type fakeDNS struct {
	txt   map[string][]string
	hosts map[string][]string
	cname map[string]string
}

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	v, ok := f.txt[name]
	if !ok {
		return nil, errors.New("NXDOMAIN")
	}
	return v, nil
}
func (f *fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	v, ok := f.hosts[host]
	if !ok {
		return nil, errors.New("NXDOMAIN")
	}
	return v, nil
}
func (f *fakeDNS) LookupCNAME(_ context.Context, host string) (string, error) {
	v, ok := f.cname[host]
	if !ok {
		return "", errors.New("NXDOMAIN")
	}
	return v, nil
}

func TestCustomDomainsLifecycleIsolationAndTLSAsk(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	store, err := state.Open(ctx, filepath.Join(tmpDir, "dom.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srvRec, _ := store.EnsureServer(ctx, "srv_dom", "dom-01", "unit")
	tok, _ := state.GenerateToken()
	_, _ = store.CreateAPIToken(ctx, "operator", tok, []string{policy.ScopeAdmin})

	bus := events.NewBus(store)
	px := proxy.NewCaddyClient("http://127.0.0.1:2019", ":80").WithTLS(proxy.TLSConfig{
		Enabled:    true,
		HTTPSAddr:  ":443",
		AskURL:     "http://127.0.0.1:2020/internal/tls-ask",
		InternalCA: true,
	})
	eng := deploy.NewEngine(deploy.Config{ServerID: srvRec.ID, DataDir: tmpDir}, store, docker.NewCLIRuntime(), px, bus, jobs.NewCoordinator(1))

	dns := &fakeDNS{txt: map[string][]string{}, hosts: map[string][]string{}, cname: map[string]string{}}
	webSrv := webkit.New(webkit.Config{})
	h := NewHandler(srvRec.ID, tmpDir, store, eng, docker.NewCLIRuntime(), bus, nil)
	h.SetDNSResolver(dns)
	h.RegisterRoutes(webSrv)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	askSrv := httptest.NewServer(NewTLSAskHandler(store))
	defer askSrv.Close()

	checkAsk := func(host string) int {
		resp, err := http.Get(askSrv.URL + "/internal/tls-ask?domain=" + host)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	cli := client.New(client.Config{Endpoint: ts.URL, Token: tok})
	app1, err := cli.CreateApp(ctx, "records", "records.localhost", "")
	if err != nil {
		t.Fatal(err)
	}
	app2, err := cli.CreateApp(ctx, "otherapp", "other.localhost", "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Normalization & invalid hostnames
	if _, err := domains.NormalizeHostname("127.0.0.1"); err == nil {
		t.Fatal("expected IP literal to be rejected")
	}
	if _, err := domains.NormalizeHostname("localhost"); err == nil {
		t.Fatal("expected localhost to be rejected")
	}
	norm, err := domains.NormalizeHostname("  Label-A.COM. ")
	if err != nil || norm != "label-a.com" {
		t.Fatalf("unexpected normalized host: %q err=%v", norm, err)
	}

	// 2. Claim apex + www independently for tenant A, and another domain for tenant B
	dApex, err := cli.AddDomain(ctx, app1.Name, "Label-A.com.", "custom", "tenant-a", "203.0.113.10", "")
	if err != nil {
		t.Fatalf("AddDomain apex: %v", err)
	}
	dWWW, err := cli.AddDomain(ctx, app1.Name, "www.label-a.com", "custom", "tenant-a", "203.0.113.10", "")
	if err != nil {
		t.Fatalf("AddDomain www: %v", err)
	}
	dTenantB, err := cli.AddDomain(ctx, app1.Name, "label-b.com", "custom", "tenant-b", "203.0.113.10", "")
	if err != nil {
		t.Fatalf("AddDomain tenant-b: %v", err)
	}
	if dApex.Hostname != "label-a.com" || dWWW.Hostname != "www.label-a.com" || dTenantB.Hostname != "label-b.com" {
		t.Fatalf("unexpected hostnames: %s %s %s", dApex.Hostname, dWWW.Hostname, dTenantB.Hostname)
	}

	// 3. Another app (or duplicate claim) cannot hijack an already claimed hostname
	if _, err := cli.AddDomain(ctx, app2.Name, "label-a.com", "custom", "attacker", "", ""); err == nil {
		t.Fatal("expected conflict when second app claims label-a.com")
	}

	// 4. Before verification, TLS ask MUST deny (403) and verification without TXT fails (422)
	if code := checkAsk("label-a.com"); code != http.StatusForbidden {
		t.Fatalf("expected 403 from tls-ask before verification, got %d", code)
	}
	if _, err := cli.VerifyDomain(ctx, app1.Name, dApex.ID, ""); err == nil {
		t.Fatal("expected DNS verification to fail without TXT record")
	}

	// 5. Add TXT + A record -> verification succeeds -> TLS ask returns 200!
	dns.txt[dApex.ChallengeHost] = []string{dApex.ChallengeToken}
	dns.hosts["label-a.com"] = []string{"203.0.113.10"}
	verified, err := cli.VerifyDomain(ctx, app1.Name, dApex.ID, "")
	if err != nil || verified.Status != state.DomainStatusActive {
		t.Fatalf("expected active domain, got %+v err=%v", verified, err)
	}
	if code := checkAsk("label-a.com"); code != http.StatusOK {
		t.Fatalf("expected 200 from tls-ask for active domain, got %d", code)
	}
	// www was NOT verified yet, so it remains 403 independently of apex!
	if code := checkAsk("www.label-a.com"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified www, got %d", code)
	}

	// 6. Caddy rendered config includes on-demand TLS ask endpoint AND blocks /ctrl on custom domains
	cfgBytes, err := px.RenderConfig([]proxy.RouteSpec{
		{AppID: app1.ID, Hostname: "label-a.com", Kind: "custom", ReleaseID: "rel_1", UpstreamPort: 41001},
		{AppID: app1.ID, Hostname: "admin.records.example", Kind: "admin", ReleaseID: "rel_1", UpstreamPort: 41001},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(cfgBytes)
	if !strings.Contains(cfgStr, "http://127.0.0.1:2020/internal/tls-ask") {
		t.Fatalf("expected on_demand ask URL in Caddy config: %s", cfgStr)
	}
	if !strings.Contains(cfgStr, "/ctrl/*") {
		t.Fatalf("expected custom domain /ctrl block in Caddy config: %s", cfgStr)
	}

	// 7. Revoke domain -> TLS ask immediately returns 403, old claim cannot be re-verified,
	//    and reassignment requires a fresh claim with a new TXT token!
	if _, err := cli.RevokeDomain(ctx, app1.Name, dApex.ID); err != nil {
		t.Fatalf("RevokeDomain: %v", err)
	}
	if code := checkAsk("label-a.com"); code != http.StatusForbidden {
		t.Fatalf("expected 403 from tls-ask immediately after revocation, got %d", code)
	}
	if _, err := cli.VerifyDomain(ctx, app1.Name, dApex.ID, ""); err == nil {
		t.Fatal("expected revoked domain re-verify to fail")
	}
	reclaimed, err := cli.AddDomain(ctx, app2.Name, "label-a.com", "custom", "new-owner", "", "")
	if err != nil {
		t.Fatalf("expected fresh claim after revocation to succeed: %v", err)
	}
	if reclaimed.ChallengeToken == dApex.ChallengeToken {
		t.Fatal("reassignment must generate a fresh TXT challenge token")
	}
}
