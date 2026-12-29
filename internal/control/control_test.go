package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/crushthenet/aura-core/webkit"
)

func TestControlFleetIsolationStaleWritesDedupAndDetach(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	adminTok := "ctl_admin_secret"
	webSrv := webkit.New(webkit.Config{})
	NewServer(store, adminTok).RegisterRoutes(webSrv)
	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	doReq := func(method, path, tok string, body any) *http.Response {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Enroll Host A and Host B
	srvA, tokA, err := store.EnrollServer(ctx, "host-a", `{"apps":["hello"]}`)
	if err != nil {
		t.Fatal(err)
	}
	srvB, tokB, err := store.EnrollServer(ctx, "host-b", `{"apps":["records"]}`)
	if err != nil {
		t.Fatal(err)
	}
	_ = tokB

	// 2. Host A can fetch Host A's snapshot (200) and CANNOT access Host B (403)
	resp := doReq(http.MethodGet, "/v1/control/servers/"+srvA.ID+"/snapshot", tokA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for host-a own snapshot, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = doReq(http.MethodGet, "/v1/control/servers/"+srvB.ID+"/snapshot", tokA, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for host-a accessing host-b, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 3. Optimistic concurrency: stale expected_revision fails with 409 STALE_REVISION
	resp = doReq(http.MethodPut, "/v1/control/servers/"+srvA.ID+"/desired", adminTok, map[string]any{
		"expected_revision": 99,
		"snapshot_json":     `{"apps":["hello","v2"]}`,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 STALE_REVISION, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = doReq(http.MethodPut, "/v1/control/servers/"+srvA.ID+"/desired", adminTok, map[string]any{
		"expected_revision": 1,
		"snapshot_json":     `{"apps":["hello","v2"]}`,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid expected_revision, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 4. Emergency local drift blocks managed overwrite until clear_drift=true
	_ = store.RecordHeartbeat(ctx, srvA.ID, 2, "ok", 10000, 2048, "", true, "manual local hotfix")
	resp = doReq(http.MethodPut, "/v1/control/servers/"+srvA.ID+"/desired", adminTok, map[string]any{
		"expected_revision": 2,
		"snapshot_json":     `{"apps":["hello","v3"]}`,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 DRIFT_REVIEW_REQUIRED, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// 5. Reconnect twice: replaying identical event batch twice produces zero duplicates
	batch := map[string]any{
		"events": []SyncedEvent{
			{EventID: 1, Type: "deployment.succeeded", Message: "A", CreatedAt: "2026-12-28T00:00:00Z"},
			{EventID: 2, Type: "deployment.succeeded", Message: "B", CreatedAt: "2026-12-28T00:01:00Z"},
		},
	}
	resp = doReq(http.MethodPost, "/v1/control/servers/"+srvA.ID+"/events", tokA, batch)
	_ = resp.Body.Close()
	resp = doReq(http.MethodPost, "/v1/control/servers/"+srvA.ID+"/events", tokA, batch)
	_ = resp.Body.Close()

	count, err := store.CountEvents(ctx, srvA.ID)
	if err != nil || count != 2 {
		t.Fatalf("expected exactly 2 deduplicated events after double replay, got %d err=%v", count, err)
	}

	// 6. Migration planner checks target capacity
	_ = store.RecordHeartbeat(ctx, srvB.ID, 1, "ok", 500, 256, "", false, "")
	resp = doReq(http.MethodPost, "/v1/control/migrations/plan", adminTok, map[string]any{
		"app_name":           "hello",
		"source_server_id":   srvA.ID,
		"target_server_id":   srvB.ID,
		"required_disk_mb":   2000,
		"required_memory_mb": 512,
	})
	var plan struct {
		Blockers []string `json:"blockers"`
		Steps    []string `json:"steps"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&plan)
	_ = resp.Body.Close()
	if len(plan.Blockers) != 2 || len(plan.Steps) == 0 {
		t.Fatalf("expected 2 capacity blockers and migration steps, got %+v", plan)
	}

	// 7. Detach exports last approved config and revokes Host A's token immediately
	resp = doReq(http.MethodPost, "/v1/control/servers/"+srvA.ID+"/detach", adminTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on detach, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()

	resp = doReq(http.MethodGet, "/v1/control/servers/"+srvA.ID+"/snapshot", tokA, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after detach revokes token, got %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}
