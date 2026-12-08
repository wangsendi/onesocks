package service

import (
	"context"
	"strings"
	"testing"
	"time"

	"onesocks/internal/domain"
)

// A mixed provider dump: three valid entries plus lines the parser reports as
// warnings, exercising the partial-success path end to end. The first line is
// a plain proxy list entry so the document dispatches to the proxy list
// parser, which also understands the trailing socks5 link.
const importFixture = "216.127.16.2:63912:operator:secret\n" +
	"74.2.142.5:60960\n" +
	"socks5://user:pass@198.29.105.12:50622#SOCKS-entry\n" +
	"invalid-line\n" +
	"1.2.3.4:notaport:operator:secret\n"

// sameNodes compares node listings by ID and name, ignoring probe metadata.
func sameNodes(a, b domain.NodeList) bool {
	if len(a.Items) != len(b.Items) {
		return false
	}
	for i := range a.Items {
		if a.Items[i].ID != b.Items[i].ID || a.Items[i].Name != b.Items[i].Name {
			return false
		}
	}
	return true
}

func TestImportContentCreatesManualSubscription(t *testing.T) {
	m := newManager(t, t.TempDir(), &fakeFactory{}, time.Second)
	result, err := m.ImportContent(context.Background(), "provider dump", importFixture)
	if err != nil {
		t.Fatal(err)
	}
	sub := result.Subscription
	if sub.Name != "provider dump" || sub.NodeCount != 3 || len(result.Warnings) != 2 {
		t.Fatalf("import result: %+v warnings=%v", sub, result.Warnings)
	}
	if !strings.HasPrefix(sub.URL, "manual:") || sub.URL == "manual:" {
		t.Fatalf("manual URL = %q", sub.URL)
	}
	if sub.RefreshInterval != "0" || sub.Stale || sub.LastError != "" || sub.LastSuccessAt == nil {
		t.Fatalf("manual metadata: %+v", sub)
	}
	if len(m.Nodes("").Items) != 3 || len(m.Subscriptions()) != 1 {
		t.Fatalf("nodes were not published: %+v", m.Subscriptions())
	}
	for _, node := range m.Nodes("").Items {
		// Proxy list entries parse as http outbounds, the URI entry as socks.
		if !strings.HasPrefix(node.Name, "provider dump-") || (node.Protocol != "http" && node.Protocol != "socks") {
			t.Fatalf("unexpected node: %+v", node)
		}
	}
	// Duplicate names stay rejected like any other subscription.
	if _, err := m.ImportContent(context.Background(), "provider dump", importFixture); err == nil {
		t.Fatal("duplicate name accepted")
	} else {
		requireErrorCode(t, err, "conflict")
	}
	// Refreshing manual content is a no-op that explains itself.
	before := m.Nodes("")
	refreshed, err := m.Refresh(context.Background(), sub.ID)
	if err != nil || len(refreshed.Warnings) != 1 || refreshed.Warnings[0] != ManualNoRefreshWarning {
		t.Fatalf("manual refresh: %+v error=%v", refreshed, err)
	}
	if refreshed.Subscription.NodeCount != 3 || refreshed.Subscription.Stale {
		t.Fatalf("manual refresh changed the subscription: %+v", refreshed.Subscription)
	}
	if got := m.Subscriptions()[0]; got.LastError != "" || got.LastSuccessAt == nil {
		t.Fatalf("manual refresh metadata: %+v", got)
	}
	if !sameNodes(before, m.Nodes("")) {
		t.Fatal("manual refresh changed the node list")
	}
}

func TestImportContentDefaultNamingAndSchedulerSkip(t *testing.T) {
	m := newManager(t, t.TempDir(), &fakeFactory{}, time.Second)
	first, err := m.ImportContent(context.Background(), "", importFixture)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(first.Subscription.Name, defaultImportBase+"-") {
		t.Fatalf("default name %q", first.Subscription.Name)
	}
	// A second default import in the same second must not collide.
	second, err := m.ImportContent(context.Background(), "   ", importFixture)
	if err != nil {
		t.Fatalf("repeated default import: %v", err)
	}
	if second.Subscription.Name == first.Subscription.Name {
		t.Fatalf("default names collided: %q", second.Subscription.Name)
	}
	// An explicitly named import still gets a unique pseudo URL, so the second
	// conflict is the name alone.
	if !strings.HasPrefix(second.Subscription.URL, "manual:") || second.Subscription.URL == first.Subscription.URL {
		t.Fatalf("manual URLs not unique: %q vs %q", first.Subscription.URL, second.Subscription.URL)
	}
	// Manual imports never schedule: with only manual subscriptions there is
	// nothing due, and mixed sets ignore them.
	if _, scheduled := m.nextDue(time.Now()); scheduled {
		t.Fatal("manual subscription scheduled a refresh")
	}
	f := newFeed(t, document(ssNode("node", 1001)))
	createSubscription(t, m, "URL", f.server.URL)
	due, scheduled := m.nextDue(time.Now())
	if !scheduled || !due.After(time.Now().Add(55*time.Minute)) {
		t.Fatalf("scheduled = %v due = %v", scheduled, due)
	}
	// refreshDue must skip the manual subscriptions entirely: three commits so
	// far (two imports, one create) and none of them a refresh.
	m.refreshDue(time.Now())
	if len(m.Subscriptions()) != 3 || m.Status().Generation != 3 {
		t.Fatalf("refreshDue state: subs=%d generation=%d", len(m.Subscriptions()), m.Status().Generation)
	}
}

func TestBatchRefreshSurfacesManualWarnings(t *testing.T) {
	m := newManager(t, t.TempDir(), &fakeFactory{}, time.Second)
	result, err := m.ImportContent(context.Background(), "manual", importFixture)
	if err != nil {
		t.Fatal(err)
	}
	f := newFeed(t, document(ssNode("node", 1001)))
	createSubscription(t, m, "URL", f.server.URL)
	batch, err := m.RefreshSubscriptions(context.Background(), []string{result.Subscription.ID, "s_missing", " "})
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Subscriptions) != 1 || len(batch.Errors) != 0 {
		t.Fatalf("batch=%+v", batch)
	}
	if len(batch.Warnings) != 1 || batch.Warnings[0] != "manual: "+ManualNoRefreshWarning {
		t.Fatalf("batch warnings %v", batch.Warnings)
	}
}

func TestImportContentRejectsUnparseableContent(t *testing.T) {
	m := newManager(t, t.TempDir(), &fakeFactory{}, time.Second)
	for _, content := range []string{"", "   \n  ", "not a subscription at all"} {
		_, err := m.ImportContent(context.Background(), "bad", content)
		requireErrorCode(t, err, "parse_failed")
		if len(m.Subscriptions()) != 0 || len(m.Nodes("").Items) != 0 || m.Status().Generation != 0 {
			t.Fatalf("failed import changed the state: %+v", m.Subscriptions())
		}
	}
	// A conflict against an existing name surfaces before anything is written.
	createSubscription(t, m, "taken", newFeed(t, document(ssNode("node", 1001))).server.URL)
	_, err := m.ImportContent(context.Background(), "taken", importFixture)
	requireErrorCode(t, err, "conflict")
}

func TestImportContentSurvivesRestartAndDelete(t *testing.T) {
	dir := t.TempDir()
	m := newManager(t, dir, &fakeFactory{}, time.Second)
	result, err := m.ImportContent(context.Background(), "kept", importFixture)
	if err != nil {
		t.Fatal(err)
	}
	want := m.Nodes("")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	restored := newManager(t, dir, &fakeFactory{}, time.Second)
	if !sameNodes(want, restored.Nodes("")) {
		t.Fatal("restart lost the imported nodes")
	}
	subs := restored.Subscriptions()
	if len(subs) != 1 || subs[0].URL != result.Subscription.URL || subs[0].RefreshInterval != "0" {
		t.Fatalf("restored subscription: %+v", subs)
	}
	if _, err := restored.Refresh(context.Background(), subs[0].ID); err != nil {
		t.Fatalf("restored manual refresh: %v", err)
	}
	if err := restored.Delete(context.Background(), subs[0].ID); err != nil {
		t.Fatalf("manual delete: %v", err)
	}
	if len(restored.Subscriptions()) != 0 || len(restored.Nodes("").Items) != 0 {
		t.Fatal("manual subscription or nodes survived delete")
	}
}
