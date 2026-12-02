// Copyright 2012 The Gorilla Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package sessions

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	"github.com/gorilla/securecookie"
)

// Test for GH-8 for CookieStore
func TestGH8CookieStore(t *testing.T) {
	originalPath := "/"
	store := NewCookieStore()
	store.Options.Path = originalPath
	req, err := http.NewRequest("GET", "http://www.example.com", nil)
	if err != nil {
		t.Fatal("failed to create request", err)
	}

	session, err := store.New(req, "hello")
	if err != nil {
		t.Fatal("failed to create session", err)
	}

	store.Options.Path = "/foo"
	if session.Options.Path != originalPath {
		t.Fatalf("bad session path: got %q, want %q", session.Options.Path, originalPath)
	}
}

// Test for GH-8 for FilesystemStore
func TestGH8FilesystemStore(t *testing.T) {
	originalPath := "/"
	store := NewFilesystemStore("")
	store.Options.Path = originalPath
	req, err := http.NewRequest("GET", "http://www.example.com", nil)
	if err != nil {
		t.Fatal("failed to create request", err)
	}

	session, err := store.New(req, "hello")
	if err != nil {
		t.Fatal("failed to create session", err)
	}

	store.Options.Path = "/foo"
	if session.Options.Path != originalPath {
		t.Fatalf("bad session path: got %q, want %q", session.Options.Path, originalPath)
	}
}

// Test for GH-2.
func TestGH2MaxLength(t *testing.T) {
	store := NewFilesystemStore("", []byte("some key"))
	req, err := http.NewRequest("GET", "http://www.example.com", nil)
	if err != nil {
		t.Fatal("failed to create request", err)
	}
	w := httptest.NewRecorder()

	session, err := store.New(req, "my session")
	if err != nil {
		t.Fatal("failed to create session", err)
	}

	session.Values["big"] = make([]byte, base64.StdEncoding.DecodedLen(4096*2))
	err = session.Save(req, w)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}

	store.MaxLength(4096 * 3) // A bit more than the value size to account for encoding overhead.
	err = session.Save(req, w)
	if err != nil {
		t.Fatal("failed to Save:", err)
	}
}

// Test delete filesystem store with max-age: -1
func TestGH8FilesystemStoreDelete(t *testing.T) {
	store := NewFilesystemStore("", []byte("some key"))
	req, err := http.NewRequest("GET", "http://www.example.com", nil)
	if err != nil {
		t.Fatal("failed to create request", err)
	}
	w := httptest.NewRecorder()

	session, err := store.New(req, "hello")
	if err != nil {
		t.Fatal("failed to create session", err)
	}

	err = session.Save(req, w)
	if err != nil {
		t.Fatal("failed to save session", err)
	}

	session.Options.MaxAge = -1
	err = session.Save(req, w)
	if err != nil {
		t.Fatal("failed to delete session", err)
	}
}

// Test delete filesystem store with max-age: 0
func TestGH8FilesystemStoreDelete2(t *testing.T) {
	store := NewFilesystemStore("", []byte("some key"))
	req, err := http.NewRequest("GET", "http://www.example.com", nil)
	if err != nil {
		t.Fatal("failed to create request", err)
	}
	w := httptest.NewRecorder()

	session, err := store.New(req, "hello")
	if err != nil {
		t.Fatal("failed to create session", err)
	}

	err = session.Save(req, w)
	if err != nil {
		t.Fatal("failed to save session", err)
	}

	session.Options.MaxAge = 0
	err = session.Save(req, w)
	if err != nil {
		t.Fatal("failed to delete session", err)
	}
}

// diskSessionEnvelope is the generation envelope persisted by FilesystemStore
// since the merge-on-save format was introduced. It mirrors the internal
// sessionFile type so tests can inspect the generation without depending on
// the internal type name.
type diskSessionEnvelope struct {
	Generation uint64
	Values     map[interface{}]interface{}
}

// readDiskSession reads a session file from disk and returns its generation
// and decoded values. It accepts both the generation envelope and the legacy
// bare values map, which is reported as generation zero.
func readDiskSession(t *testing.T, dir, id, name string, codecs []securecookie.Codec) (uint64, map[interface{}]interface{}) {
	t.Helper()

	filename := sessionFilePrefix + id
	data, err := os.ReadFile(filepath.Join(dir, filename))
	if err != nil {
		t.Fatalf("read session file %q: %v", filename, err)
	}

	var envelope diskSessionEnvelope
	if err := securecookie.DecodeMulti(name, string(data), &envelope, codecs...); err == nil {
		return envelope.Generation, envelope.Values
	}

	var values map[interface{}]interface{}
	if err := securecookie.DecodeMulti(name, string(data), &values, codecs...); err != nil {
		t.Fatalf("decode session file %q: %v", filename, err)
	}
	return 0, values
}

// sharedSessionCookie encodes the raw session ID the same way FilesystemStore
// encodes it in the response cookie.
func sharedSessionCookie(t *testing.T, store *FilesystemStore, id, name string) *http.Cookie {
	t.Helper()
	encoded, err := securecookie.EncodeMulti(name, id, store.Codecs...)
	if err != nil {
		t.Fatalf("encode session id cookie: %v", err)
	}
	return &http.Cookie{Name: name, Value: encoded}
}

// newSharedSession loads a session identified by the given cookie, simulating a
// fresh request that continues the same server-side session archive.
func newSharedSession(t *testing.T, store *FilesystemStore, cookie *http.Cookie, name string) *Session {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.AddCookie(cookie)
	session, err := store.New(req, name)
	if err != nil {
		t.Fatalf("store.New for shared session: %v", err)
	}
	if session.IsNew {
		t.Fatal("shared session was not loaded from the session file")
	}
	return session
}

// saveSharedSession saves a session through a fresh request/recorder pair.
func saveSharedSession(t *testing.T, session *Session) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	recorder := httptest.NewRecorder()
	if err := session.Save(req, recorder); err != nil {
		t.Fatalf("session.Save: %v", err)
	}
}

// assertCrossSaveState checks the merge invariants shared by the interleaved
// cross-save cases: the untouched baseline field survives, the deleted address
// and consumed flash stay gone, and the added phone is present.
func assertCrossSaveState(t *testing.T, values map[interface{}]interface{}) {
	t.Helper()
	if got := values["user"]; got != "alice" {
		t.Errorf("user = %v, want alice", got)
	}
	if got, ok := values["address"]; ok {
		t.Errorf("deleted address resurrected: %v", got)
	}
	if got := values["phone"]; got != "138-0000-0000" {
		t.Errorf("phone = %v, want 138-0000-0000", got)
	}
	if got, ok := values[flashesKey]; ok {
		t.Errorf("consumed flash resurrected: %#v", got)
	}
}

// TestFilesystemStoreCrossSave covers the lost-update race on the filesystem
// store. Two requests load the same session archive before either saves: one
// consumes a flash and deletes a temporary shipping address, the other adds a
// phone number. Whichever save lands first, the merge-on-save implementation
// must keep the deletion (including the consumed flash) and the added phone,
// and the file generation must advance exactly once per save. A concurrent
// phase exercises many writers touching disjoint keys at once.
func TestFilesystemStoreCrossSave(t *testing.T) {
	const sessionName = "cross-save"
	key := []byte("cross-save-secret-key-0123456789")

	t.Run("interleaved", func(t *testing.T) {
		orders := []struct {
			name        string
			deleteFirst bool
		}{
			{name: "delete-then-add", deleteFirst: true},
			{name: "add-then-delete", deleteFirst: false},
		}

		for _, order := range orders {
			t.Run(order.name, func(t *testing.T) {
				dir := t.TempDir()
				store := NewFilesystemStore(dir, key)

				seedReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				seed, err := store.New(seedReq, sessionName)
				if err != nil {
					t.Fatalf("seed New: %v", err)
				}
				seed.Values["user"] = "alice"
				seed.Values["address"] = "temporary-shipping-address"
				seed.Values[flashesKey] = []interface{}{"order-created"}
				seedRecorder := httptest.NewRecorder()
				if err := seed.Save(seedReq, seedRecorder); err != nil {
					t.Fatalf("seed Save: %v", err)
				}
				cookies := seedRecorder.Result().Cookies()
				if len(cookies) != 1 {
					t.Fatalf("want 1 session cookie, got %d", len(cookies))
				}
				id := seed.ID
				cookie := cookies[0]

				// Both requests hold a stale full copy of the same baseline.
				deleteSession := newSharedSession(t, store, cookie, sessionName)
				addSession := newSharedSession(t, store, cookie, sessionName)

				// Request A consumes the flash and removes the temporary address.
				flashes := deleteSession.Flashes()
				if len(flashes) != 1 || flashes[0] != "order-created" {
					t.Fatalf("unexpected flashes: %#v", flashes)
				}
				delete(deleteSession.Values, "address")

				// Request B adds a phone number.
				addSession.Values["phone"] = "138-0000-0000"

				if order.deleteFirst {
					saveSharedSession(t, deleteSession)
					saveSharedSession(t, addSession)
				} else {
					saveSharedSession(t, addSession)
					saveSharedSession(t, deleteSession)
				}

				// A fresh request reads the merged result through the store.
				latest := newSharedSession(t, store, cookie, sessionName)
				assertCrossSaveState(t, latest.Values)

				// The persisted archive carries the merged state and a generation
				// incremented for the seed and both cross saves.
				generation, values := readDiskSession(t, dir, id, sessionName, store.Codecs)
				if generation != 3 {
					t.Errorf("generation = %d, want 3 (seed + two saves)", generation)
				}
				assertCrossSaveState(t, values)
			})
		}
	})

	t.Run("concurrent", func(t *testing.T) {
		const writers = 32
		dir := t.TempDir()
		store := NewFilesystemStore(dir, key)

		seedReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		seed, err := store.New(seedReq, sessionName)
		if err != nil {
			t.Fatalf("seed New: %v", err)
		}
		seed.Values["user"] = "concurrent-user"
		for i := 0; i < writers; i++ {
			seed.Values[fmt.Sprintf("address-%02d", i)] = fmt.Sprintf("temp-address-%02d", i)
		}
		seedRecorder := httptest.NewRecorder()
		if err := seed.Save(seedReq, seedRecorder); err != nil {
			t.Fatalf("seed Save: %v", err)
		}
		cookies := seedRecorder.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("want 1 session cookie, got %d", len(cookies))
		}
		cookie := cookies[0]
		id := seed.ID

		var wg sync.WaitGroup
		errCh := make(chan error, writers)
		for i := 0; i < writers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				req.AddCookie(cookie)
				session, err := store.New(req, sessionName)
				if err != nil {
					errCh <- fmt.Errorf("writer %d New: %w", i, err)
					return
				}
				delete(session.Values, fmt.Sprintf("address-%02d", i))
				session.Values[fmt.Sprintf("phone-%02d", i)] = fmt.Sprintf("138%08d", i)
				recorder := httptest.NewRecorder()
				if err := session.Save(req, recorder); err != nil {
					errCh <- fmt.Errorf("writer %d Save: %w", i, err)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}

		generation, values := readDiskSession(t, dir, id, sessionName, store.Codecs)
		if generation != uint64(1+writers) {
			t.Errorf("generation = %d, want %d", generation, 1+writers)
		}
		if got := values["user"]; got != "concurrent-user" {
			t.Errorf("user = %v, want concurrent-user", got)
		}
		for i := 0; i < writers; i++ {
			addressKey := fmt.Sprintf("address-%02d", i)
			if _, ok := values[addressKey]; ok {
				t.Errorf("deleted %s resurrected", addressKey)
			}
			phoneKey := fmt.Sprintf("phone-%02d", i)
			wantPhone := fmt.Sprintf("138%08d", i)
			if got := values[phoneKey]; got != wantPhone {
				t.Errorf("%s = %v, want %q", phoneKey, got, wantPhone)
			}
		}
	})
}

// TestFilesystemStoreLegacyFormatUpgrade verifies compatibility with session
// files written by older versions as a bare encoded values map. The legacy map
// must still be read and exposed to the session, be treated as generation
// zero, and the next save must rewrite it as a generation-one envelope while
// preserving existing keys and applying the request's changes.
func TestFilesystemStoreLegacyFormatUpgrade(t *testing.T) {
	const sessionName = "legacy-upgrade"
	const sessionID = "legacy-session-id-0123456789"
	key := []byte("legacy-upgrade-secret-key-0123456789")

	dir := t.TempDir()
	store := NewFilesystemStore(dir, key)
	filename := filepath.Join(dir, sessionFilePrefix+sessionID)

	legacyValues := map[interface{}]interface{}{
		"user":    "legacy-user",
		"address": "legacy-temp-address",
		"visits":  7,
	}
	legacyEncoded, err := securecookie.EncodeMulti(sessionName, legacyValues, store.Codecs...)
	if err != nil {
		t.Fatalf("encode legacy file: %v", err)
	}
	if err := os.WriteFile(filename, []byte(legacyEncoded), 0o600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	cookie := sharedSessionCookie(t, store, sessionID, sessionName)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.AddCookie(cookie)

	session, err := store.New(req, sessionName)
	if err != nil {
		t.Fatalf("load legacy session: %v", err)
	}
	if session.IsNew {
		t.Fatal("legacy session should be loaded as existing")
	}
	if got := session.Values["user"]; got != "legacy-user" {
		t.Errorf("user = %v, want legacy-user", got)
	}
	if got := session.Values["address"]; got != "legacy-temp-address" {
		t.Errorf("address = %v, want legacy-temp-address", got)
	}
	if got := session.Values["visits"]; !reflect.DeepEqual(got, 7) {
		t.Errorf("visits = %#v, want 7", got)
	}

	// Loading must not rewrite the legacy file into the envelope format.
	if data, err := os.ReadFile(filename); err != nil {
		t.Fatalf("re-read legacy file: %v", err)
	} else {
		var envelope diskSessionEnvelope
		if err := securecookie.DecodeMulti(sessionName, string(data), &envelope, store.Codecs...); err == nil {
			t.Fatal("legacy bare map was rewritten as an envelope while loading")
		}
	}

	// A normal request updates the session: add a phone and drop the temporary
	// address. The save upgrades the file to the generation envelope.
	session.Values["phone"] = "139-0000-0000"
	delete(session.Values, "address")
	recorder := httptest.NewRecorder()
	if err := session.Save(req, recorder); err != nil {
		t.Fatalf("save upgraded session: %v", err)
	}

	generation, values := readDiskSession(t, dir, sessionID, sessionName, store.Codecs)
	if generation != 1 {
		t.Errorf("upgraded generation = %d, want 1 (legacy file is generation 0)", generation)
	}
	for key, want := range map[interface{}]interface{}{
		"user":   "legacy-user",
		"visits": 7,
		"phone":  "139-0000-0000",
	} {
		if got := values[key]; !reflect.DeepEqual(got, want) {
			t.Errorf("key %v = %#v, want %#v", key, got, want)
		}
	}
	if got, ok := values["address"]; ok {
		t.Errorf("deleted legacy address survived upgrade: %v", got)
	}

	// The upgraded envelope must load through the regular path and round-trip.
	upgradedCookies := recorder.Result().Cookies()
	if len(upgradedCookies) != 1 {
		t.Fatalf("want 1 cookie after upgrade save, got %d", len(upgradedCookies))
	}
	upgraded := newSharedSession(t, store, upgradedCookies[0], sessionName)
	if got := upgraded.Values["phone"]; got != "139-0000-0000" {
		t.Errorf("reloaded phone = %v", got)
	}
	if _, ok := upgraded.Values["address"]; ok {
		t.Errorf("reloaded session still contains deleted address")
	}
	if got := upgraded.Values["user"]; got != "legacy-user" {
		t.Errorf("reloaded user = %v", got)
	}
}
