package accounts

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nookarin/waystation/internal/store"
)

func init() {
	// Keep tests fast; production defaults are exercised by TestDefaultParams.
	argonMemory, argonTime = 8*1024, 1
}

func newSvc(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := NewService(st.DB, st)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

func TestPasswordHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("not argon2id PHC: %s", h)
	}
	if ok, _ := VerifyPassword("correct horse battery", h); !ok {
		t.Fatal("good password rejected")
	}
	if ok, _ := VerifyPassword("wrong horse battery", h); ok {
		t.Fatal("bad password accepted")
	}
	h2, _ := HashPassword("correct horse battery")
	if h == h2 {
		t.Fatal("salts must differ")
	}
}

func TestVerifyRejectsHostileParams(t *testing.T) {
	for _, h := range []string{
		"", "plain", "$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=999,p=1$c2FsdA$aGFzaA", "$bcrypt$v=19$m=1,t=1,p=1$a$b",
	} {
		if ok, err := VerifyPassword("x", h); ok || err == nil {
			t.Errorf("hash %q: ok=%v err=%v, want rejection", h, ok, err)
		}
	}
}

func TestDefaultParams(t *testing.T) {
	m, tt := argonMemory, argonTime
	argonMemory, argonTime = 64*1024, 3
	defer func() { argonMemory, argonTime = m, tt }()
	h, _ := HashPassword("a perfectly fine passphrase")
	if !strings.Contains(h, "m=65536,t=3,p=2") {
		t.Fatalf("unexpected default params: %s", h)
	}
}

func TestPasswordPolicy(t *testing.T) {
	if CheckPasswordPolicy("bob", "short") == nil {
		t.Error("short password accepted")
	}
	if CheckPasswordPolicy("bob", strings.Repeat("a", MaxPasswordLen+1)) == nil {
		t.Error("overlong password accepted")
	}
	if CheckPasswordPolicy("bob", strings.Repeat("a", 128)) != nil {
		t.Error("128-char password must be allowed (ACC-3)")
	}
	if CheckPasswordPolicy("longusername", "LongUsername") == nil {
		t.Error("password equal to username accepted")
	}
}

func TestSetupOnlyOnce(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	if need, _ := svc.NeedsSetup(ctx); !need {
		t.Fatal("fresh DB must need setup")
	}
	u, err := svc.Setup(ctx, "Admin", "a long admin password")
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != RoleAdmin || u.Username != "admin" {
		t.Fatalf("unexpected admin: %+v", u)
	}
	if _, err := svc.Setup(ctx, "other", "another long password"); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: %v, want ErrSetupDone", err)
	}
	if need, _ := svc.NeedsSetup(ctx); need {
		t.Fatal("setup must be complete")
	}
}

func TestSetupRaceHasOneWinner(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := svc.Setup(ctx, "admin"+string(rune('a'+i)), "a long admin password")
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d setups succeeded, want exactly 1", wins)
	}
}

func TestRegistrationModes(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	admin, _ := svc.Setup(ctx, "admin", "a long admin password")

	// default: invite-only
	if mode, _ := svc.RegistrationMode(ctx); mode != RegInviteOnly {
		t.Fatalf("default mode %q", mode)
	}
	if _, err := svc.Register(ctx, "alice", "alice long password", ""); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("no invite: %v", err)
	}
	if _, err := svc.Register(ctx, "alice", "alice long password", "bogus"); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("bogus invite: %v", err)
	}
	code, _, err := svc.CreateInvite(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	u, err := svc.Register(ctx, "alice", "alice long password", code)
	if err != nil || u.Role != RoleUser {
		t.Fatalf("register with invite: %v %+v", err, u)
	}
	if _, err := svc.Register(ctx, "bob", "bob long password", code); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("invite reuse: %v", err)
	}

	// a failed registration must not burn the invite
	code2, _, _ := svc.CreateInvite(ctx, admin.ID)
	if _, err := svc.Register(ctx, "alice", "another long password", code2); !errors.Is(err, ErrUsernameTaken) {
		t.Fatalf("dup username: %v", err)
	}
	if _, err := svc.Register(ctx, "carol", "carol long password", code2); err != nil {
		t.Fatalf("invite should survive a failed attempt: %v", err)
	}

	// expired invite
	code3, _, _ := svc.CreateInvite(ctx, admin.ID)
	svc.SetClock(func() time.Time { return time.Now().Add(InviteTTL + time.Hour) })
	if _, err := svc.Register(ctx, "dave", "dave long password", code3); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expired invite: %v", err)
	}
	svc.SetClock(time.Now)

	// open
	svc.SetRegistrationMode(ctx, RegOpen)
	if _, err := svc.Register(ctx, "erin", "erin long password", ""); err != nil {
		t.Fatalf("open registration: %v", err)
	}
	// closed
	svc.SetRegistrationMode(ctx, RegClosed)
	if _, err := svc.Register(ctx, "frank", "frank long password", ""); !errors.Is(err, ErrRegistrationClosed) {
		t.Fatalf("closed registration: %v", err)
	}
	if err := svc.SetRegistrationMode(ctx, "anything"); err == nil {
		t.Fatal("bogus mode accepted")
	}
}

func TestRegisterBeforeSetupIsRefused(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	svc.SetRegistrationMode(ctx, RegOpen)
	if _, err := svc.Register(ctx, "mallory", "mallory long password", ""); !errors.Is(err, ErrRegistrationClosed) {
		t.Fatalf("pre-setup registration must not create an account (would become de-facto first user): %v", err)
	}
}

func TestAuthenticateAndLockout(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	svc.Setup(ctx, "admin", "a long admin password")

	if _, err := svc.Authenticate(ctx, "10.0.0.1", "admin", "a long admin password"); err != nil {
		t.Fatalf("good login: %v", err)
	}
	if _, err := svc.Authenticate(ctx, "10.0.0.1", "nobody", "whatever whatever"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := svc.Authenticate(ctx, "10.0.0.1", "admin", "wrong password!!"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// locked out, even with the right password
	if _, err := svc.Authenticate(ctx, "10.0.0.1", "admin", "a long admin password"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("lockout: %v", err)
	}
	// lockout expires
	svc.SetClock(func() time.Time { return time.Now().Add(16 * time.Minute) })
	if _, err := svc.Authenticate(ctx, "10.0.0.1", "admin", "a long admin password"); err != nil {
		t.Fatalf("after lockout window: %v", err)
	}
}

func TestSessionLifecycle(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	admin, _ := svc.Setup(ctx, "admin", "a long admin password")

	tok, sess, err := svc.CreateSession(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) < 40 || sess.CSRF == "" {
		t.Fatalf("weak token/csrf: %q %q", tok, sess.CSRF)
	}
	got, u, err := svc.LookupSession(ctx, tok)
	if err != nil || u.ID != admin.ID || got.CSRF != sess.CSRF {
		t.Fatalf("lookup: %v %+v", err, u)
	}
	// DB must not hold the raw token
	var n int
	svc.db.QueryRow(`SELECT COUNT(*) FROM sessions WHERE token_hash = ?`, tok).Scan(&n)
	if n != 0 {
		t.Fatal("raw session token stored in DB")
	}
	if _, _, err := svc.LookupSession(ctx, tok+"x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("forged token: %v", err)
	}
	svc.DeleteSession(ctx, tok)
	if _, _, err := svc.LookupSession(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after logout: %v", err)
	}
	tok2, _, _ := svc.CreateSession(ctx, admin.ID)
	svc.SetClock(func() time.Time { return time.Now().Add(SessionTTL + time.Minute) })
	if _, _, err := svc.LookupSession(ctx, tok2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session: %v", err)
	}
}

func TestAdminPasswordReset(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	admin, _ := svc.Setup(ctx, "admin", "a long admin password")
	svc.SetRegistrationMode(ctx, RegOpen)
	u, _ := svc.Register(ctx, "alice", "alice old password", "")
	tok, _, _ := svc.CreateSession(ctx, u.ID)

	if err := svc.ResetPassword(ctx, u.ID, "short"); err == nil {
		t.Fatal("weak reset password accepted")
	}
	if err := svc.ResetPassword(ctx, u.ID, "alice brand new password"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.LookupSession(ctx, tok); !errors.Is(err, ErrNotFound) {
		t.Fatal("old sessions must die on reset")
	}
	if _, err := svc.Authenticate(ctx, "10.0.0.1", "alice", "alice old password"); err == nil {
		t.Fatal("old password still works")
	}
	if _, err := svc.Authenticate(ctx, "10.0.0.1", "alice", "alice brand new password"); err != nil {
		t.Fatalf("new password: %v", err)
	}
	_ = admin
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(3, time.Minute)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("event %d blocked", i)
		}
	}
	if l.Allow("k") {
		t.Fatal("4th event allowed")
	}
	if !l.Allow("other") {
		t.Fatal("keys must be independent")
	}
	now = now.Add(61 * time.Second)
	if !l.Allow("k") {
		t.Fatal("window did not slide")
	}
}

func TestUsernameValidation(t *testing.T) {
	for _, bad := range []string{"", "ab", "has space", "../etc", strings.Repeat("a", 33), "-lead", "ünï"} {
		if _, err := NormalizeUsername(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if n, err := NormalizeUsername("  Alice.B-1_x "); err != nil || n != "alice.b-1_x" {
		t.Errorf("got %q %v", n, err)
	}
}

// A stranger hammering "admin" from one address must not lock the admin out
// when they log in from another address.
func TestLockoutIsPerClientAddress(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	svc.Setup(ctx, "admin", "a long admin password")
	for i := 0; i < 5; i++ {
		svc.Authenticate(ctx, "10.0.0.66", "admin", "wrong password!!")
	}
	if _, err := svc.Authenticate(ctx, "10.0.0.66", "admin", "a long admin password"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("attacker address should be locked: %v", err)
	}
	if _, err := svc.Authenticate(ctx, "10.0.0.2", "admin", "a long admin password"); err != nil {
		t.Fatalf("admin from another address must still log in: %v", err)
	}
}
