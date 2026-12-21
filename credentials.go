package main

import (
	"errors"
	"net/http"
	"slices"
	"time"
	"unicode"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/creds"
	"gitlab.gutocarvalho.net/open/base/goweb/seal"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// Settings → Credentials: the sources' API keys. The panel seals what is typed with the
// worker's public key and stores only that; it cannot read a credential back, and the
// page never shows one. Administrators save, test and delete; everyone sees the state.

// credentialStore is what this page needs from the store.
type credentialStore interface {
	Credentials(services []string) ([]store.Credential, error)
	SaveCredential(service, sealed, by string, at time.Time) error
	DeleteCredential(service string) error
	Meta(key string) (string, error)
	EnqueueWith(kind, key, payload, by string, runAt, now time.Time) error
}

type credentialsPage struct {
	Creds     []store.Credential
	CanEdit   bool
	WorkerKey bool // the worker published its public key (else nothing can be saved)
	Pending   bool
	Msg       string
	ErrKey    string
}

func (s *server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	s.renderCredentials(w, r, http.StatusOK, r.URL.Query().Get("done"), "")
}

func (s *server) renderCredentials(w http.ResponseWriter, r *http.Request, status int, msg, errKey string) {
	p := s.newPage(w, r)
	p.Nav = "settings"
	d := credentialsPage{CanEdit: s.user(r).Level >= auth.Admin, ErrKey: errKey}
	var err error
	if d.Creds, err = s.creds.Credentials(watch.CredentialServices); err != nil {
		s.fail(w, r, "credentials", err)
		return
	}
	pub, err := s.creds.Meta("worker_pubkey")
	if err != nil {
		s.fail(w, r, "credentials", err)
		return
	}
	d.WorkerKey = pub != ""
	if d.Pending, err = s.sched.Pending(); err != nil {
		s.fail(w, r, "jobs", err)
		return
	}
	if d.Pending {
		p.Refresh = 5
	}
	if _, ok := p.T["done_"+msg]; ok {
		d.Msg = msg
	}
	p.Data = d
	s.render(w, status, "credentials.html", p)
}

// credentialOK: an API key or token is 8-256 visible characters, no spaces.
func credentialOK(v string) bool {
	if len(v) < 8 || len(v) > 256 {
		return false
	}
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

// handleCredentialSave seals and stores a credential, then queues its test (administrators).
func (s *server) handleCredentialSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	svc, op := r.PostFormValue("service"), r.PostFormValue("op")
	if !slices.Contains(watch.CredentialServices, svc) {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	u, now := s.user(r), s.now().UTC()
	switch op {
	case "save":
		value := r.PostFormValue("value")
		if !credentialOK(value) {
			s.renderCredentials(w, r, http.StatusUnprocessableEntity, "", "e_credential")
			return
		}
		pub, err := s.creds.Meta("worker_pubkey")
		if err != nil || pub == "" {
			s.renderCredentials(w, r, http.StatusConflict, "", "e_no_worker_key")
			return
		}
		sealed, err := seal.SealBound(pub, value, creds.Binding(svc))
		if err != nil {
			s.fail(w, r, "seal", err)
			return
		}
		if err := s.creds.SaveCredential(svc, sealed, u.Name, now); err != nil {
			s.fail(w, r, "credential save", err)
			return
		}
		s.queueTest(svc, u.Name, now)
		http.Redirect(w, r, "/settings/credentials?done=cred_saved", http.StatusSeeOther)
	case "test":
		s.queueTest(svc, u.Name, now)
		http.Redirect(w, r, "/settings/credentials?done=cred_testing", http.StatusSeeOther)
	case "delete":
		if err := s.creds.DeleteCredential(svc); err != nil {
			s.fail(w, r, "credential delete", err)
			return
		}
		http.Redirect(w, r, "/settings/credentials?done=cred_deleted", http.StatusSeeOther)
	default:
		s.renderError(w, r, http.StatusBadRequest)
	}
}

func (s *server) queueTest(svc, by string, now time.Time) {
	if err := s.creds.EnqueueWith("test_credential", "test@"+svc, svc, by, now, now); err != nil && !errors.Is(err, store.ErrQueued) {
		s.logf("queue credential test: %v", err)
	}
}
