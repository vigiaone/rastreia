package main

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/seal"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
)

// Settings → Notifications: the channels alerts, summaries and failure notices go to.
// The form of each kind is built from its declared fields (watch.Kinds); secrets are
// sealed for the worker and never shown back. Administrators change channels; everyone
// signed in sees them and the latest deliveries.

// channelStore is what these pages need from the store.
type channelStore interface {
	Channels() ([]store.Channel, error)
	Channel(id int64) (store.Channel, error)
	CreateChannel(c store.Channel, by string, at time.Time) (int64, error)
	UpdateChannel(c store.Channel, by string, at time.Time) error
	SetChannelEnabled(id int64, on bool, by string, at time.Time) error
	DeleteChannel(id int64) error
	Deliveries(limit int) ([]store.Delivery, error)
}

type channelView struct {
	store.Channel
	KindLabel string
	Fields    []fieldView
}

type fieldView struct {
	watch.Field
	Value  string
	Saved  bool // a secret is stored
	ErrKey string
}

type notificationsPage struct {
	Channels   []channelView
	Kinds      []watch.Kind
	Deliveries []store.Delivery
	CanEdit    bool
	WorkerKey  bool
	Pending    bool
	Msg        string
	ErrKey     string
	NoAlerts   bool // channels exist but none receives alerts
}

type channelFormPage struct {
	Kind     watch.Kind
	ID       int64
	Name     string
	Enabled  bool
	Receives []string
	Fields   []fieldView
	ErrKey   string
	Receive  []string // the choices
}

func (s *server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "settings"
	d := notificationsPage{Kinds: watch.Kinds, CanEdit: s.user(r).Level >= auth.Admin}
	chans, err := s.chans.Channels()
	if err != nil {
		s.fail(w, r, "channels", err)
		return
	}
	alerts := 0
	for _, c := range chans {
		d.Channels = append(d.Channels, s.viewOf(c))
		if c.Enabled && c.Gets("alerts") {
			alerts++
		}
	}
	d.NoAlerts = len(chans) > 0 && alerts == 0
	if d.Deliveries, err = s.chans.Deliveries(20); err != nil {
		s.fail(w, r, "deliveries", err)
		return
	}
	pub, err := s.creds.Meta("worker_pubkey")
	if err != nil {
		s.fail(w, r, "worker key", err)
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
	if msg := r.URL.Query().Get("done"); p.T["done_"+msg] != "" {
		d.Msg = msg
	}
	p.Data = d
	s.render(w, http.StatusOK, "notifications.html", p)
}

func (s *server) viewOf(c store.Channel) channelView {
	v := channelView{Channel: c, KindLabel: c.Kind}
	if k, ok := watch.KindByName(c.Kind); ok {
		v.KindLabel = k.Label
		for _, f := range k.Fields {
			fv := fieldView{Field: f, Value: c.Settings[f.Key]}
			if f.Type == watch.FSecret {
				fv.Value, fv.Saved = "", c.Sealed[f.Key] != ""
			}
			v.Fields = append(v.Fields, fv)
		}
	}
	return v
}

// handleChannelForm: ?kind= a new channel, ?id= edit one.
func (s *server) handleChannelForm(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if id, err := strconv.ParseInt(q.Get("id"), 10, 64); err == nil {
		c, err := s.chans.Channel(id)
		if err != nil {
			s.renderError(w, r, http.StatusNotFound)
			return
		}
		k, ok := watch.KindByName(c.Kind)
		if !ok {
			s.renderError(w, r, http.StatusNotFound)
			return
		}
		cv := s.viewOf(c)
		s.renderChannelForm(w, r, http.StatusOK, channelFormPage{Kind: k, ID: c.ID, Name: c.Name, Enabled: c.Enabled,
			Receives: c.Receives, Fields: cv.Fields})
		return
	}
	k, ok := watch.KindByName(q.Get("kind"))
	if !ok {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	var fields []fieldView
	for _, f := range k.Fields {
		fields = append(fields, fieldView{Field: f, Value: f.Default})
	}
	s.renderChannelForm(w, r, http.StatusOK, channelFormPage{Kind: k, Name: k.Label, Enabled: true,
		Receives: []string{"alerts", "summary"}, Fields: fields})
}

func (s *server) renderChannelForm(w http.ResponseWriter, r *http.Request, status int, d channelFormPage) {
	p := s.newPage(w, r)
	p.Nav = "settings"
	d.Receive = store.Receives
	p.Data = d
	s.render(w, status, "channel_form.html", p)
}

// handleChannelSave creates or changes a channel (administrators). Secret fields left
// empty keep what is stored; filled ones are sealed for the worker.
func (s *server) handleChannelSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	var old store.Channel
	id, _ := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	kindName := r.PostFormValue("kind")
	if id > 0 {
		var err error
		if old, err = s.chans.Channel(id); err != nil {
			s.renderError(w, r, http.StatusNotFound)
			return
		}
		kindName = old.Kind // the kind of a channel does not change
	}
	kind, ok := watch.KindByName(kindName)
	if !ok {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	values := map[string]string{}
	for _, f := range kind.Fields {
		values[f.Key] = r.PostFormValue("f_" + f.Key)
	}
	keep := map[string]bool{}
	for k, v := range old.Sealed {
		keep[k] = v != ""
	}
	clean, errs := kind.Check(values, keep)
	// a kept secret is bound to the destination it was saved for: if that changed, it must
	// be typed again (else the panel could send a stored secret somewhere else)
	for _, f := range kind.Fields {
		if f.Type == watch.FSecret && keep[f.Key] && strings.TrimSpace(values[f.Key]) == "" &&
			kind.Binding(f.Key, clean) != kind.Binding(f.Key, old.Settings) {
			errs = append(errs, watch.FieldError{Key: f.Key, Msg: "e_reenter"})
		}
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	receives := r.PostForm["receives"]
	formErr := ""
	switch {
	case utf8.RuneCountInString(name) == 0 || utf8.RuneCountInString(name) > 60 || !printable(name):
		formErr = "e_channel_name"
	case slices.ContainsFunc(receives, func(x string) bool { return !slices.Contains(store.Receives, x) }):
		formErr = "e_channel_receives"
	}
	if len(errs) > 0 || formErr != "" {
		d := channelFormPage{Kind: kind, ID: id, Name: name, Enabled: r.PostFormValue("enabled") == "1", Receives: receives, ErrKey: formErr}
		for _, f := range kind.Fields {
			fv := fieldView{Field: f, Value: values[f.Key], Saved: keep[f.Key]}
			if f.Type == watch.FSecret {
				fv.Value = "" // never echo a secret back
			}
			for _, e := range errs {
				if e.Key == f.Key {
					fv.ErrKey = e.Msg
				}
			}
			d.Fields = append(d.Fields, fv)
		}
		if formErr == "" {
			d.ErrKey = "e_fix_fields"
		}
		s.renderChannelForm(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	c := store.Channel{ID: id, Kind: kind.Name, Name: name, Enabled: r.PostFormValue("enabled") == "1",
		Settings: map[string]string{}, Sealed: map[string]string{}, Receives: receives}
	var pub string
	for _, f := range kind.Fields {
		v, ok := clean[f.Key]
		if !ok {
			continue
		}
		if f.Type != watch.FSecret {
			c.Settings[f.Key] = v
			continue
		}
		if pub == "" {
			var err error
			if pub, err = s.creds.Meta("worker_pubkey"); err != nil || pub == "" {
				s.renderChannelForm(w, r, http.StatusConflict, channelFormPage{Kind: kind, ID: id, Name: name, Enabled: c.Enabled,
					Receives: receives, Fields: s.viewOf(store.Channel{Kind: kind.Name, Settings: c.Settings, Sealed: old.Sealed}).Fields,
					ErrKey: "e_no_worker_key"})
				return
			}
		}
		sealed, err := seal.SealBound(pub, v, kind.Binding(f.Key, clean))
		if err != nil {
			s.fail(w, r, "seal", err)
			return
		}
		c.Sealed[f.Key] = sealed
	}
	u, now := s.user(r), s.now().UTC()
	var err error
	msg := "ch_saved"
	if id > 0 {
		err = s.chans.UpdateChannel(c, u.Name, now)
	} else {
		id, err = s.chans.CreateChannel(c, u.Name, now)
		msg = "ch_created"
	}
	if err != nil {
		s.fail(w, r, "channel save", err)
		return
	}
	s.logf("channel: %s %q (%s) by %q", msg, name, kind.Name, u.Name)
	http.Redirect(w, r, "/settings/notifications?done="+msg, http.StatusSeeOther)
}

// handleChannelState: enable, disable, delete (only when off) or test a channel; or
// import the notifiers of config.toml (the worker does it: it has the secrets).
func (s *server) handleChannelState(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	u, now := s.user(r), s.now().UTC()
	op := r.PostFormValue("op")
	if op == "import" {
		err := s.sched.Enqueue("import_channels", "import@channels", u.Name, now, now)
		if err != nil && !errors.Is(err, store.ErrQueued) {
			s.fail(w, r, "queue", err)
			return
		}
		http.Redirect(w, r, "/settings/notifications?done=ch_importing", http.StatusSeeOther)
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("id"), 10, 64)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	c, err := s.chans.Channel(id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	switch op {
	case "enable", "disable":
		err = s.chans.SetChannelEnabled(id, op == "enable", u.Name, now)
	case "delete":
		if c.Enabled {
			s.renderError(w, r, http.StatusConflict)
			return
		}
		err = s.chans.DeleteChannel(id)
	case "test":
		err = s.creds.EnqueueWith("test_channel", "test@ch"+strconv.FormatInt(id, 10), strconv.FormatInt(id, 10), u.Name, now, now)
		if errors.Is(err, store.ErrQueued) {
			err = nil
		}
	default:
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	if err != nil {
		s.fail(w, r, "channel "+op, err)
		return
	}
	s.logf("channel: %s %q by %q", op, c.Name, u.Name)
	http.Redirect(w, r, stateDone[op], http.StatusSeeOther)
}

// stateDone: where each operation lands (constant URLs, never built from the request).
var stateDone = map[string]string{
	"enable":  "/settings/notifications?done=ch_enable",
	"disable": "/settings/notifications?done=ch_disable",
	"delete":  "/settings/notifications?done=ch_delete",
	"test":    "/settings/notifications?done=ch_test",
}
